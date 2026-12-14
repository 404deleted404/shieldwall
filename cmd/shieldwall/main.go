// Command shieldwall runs the protection edge and its control panel.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"shieldwall/internal/admin"
	"shieldwall/internal/cluster"
	"shieldwall/internal/config"
	"shieldwall/internal/kernelban"
	"shieldwall/internal/limiter"
	"shieldwall/internal/proxy"
)

func main() {
	cfgPath := flag.String("config", "/etc/shieldwall/shieldwall.json", "path to config file")
	flag.Parse()

	cfg, err := config.LoadGlobal(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			log.Fatalf("log file: %v", err)
		}
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	}
	for _, p := range []string{cfg.TenantsFile, cfg.UsersFile} {
		os.MkdirAll(filepath.Dir(p), 0o700)
	}
	store, err := config.NewStore(cfg.TenantsFile)
	if err != nil {
		log.Fatalf("tenants: %v", err)
	}
	shield, err := proxy.New(cfg, store)
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Role == "node" {
		cfg.UsersFile = filepath.Join(filepath.Dir(cfg.TenantsFile), "users.json")
	}
	if cfg.Role != "node" {
		shield.Bans.Persist(filepath.Join(filepath.Dir(cfg.TenantsFile), "bans.json"))
	}
	users, err := admin.LoadUsers(cfg.UsersFile, cfg.AdminToken)
	if err != nil {
		log.Fatalf("users: %v", err)
	}

	newServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: time.Duration(cfg.ReadHeaderSecs) * time.Second, // slowloris
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       time.Duration(cfg.IdleTimeoutSecs) * time.Second,
			MaxHeaderBytes:    cfg.MaxHeaderBytes,
			ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake noise during floods
		}
	}
	listen := func(addr string) *limiter.ConnLimiter {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("listen %s: %v", addr, err)
		}
		cl := limiter.NewConnLimiter(l, cfg.MaxConnsPerIP)
		cl.Exempt = shield.IsTrusted
		return cl
	}

	var servers []*http.Server
	var mainConns *limiter.ConnLimiter
	var httpHandler http.Handler = shield

	switch cfg.TLSMode {
	case "autocert", "files":
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.TLSMode == "autocert" {
			m := &autocert.Manager{
				Prompt: autocert.AcceptTOS,
				Cache:  autocert.DirCache(cfg.ACMECache),
				Email:  cfg.ACMEEmail,
				// Only issue certificates for domains that belong to an active site.
				HostPolicy: func(_ context.Context, host string) error {
					if t := store.ByHost(host); t != nil && t.Enabled {
						return nil
					}
					return fmt.Errorf("host %q not configured", host)
				},
			}
			tlsCfg.GetCertificate = m.GetCertificate
			tlsCfg.NextProtos = []string{"h2", "http/1.1", "acme-tls/1"}
			httpHandler = m.HTTPHandler(redirectOrServe(shield))
		} else {
			cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
			if err != nil {
				log.Fatalf("tls files: %v", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
			tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		}
		srv := newServer(shield)
		srv.TLSConfig = tlsCfg
		mainConns = listen(cfg.HTTPSAddr)
		servers = append(servers, srv)
		go func() { log.Fatal(srv.Serve(tls.NewListener(mainConns, tlsCfg))) }()
		log.Printf("edge HTTPS on %s (%s)", cfg.HTTPSAddr, cfg.TLSMode)
	case "off":
	default:
		log.Fatalf("tls_mode must be autocert, files or off")
	}

	if cfg.HTTPAddr != "" {
		srv := newServer(httpHandler)
		l := listen(cfg.HTTPAddr)
		if mainConns == nil {
			mainConns = l
		}
		servers = append(servers, srv)
		go func() { log.Fatal(srv.Serve(l)) }()
		log.Printf("edge HTTP on %s", cfg.HTTPAddr)
	}

	log.Printf("%d site(s) loaded", len(store.List()))
	fw := kernelban.Start(shield.Bans, shield.IsTrusted)
	if cfg.Role == "node" {
		// Nodes have no panel: everything is managed from the controller.
		cluster.StartNode(shield, mainConns, fw)
		log.Printf("cluster node %q syncing with %s", cfg.NodeName, cfg.ControllerURL)
	} else {
		panel := admin.New(shield, users, mainConns)
		panel.FW = fw
		if cfg.Role == "controller" {
			ctrl, err := cluster.NewController(shield, mainConns)
			if err != nil {
				log.Fatalf("cluster: %v", err)
			}
			panel.Ctrl = ctrl
			ctrl.FW = fw
		}
		asrv := &http.Server{Addr: cfg.AdminAddr, Handler: panel.Handler(), ReadHeaderTimeout: 10 * time.Second,
			ErrorLog: log.New(io.Discard, "", 0)}
		servers = append(servers, asrv)
		if cfg.AdminTLS {
			cert, fp, err := cluster.LoadOrCreateCert(cfg.DataDir)
			if err != nil {
				log.Fatalf("panel tls: %v", err)
			}
			asrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
			go func() { log.Fatal(asrv.ListenAndServeTLS("", "")) }()
			log.Printf("control panel on https://%s (self-signed, fingerprint %s…)  login: admin / <admin_token>", cfg.AdminAddr, fp[:16])
		} else {
			go func() { log.Fatal(asrv.ListenAndServe()) }()
			log.Printf("control panel on http://%s  (login: admin / <admin_token>)", cfg.AdminAddr)
		}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Print("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(ctx)
	}
}

// redirectOrServe sends browsers to HTTPS but still answers health checks.
func redirectOrServe(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cloudflare Tunnel (cloudflared) connects locally over plain HTTP after
		// Cloudflare already handled HTTPS, so local connections are never redirected.
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if r.URL.Path == "/__shield/health" || r.Header.Get("X-Forwarded-Proto") == "https" ||
			host == "127.0.0.1" || host == "::1" {
			h.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}
