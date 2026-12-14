// Package cluster connects several Shieldwall edge servers to one controller.
//
// The controller holds the master copy of sites, users and bans and runs the
// panel. Every node calls the controller every few seconds (nodes dial out,
// so they need no open admin port) and in one round trip:
//
//	node → controller: traffic stats, security events, auto-bans, health
//	controller → node: site config (when changed), all bans, attack state,
//	                   challenge key, drain flag
//
// The link is TLS with a self-signed certificate that nodes pin by SHA-256
// fingerprint, plus a shared cluster token. If the controller goes down,
// nodes keep filtering with their last known config (cached on disk).
package cluster

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"shieldwall/internal/config"
	"shieldwall/internal/kernelban"
	"shieldwall/internal/limiter"
	"shieldwall/internal/proxy"
	"shieldwall/internal/stats"
)

const Version = "1.1.0"

type SyncRequest struct {
	Node          string                    `json:"node"`
	Version       string                    `json:"version"`
	PublicIP      string                    `json:"public_ip,omitempty"`
	UptimeSecs    int64                     `json:"uptime_secs"`
	Load1         float64                   `json:"load1"`
	CPUs          int                       `json:"cpus"`
	ConnsDropped  int64                     `json:"conns_dropped"`
	FWDropped     int64                     `json:"fw_dropped"`
	FWActive      bool                      `json:"fw_active"`
	ConfigVersion int64                     `json:"config_version"`
	Stats         map[string]stats.Snapshot `json:"stats"`
	Events        []stats.Event             `json:"events"`
	Bans          []limiter.Ban             `json:"bans"`
}

type SyncResponse struct {
	ConfigVersion   int64             `json:"config_version"`
	Tenants         []*config.Tenant  `json:"tenants,omitempty"` // only when changed
	Bans            []limiter.Ban     `json:"bans"`
	Attacks         proxy.AttackState `json:"attacks"`
	ChallengeSecret string            `json:"challenge_secret"`
	Drain           bool              `json:"drain"`
}

// NodeInfo is what the panel shows per server.
type NodeInfo struct {
	Name         string    `json:"name"`
	IP           string    `json:"ip"`
	Version      string    `json:"version"`
	LastSeen     time.Time `json:"last_seen"`
	Online       bool      `json:"online"`
	Drain        bool      `json:"drain"`
	RPS          float64   `json:"rps"`
	Load1        float64   `json:"load1"`
	CPUs         int       `json:"cpus"`
	ConnsDropped int64     `json:"conns_dropped"`
	UptimeSecs   int64     `json:"uptime_secs"`
	FWDropped    int64     `json:"fw_dropped"`
	FWActive     bool      `json:"fw_active"`
	InSync       bool      `json:"in_sync"`
	Local        bool      `json:"local,omitempty"`
}

// ---------------- controller ----------------

type Controller struct {
	FW          *kernelban.Syncer
	Shield      *proxy.Shield
	Conns       *limiter.ConnLimiter
	Fingerprint string
	token       string
	path        string
	started     time.Time

	mu    sync.Mutex
	nodes map[string]*NodeInfo
	cfgV  map[string]int64
}

func NewController(sh *proxy.Shield, conns *limiter.ConnLimiter) (*Controller, error) {
	cfg := sh.Cfg
	cert, fp, err := LoadOrCreateCert(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	c := &Controller{Shield: sh, Conns: conns, Fingerprint: fp, token: cfg.ClusterToken,
		path: filepath.Join(cfg.DataDir, "nodes.json"), started: time.Now(),
		nodes: map[string]*NodeInfo{}, cfgV: map[string]int64{}}
	if b, err := os.ReadFile(c.path); err == nil {
		var list []*NodeInfo
		if json.Unmarshal(b, &list) == nil {
			for _, n := range list {
				c.nodes[n.Name] = n
			}
		}
	}
	srv := &http.Server{
		Addr:              cfg.ClusterAddr,
		Handler:           http.HandlerFunc(c.handle),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { log.Fatal(srv.ListenAndServeTLS("", "")) }()
	go c.watchNodes()
	log.Printf("cluster controller listening on %s", cfg.ClusterAddr)
	log.Printf("cluster fingerprint (put in each node's controller_fingerprint): %s", fp)
	return c, nil
}

func (c *Controller) handle(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(tok), []byte(c.token)) != 1 {
		time.Sleep(500 * time.Millisecond)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/cluster/sync" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, 32<<20)
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "bad gzip", http.StatusBadRequest)
			return
		}
		body = io.LimitReader(gz, 64<<20)
	}
	var req SyncRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil || req.Node == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sh := c.Shield
	ip := req.PublicIP
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}

	// Ingest what the node saw.
	for id, snap := range req.Stats {
		if sh.Store.Get(id) != nil {
			sh.Stats.Import(req.Node, id, snap)
		}
	}
	for _, e := range req.Events {
		e.Node = req.Node
		sh.Stats.AddEvent(e)
	}
	for _, b := range req.Bans {
		sh.Bans.Put(b)
	}

	cfgVer := sh.Store.Version()
	c.mu.Lock()
	n := c.nodes[req.Node]
	if n == nil {
		n = &NodeInfo{Name: req.Node}
		c.nodes[req.Node] = n
		log.Printf("cluster: new node %q joined from %s", req.Node, ip)
		go sh.Alert(fmt.Sprintf("➕ New server %s (%s) joined your network.", req.Node, ip))
		defer c.save()
	}
	n.IP, n.Version, n.LastSeen = ip, req.Version, time.Now()
	n.Load1, n.CPUs, n.ConnsDropped, n.UptimeSecs = req.Load1, req.CPUs, req.ConnsDropped, req.UptimeSecs
	n.FWDropped, n.FWActive = req.FWDropped, req.FWActive
	n.InSync = req.ConfigVersion == cfgVer
	drain := n.Drain
	c.mu.Unlock()

	resp := SyncResponse{
		ConfigVersion:   cfgVer,
		Bans:            sh.Bans.List(nil),
		Attacks:         sh.ExportAttacks(),
		ChallengeSecret: sh.Issuer.Secret(),
		Drain:           drain,
	}
	if req.ConfigVersion != cfgVer {
		resp.Tenants = sh.Store.List()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// watchNodes alerts when a server stops reporting or comes back.
func (c *Controller) watchNodes() {
	down := map[string]bool{}
	for range time.Tick(10 * time.Second) {
		limit := time.Duration(3*c.Shield.Cfg.SyncSecs+10) * time.Second
		c.mu.Lock()
		var msgs []string
		for name, n := range c.nodes {
			off := time.Since(n.LastSeen) > limit
			if off && !down[name] {
				msgs = append(msgs, fmt.Sprintf("🔴 Server %s (%s) is OFFLINE. It stopped reporting %s ago.", name, n.IP, time.Since(n.LastSeen).Round(time.Second)))
			} else if !off && down[name] {
				msgs = append(msgs, fmt.Sprintf("🟢 Server %s (%s) is back online.", name, n.IP))
			}
			down[name] = off
		}
		c.mu.Unlock()
		for _, m := range msgs {
			c.Shield.Alert(m)
		}
	}
}

// Nodes lists every server, the controller first.
func (c *Controller) Nodes() []NodeInfo {
	sh := c.Shield
	var dropped int64
	if c.Conns != nil {
		dropped = c.Conns.Dropped.Load()
	}
	self := NodeInfo{Name: sh.Cfg.NodeName + " (controller)", IP: firstIP(sh.Cfg.PublicIP, sh.Cfg.EdgeIPs), Version: Version,
		LastSeen: time.Now(), Online: true, Drain: sh.Draining.Load(), RPS: sh.Stats.LocalRPS(),
		Load1: load1(), CPUs: cpus(), ConnsDropped: dropped, UptimeSecs: int64(time.Since(c.started).Seconds()),
		InSync: true, Local: true}
	if c.FW != nil {
		self.FWDropped, self.FWActive = c.FW.Packets.Load(), c.FW.Active()
	}
	out := []NodeInfo{self}
	c.mu.Lock()
	for _, n := range c.nodes {
		x := *n
		x.Online = time.Since(n.LastSeen) < time.Duration(3*sh.Cfg.SyncSecs+10)*time.Second
		x.RPS = sh.Stats.NodeRPS(n.Name)
		out = append(out, x)
	}
	c.mu.Unlock()
	sort.SliceStable(out[1:], func(i, j int) bool { return out[1+i].Name < out[1+j].Name })
	return out
}

// SetDrain toggles a node (or the controller itself when name is "").
func (c *Controller) SetDrain(name string, drain bool) bool {
	if name == "" || strings.HasSuffix(name, " (controller)") {
		c.Shield.Draining.Store(drain)
		return true
	}
	c.mu.Lock()
	n := c.nodes[name]
	if n != nil {
		n.Drain = drain
	}
	c.mu.Unlock()
	if n != nil {
		c.save()
	}
	return n != nil
}

func (c *Controller) Remove(name string) bool {
	c.mu.Lock()
	_, ok := c.nodes[name]
	delete(c.nodes, name)
	c.mu.Unlock()
	if ok {
		c.Shield.Stats.DropNode(name)
		c.save()
	}
	return ok
}

// EdgeIPs are the IPs of online, non-draining servers (for client DNS).
func (c *Controller) EdgeIPs() []string {
	var out []string
	for _, n := range c.Nodes() {
		if n.Online && !n.Drain && n.IP != "" {
			out = append(out, n.IP)
		}
	}
	return out
}

func (c *Controller) save() {
	c.mu.Lock()
	list := make([]*NodeInfo, 0, len(c.nodes))
	for _, n := range c.nodes {
		list = append(list, n)
	}
	c.mu.Unlock()
	b, _ := json.MarshalIndent(list, "", "  ")
	os.WriteFile(c.path, b, 0o600)
}

// ---------------- node ----------------

type Node struct {
	FW      *kernelban.Syncer
	Shield  *proxy.Shield
	Conns   *limiter.ConnLimiter
	client  *http.Client
	started time.Time

	mu      sync.Mutex
	pending []limiter.Ban // auto-bans not yet confirmed by the controller
	lastSeq int64
	cfgVer  int64
	lastErr time.Time
	synced  bool
}

func StartNode(sh *proxy.Shield, conns *limiter.ConnLimiter, fw *kernelban.Syncer) *Node {
	want := strings.ToLower(strings.ReplaceAll(sh.Cfg.ControllerFingerprint, ":", ""))
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by fingerprint pinning below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(want)) != 1 {
				return errors.New("controller certificate fingerprint mismatch")
			}
			return nil
		},
	}
	n := &Node{FW: fw, Shield: sh, Conns: conns, started: time.Now(), cfgVer: -1,
		client: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil}}}
	sh.Bans.OnAdd = func(b limiter.Ban) {
		n.mu.Lock()
		n.pending = append(n.pending, b)
		n.mu.Unlock()
	}
	go n.loop()
	return n
}

func (n *Node) loop() {
	n.sync()
	for range time.Tick(time.Duration(n.Shield.Cfg.SyncSecs) * time.Second) {
		n.sync()
	}
}

func (n *Node) sync() {
	sh := n.Shield
	n.mu.Lock()
	sentBans := append([]limiter.Ban(nil), n.pending...)
	lastSeq, cfgVer := n.lastSeq, n.cfgVer
	n.mu.Unlock()

	req := SyncRequest{Node: sh.Cfg.NodeName, Version: Version, PublicIP: sh.Cfg.PublicIP,
		UptimeSecs: int64(time.Since(n.started).Seconds()), Load1: load1(), CPUs: cpus(),
		ConfigVersion: cfgVer, Stats: map[string]stats.Snapshot{}, Bans: sentBans,
		Events: sh.Stats.EventsAfter(lastSeq, 1000)}
	if n.Conns != nil {
		req.ConnsDropped = n.Conns.Dropped.Load()
	}
	if n.FW != nil {
		req.FWDropped, req.FWActive = n.FW.Packets.Load(), n.FW.Active()
	}
	for _, id := range sh.Stats.TenantIDs() {
		req.Stats[id] = sh.Stats.For(id).Export()
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	json.NewEncoder(gz).Encode(req)
	gz.Close()
	hr, _ := http.NewRequest(http.MethodPost, strings.TrimRight(sh.Cfg.ControllerURL, "/")+"/cluster/sync", &buf)
	hr.Header.Set("Authorization", "Bearer "+sh.Cfg.ClusterToken)
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Content-Encoding", "gzip")
	res, err := n.client.Do(hr)
	if err == nil && res.StatusCode != http.StatusOK {
		err = fmt.Errorf("controller answered %s", res.Status)
		res.Body.Close()
	}
	if err != nil {
		if time.Since(n.lastErr) > time.Minute {
			log.Printf("cluster: sync failed (still filtering with last known config): %v", err)
			n.lastErr = time.Now()
		}
		return
	}
	defer res.Body.Close()
	var resp SyncResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&resp); err != nil {
		log.Printf("cluster: bad response: %v", err)
		return
	}

	if resp.Tenants != nil || resp.ConfigVersion != cfgVer {
		if resp.Tenants != nil {
			for _, e := range sh.Store.ReplaceAll(resp.Tenants) {
				log.Printf("cluster: skipped site: %v", e)
			}
			log.Printf("cluster: config v%d applied (%d sites)", resp.ConfigVersion, len(resp.Tenants))
		}
	}
	n.mu.Lock()
	n.cfgVer = resp.ConfigVersion
	if len(req.Events) > 0 {
		n.lastSeq = req.Events[len(req.Events)-1].Seq
	}
	n.pending = n.pending[len(sentBans):] // keep bans added during this round trip
	keep := append([]limiter.Ban(nil), n.pending...)
	if !n.synced {
		log.Printf("cluster: connected to controller %s", sh.Cfg.ControllerURL)
		n.synced = true
	}
	n.mu.Unlock()
	sh.Bans.ReplaceAll(resp.Bans, keep)
	sh.ImportAttacks(resp.Attacks)
	sh.Issuer.SetSecret(resp.ChallengeSecret)
	sh.Draining.Store(resp.Drain)
}

// ---------------- helpers ----------------

// LoadOrCreateCert returns the server's self-signed certificate (created on
// first run) and its SHA-256 fingerprint.
func LoadOrCreateCert(dir string) (tls.Certificate, string, error) {
	certPath, keyPath := filepath.Join(dir, "cluster-cert.pem"), filepath.Join(dir, "cluster-key.pem")
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return c, fingerprint(c.Certificate[0]), nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "shieldwall-controller"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	return c, fingerprint(der), err
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func load1() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	var l float64
	fmt.Sscanf(string(b), "%f", &l)
	return l
}

func cpus() int {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "processor\t:")
}

func firstIP(ip string, list []string) string {
	if ip != "" {
		return ip
	}
	if len(list) > 0 {
		return list[0]
	}
	return ""
}
