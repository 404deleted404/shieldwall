// Package proxy is the edge: it receives visitor traffic for every client
// site, runs the security pipeline, and forwards clean requests to the
// client's origin server.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shieldwall/internal/challenge"
	"shieldwall/internal/config"
	"shieldwall/internal/limiter"
	"shieldwall/internal/stats"
	"shieldwall/internal/waf"
)

// CloudflareIPs are Cloudflare's published edge ranges (https://www.cloudflare.com/ips/).
// Write "cloudflare" in trusted_proxies to include them. Re-check the list now and then.
var CloudflareIPs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

const wafBodyLimit = 64 << 10

type Shield struct {
	Cfg     config.Global
	Store   *config.Store
	Stats   *stats.Registry
	Bans    *limiter.Bans
	Buckets *limiter.Buckets
	Issuer  *challenge.Issuer
	trusted []*net.IPNet

	pmu     sync.RWMutex
	proxies map[string]*httputil.ReverseProxy

	amu    sync.RWMutex
	attack map[string]time.Time // tenant -> auto under-attack until
	// Cluster nodes: attack state decided by the controller (cluster-wide traffic).
	remoteAttack map[string]time.Time
	cleared      map[string]time.Time // tenants whose attack mode was ended by hand

	// Draining makes /__shield/health return 503 so DNS health checks or
	// anycast (BIRD) stop sending traffic here, e.g. before maintenance.
	Draining atomic.Bool
}

func New(cfg config.Global, store *config.Store) (*Shield, error) {
	var list []string
	for _, p := range cfg.TrustedProxies {
		if strings.EqualFold(p, "cloudflare") {
			list = append(list, CloudflareIPs...)
		} else {
			list = append(list, p)
		}
	}
	nets, err := config.ParseNets(list)
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}
	s := &Shield{
		Cfg: cfg, Store: store, trusted: nets,
		Stats:        stats.NewRegistry(),
		Bans:         limiter.NewBans(),
		Buckets:      limiter.NewBuckets(2_000_000),
		Issuer:       challenge.NewIssuer(cfg.ChallengeSecret),
		proxies:      map[string]*httputil.ReverseProxy{},
		attack:       map[string]time.Time{},
		remoteAttack: map[string]time.Time{},
		cleared:      map[string]time.Time{},
	}
	store.OnChange(func() {
		s.pmu.Lock()
		s.proxies = map[string]*httputil.ReverseProxy{}
		s.pmu.Unlock()
	})
	go s.attackWatcher()
	return s, nil
}

// IsTrusted reports whether ip is an upstream proxy we trust.
func (s *Shield) IsTrusted(ip string) bool { return config.InNets(net.ParseIP(ip), s.trusted) }

// clientIP returns the visitor's real IP and (if supplied by a trusted
// upstream) their country code.
func (s *Shield) clientIP(r *http.Request) (string, string) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if !s.IsTrusted(peer) {
		return peer, ""
	}
	country := ""
	if s.Cfg.CountryHeader != "" {
		country = strings.ToUpper(strings.TrimSpace(r.Header.Get(s.Cfg.CountryHeader)))
		if len(country) != 2 {
			country = ""
		}
	}
	h := s.Cfg.ClientIPHeader
	if h == "" {
		h = "X-Forwarded-For"
	}
	v := r.Header.Get(h)
	if v == "" {
		return peer, country
	}
	// Walk X-Forwarded-For from the right, skipping our own trusted hops.
	parts := strings.Split(v, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if net.ParseIP(ip) == nil {
			break
		}
		if i == 0 || !s.IsTrusted(ip) {
			return ip, country
		}
	}
	return peer, country
}

// UnderAttack reports whether a tenant currently has the challenge active.
func (s *Shield) UnderAttack(t *config.Tenant) (active bool, auto bool, until time.Time) {
	if t.ChallengeMode == "always" {
		return true, false, time.Time{}
	}
	if t.ChallengeMode != "auto" {
		return false, false, time.Time{}
	}
	s.amu.RLock()
	u := s.attack[t.ID]
	if r := s.remoteAttack[t.ID]; r.After(u) {
		u = r
	}
	s.amu.RUnlock()
	return time.Now().Before(u), true, u
}

// attackWatcher turns on the browser challenge automatically when a site's
// traffic jumps above its threshold, and keeps it on for 10 minutes after the
// last spike.
func (s *Shield) attackWatcher() {
	for range time.Tick(time.Second) {
		now := time.Now()
		for _, t := range s.Store.List() {
			if !t.Enabled || t.ChallengeMode != "auto" {
				continue
			}
			var n int64
			if s.Cfg.Role == "controller" {
				n = int64(s.Stats.ClusterRate(t.ID)) // all servers combined
			} else {
				n = s.Stats.For(t.ID).LastSecond()
			}
			s.amu.Lock()
			until, was := s.attack[t.ID], now.Before(s.attack[t.ID])
			if float64(n) > t.AttackRPSThreshold {
				s.attack[t.ID] = now.Add(10 * time.Minute)
				if !was {
					s.Alert(fmt.Sprintf("🚨 Attack detected on %s (%s)\n%d requests/sec (limit %.0f)\nBrowser challenge turned ON automatically.", siteName(t), strings.Join(t.Domains, ", "), n, t.AttackRPSThreshold))
					s.Stats.AddEvent(stats.Event{Time: now, Tenant: t.ID, Action: "attack_started",
						Detail: fmt.Sprintf("%d req/s > threshold %.0f", n, t.AttackRPSThreshold)})
				}
			} else if !until.IsZero() && now.After(until) {
				delete(s.attack, t.ID)
				s.Alert(fmt.Sprintf("✅ Attack on %s has ended. Challenge turned off.", siteName(t)))
				s.Stats.AddEvent(stats.Event{Time: now, Tenant: t.ID, Action: "attack_ended"})
			}
			s.amu.Unlock()
		}
	}
}

// ClearAttack lets the panel end auto under-attack mode early.
func (s *Shield) ClearAttack(id string) {
	s.amu.Lock()
	delete(s.attack, id)
	delete(s.remoteAttack, id)
	s.cleared[id] = time.Now()
	s.amu.Unlock()
}

// AttackState is sent from the controller to nodes on every sync.
type AttackState struct {
	Until   map[string]time.Time `json:"until"`
	Cleared []string             `json:"cleared"`
}

// ExportAttacks returns active attack modes and recently cleared sites.
func (s *Shield) ExportAttacks() AttackState {
	now := time.Now()
	st := AttackState{Until: map[string]time.Time{}}
	s.amu.Lock()
	defer s.amu.Unlock()
	for k, v := range s.attack {
		if now.Before(v) {
			st.Until[k] = v
		}
	}
	for k, v := range s.cleared {
		if now.Sub(v) > time.Minute {
			delete(s.cleared, k)
			continue
		}
		st.Cleared = append(st.Cleared, k)
	}
	return st
}

// ImportAttacks applies the controller's attack state on a node.
func (s *Shield) ImportAttacks(st AttackState) {
	s.amu.Lock()
	s.remoteAttack = st.Until
	if s.remoteAttack == nil {
		s.remoteAttack = map[string]time.Time{}
	}
	for _, id := range st.Cleared {
		delete(s.attack, id)
	}
	s.amu.Unlock()
}

// Alert posts to the configured webhook (Slack `text`, Discord `content`).
func (s *Shield) Alert(msg string) {
	log.Print("[alert] ", msg)
	go s.SendAlert(msg)
}

// AlertsConfigured reports whether any alert channel is set up.
func (s *Shield) AlertsConfigured() bool {
	return s.Cfg.AlertWebhook != "" || (s.Cfg.TelegramBotToken != "" && s.Cfg.TelegramChatID != "")
}

// SendAlert delivers a message to every configured channel and returns the
// first error (used by the panel's "Send test alert" button).
func (s *Shield) SendAlert(msg string) error {
	c := &http.Client{Timeout: 10 * time.Second}
	var firstErr error
	post := func(url string, body any) {
		b, _ := json.Marshal(body)
		resp, err := c.Post(url, "application/json", bytes.NewReader(b))
		if err == nil {
			if resp.StatusCode >= 300 && firstErr == nil {
				data, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
				firstErr = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
			}
			resp.Body.Close()
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if s.Cfg.TelegramBotToken != "" && s.Cfg.TelegramChatID != "" {
		post("https://api.telegram.org/bot"+s.Cfg.TelegramBotToken+"/sendMessage", map[string]any{
			"chat_id": s.Cfg.TelegramChatID, "text": "🛡 Shieldwall\n" + msg, "disable_web_page_preview": true,
		})
	}
	if s.Cfg.AlertWebhook != "" {
		post(s.Cfg.AlertWebhook, map[string]string{"text": msg, "content": msg})
	}
	if firstErr != nil {
		log.Printf("[alert] delivery failed: %v", firstErr)
	}
	return firstErr
}

func (s *Shield) proxyFor(t *config.Tenant) *httputil.ReverseProxy {
	s.pmu.RLock()
	p := s.proxies[t.ID]
	s.pmu.RUnlock()
	if p != nil {
		return p
	}
	origin := t.OriginURL()
	originHost := t.OriginHost
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          1000,
		MaxIdleConnsPerHost:   200,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: t.OriginInsecure}, //nolint:gosec // per-tenant opt-in
	}
	if originHost != "" {
		tr.TLSClientConfig.ServerName = originHost
	}
	tid := t.ID
	p = &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(origin)
			if originHost != "" {
				pr.Out.Host = originHost
			} else {
				pr.Out.Host = pr.In.Host
			}
			ip, _ := pr.In.Context().Value(ctxIP{}).(string)
			pr.Out.Header.Set("X-Forwarded-For", ip)
			pr.Out.Header.Set("X-Real-IP", ip)
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			proto := "http"
			if pr.In.TLS != nil || pr.In.Header.Get("X-Forwarded-Proto") == "https" {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			pr.Out.Header.Del(challenge.CookieName)
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set("X-Protected-By", "Shieldwall")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("origin error tenant=%s: %v", tid, err)
			if rec, ok := w.(*recorder); ok {
				rec.action = stats.OriginError
			}
			blockPage(w, r, http.StatusBadGateway, "Origin unreachable",
				"The website's server isn't responding right now. Please try again in a few minutes.")
		},
	}
	s.pmu.Lock()
	s.proxies[t.ID] = p
	s.pmu.Unlock()
	return p
}

type ctxIP struct{}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	action string
}

func (r *recorder) WriteHeader(c int) {
	if r.status == 0 {
		r.status = c
	}
	r.ResponseWriter.WriteHeader(c)
}
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *Shield) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/__shield/health" {
		if s.Draining.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
		return
	}
	ip, country := s.clientIP(r)
	t := s.Store.ByHost(r.Host)
	if t == nil || !t.Enabled {
		blockPage(w, r, http.StatusMisdirectedRequest, "Unknown site",
			"This domain is not configured on this network.")
		return
	}
	rec := &recorder{ResponseWriter: w, action: stats.Allowed}
	ts := s.Stats.For(t.ID)
	defer func() {
		ts.Record(rec.action, ip, r.URL.Path, country, rec.status, rec.bytes)
	}()
	ev := func(action, detail string) {
		rec.action = action
		s.Stats.AddEvent(stats.Event{Time: time.Now(), Tenant: t.ID, IP: ip, Country: country,
			Method: r.Method, Host: r.Host, Path: r.URL.RequestURI(), UA: r.UserAgent(),
			Action: action, Detail: detail})
	}
	r = r.WithContext(contextWithIP(r, ip))

	// 1. Allowlisted IPs skip every check.
	if t.IPAllowed(net.ParseIP(ip)) {
		s.forward(rec, r, t)
		return
	}
	// 2. Bans (automatic or manual).
	if b, ok := s.Bans.Banned(t.ID, ip); ok {
		rec.action = stats.BlockedBan
		blockPage(rec, r, http.StatusForbidden, "Access denied",
			"Your IP address has been temporarily blocked. Reason: "+b.Reason)
		return
	}
	// 3. IP and country rules.
	if t.IPBlocked(net.ParseIP(ip)) {
		ev(stats.BlockedIP, "IP is on the block list")
		blockPage(rec, r, http.StatusForbidden, "Access denied", "Your IP address is not allowed to access this site.")
		return
	}
	if t.CountryBlocked(country) {
		ev(stats.BlockedCountry, "country "+country+" is blocked")
		blockPage(rec, r, http.StatusForbidden, "Access denied", "This site is not available in your country.")
		return
	}
	// 4. Protocol sanity.
	if !t.MethodAllowed(r.Method) {
		ev(stats.BlockedProtocol, "method "+r.Method+" not allowed")
		blockPage(rec, r, http.StatusMethodNotAllowed, "Method not allowed", "")
		return
	}
	if len(r.URL.RequestURI()) > t.MaxURLLength {
		ev(stats.BlockedProtocol, "URL too long")
		blockPage(rec, r, http.StatusRequestURITooLong, "URL too long", "")
		return
	}
	if r.ContentLength > t.MaxBodyBytes {
		ev(stats.BlockedProtocol, "body too large")
		blockPage(rec, r, http.StatusRequestEntityTooLarge, "Request too large", "")
		return
	}
	if t.BlockEmptyUA && strings.TrimSpace(r.UserAgent()) == "" {
		ev(stats.BlockedProtocol, "empty User-Agent")
		blockPage(rec, r, http.StatusForbidden, "Access denied", "")
		return
	}
	// 5. Rate limits: site-wide per IP, then stricter per-path ones.
	if !s.rateOK(rec, r, t, ip, ev) {
		return
	}
	// 6. Browser challenge (under-attack mode).
	if r.URL.Path == challenge.VerifyPath {
		s.Issuer.Verify(rec, r, t.ID, ip, t.ChallengeDifficulty)
		rec.action = stats.ChallengePassed
		return
	}
	if active, _, _ := s.UnderAttack(t); active && !bypass(t, r.URL.Path) && !s.Issuer.Cleared(r, t.ID, ip) {
		rec.action = stats.Challenged
		s.Issuer.Serve(rec, r, t.ID, ip, t.ChallengeDifficulty)
		return
	}
	// 7. WAF.
	if t.WAFMode != "off" {
		target := r.URL.Path + "?" + r.URL.RawQuery
		for _, rx := range t.CustomPatterns() {
			if rx.MatchString(target) {
				ev(stats.BlockedCustom, "custom rule: "+rx.String())
				blockPage(rec, r, http.StatusForbidden, "Access denied", "This request was blocked by the site's security rules.")
				return
			}
		}
		res := waf.Inspect(s.wafInput(r, t), t.RuleDisabled)
		if res.Score >= t.WAFThreshold {
			ids := make([]string, len(res.Matches))
			cats := map[string]bool{}
			for i, m := range res.Matches {
				ids[i] = m.RuleID
				cats[m.Category] = true
			}
			action := stats.BlockedWAF
			if t.WAFMode == "detect" {
				action = stats.LoggedWAF
			}
			rec.action = action
			s.Stats.AddEvent(stats.Event{Time: time.Now(), Tenant: t.ID, IP: ip, Country: country,
				Method: r.Method, Host: r.Host, Path: r.URL.RequestURI(), UA: r.UserAgent(),
				Action: action, Detail: res.Matches[0].Desc, Rules: ids, Score: res.Score})
			if t.WAFMode == "block" {
				blockPage(rec, r, http.StatusForbidden, "Access denied",
					"This request was blocked by the web application firewall.")
				return
			}
		}
	}
	s.forward(rec, r, t)
}

func (s *Shield) rateOK(w *recorder, r *http.Request, t *config.Tenant, ip string, ev func(string, string)) bool {
	check := func(key string, rps float64, burst int) bool {
		ok, viol := s.Buckets.Allow(key, rps, burst)
		if ok {
			return true
		}
		if viol == t.BanAfterViolations {
			s.Bans.AddAuto(t.ID, ip, "rate limit exceeded repeatedly", time.Duration(t.BanMinutes)*time.Minute)
			ev(stats.BlockedRate, fmt.Sprintf("auto-banned for %d min", t.BanMinutes))
		} else if viol == 1 {
			ev(stats.BlockedRate, "rate limit exceeded")
		} else {
			w.action = stats.BlockedRate
		}
		w.Header().Set("Retry-After", "10")
		blockPage(w, r, http.StatusTooManyRequests, "Too many requests", "Please slow down and try again in a few seconds.")
		return false
	}
	if !check(t.ID+"|"+ip, t.RateLimitRPS, t.RateLimitBurst) {
		return false
	}
	for _, pl := range t.PathLimits {
		if strings.HasPrefix(r.URL.Path, pl.Prefix) {
			if !check(t.ID+"|"+ip+"|"+pl.Prefix, pl.RPS, pl.Burst) {
				return false
			}
		}
	}
	return true
}

func bypass(t *config.Tenant, path string) bool {
	for _, p := range t.ChallengeBypassPaths {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// wafInput gathers request parts; it peeks at the first 64 KB of text bodies
// and puts them back so the origin still receives the full body.
func (s *Shield) wafInput(r *http.Request, t *config.Tenant) waf.Input {
	in := waf.Input{
		Path: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery,
		UserAgent: r.UserAgent(), BodyType: r.Header.Get("Content-Type"),
		Headers: []string{r.Header.Get("Referer"), r.Header.Get("X-Forwarded-Host")},
	}
	for _, c := range r.Cookies() {
		if c.Name != challenge.CookieName {
			in.Cookie += c.Name + "=" + c.Value + " "
		}
	}
	if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodGet {
		buf := make([]byte, wafBodyLimit)
		n, _ := io.ReadFull(r.Body, buf)
		in.Body = buf[:n]
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf[:n]), r.Body), r.Body}
	}
	return in
}

func (s *Shield) forward(w *recorder, r *http.Request, t *config.Tenant) {
	r.Body = http.MaxBytesReader(w, r.Body, t.MaxBodyBytes)
	s.proxyFor(t).ServeHTTP(w, r)
}

func rayID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var blockTmpl = template.Must(template.New("b").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>{{.Title}}</title>
<style>body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f6f7f9;color:#1d2330;display:flex;min-height:100vh;align-items:center;justify-content:center}
.c{background:#fff;border:1px solid #e3e6ec;border-radius:12px;padding:36px 40px;max-width:460px;width:calc(100% - 48px)}
h1{font-size:22px;margin:0 0 4px}.code{color:#8a92a3;font-size:14px;margin-bottom:18px}p{color:#5b6475;line-height:1.5}
.m{margin-top:24px;padding-top:16px;border-top:1px solid #eef0f4;font-size:12px;color:#8a92a3}</style></head>
<body><div class="c"><h1>{{.Title}}</h1><div class="code">Error {{.Code}}</div><p>{{.Msg}}</p>
<div class="m">Ray ID: {{.Ray}} · {{.Host}} · Protected by Shieldwall</div></div></body></html>`))

func blockPage(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if r.Method == http.MethodHead {
		return
	}
	blockTmpl.Execute(w, map[string]any{"Title": title, "Code": code, "Msg": msg, "Ray": rayID(), "Host": r.Host})
}

func contextWithIP(r *http.Request, ip string) context.Context {
	return context.WithValue(r.Context(), ctxIP{}, ip)
}

func siteName(t *config.Tenant) string {
	if t.Name != "" {
		return t.Name
	}
	return t.ID
}
