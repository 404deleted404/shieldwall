// Package config holds global settings and the tenant (client site) store.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Global is loaded once at start from shieldwall.json.
type Global struct {
	// HTTP/HTTPS listeners for client traffic.
	HTTPAddr  string `json:"http_addr"`  // e.g. ":80"
	HTTPSAddr string `json:"https_addr"` // e.g. ":443" (empty = no TLS listener)
	// TLS: "autocert" (Let's Encrypt per client domain), "files" (one cert, e.g.
	// Cloudflare Origin CA wildcard), or "off".
	TLSMode     string `json:"tls_mode"`
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
	ACMEEmail   string `json:"acme_email"`
	ACMECache   string `json:"acme_cache_dir"`

	// Admin API + dashboard. Bind to localhost or a private IP.
	AdminAddr  string `json:"admin_addr"`
	AdminToken string `json:"admin_token"`
	// Serve the panel over HTTPS with a self-signed certificate (for opening
	// it straight from a phone at https://SERVER-IP:9443 without a domain).
	AdminTLS bool `json:"admin_tls"`

	TenantsFile string `json:"tenants_file"`
	UsersFile   string `json:"users_file"`
	// Hostname clients point their DNS at (shown in the panel's onboarding).
	EdgeHostname string `json:"edge_hostname"`
	// Public IPs of your edge, for clients who need A records.
	EdgeIPs []string `json:"edge_ips"`

	// Upstream proxies (Cloudflare, load balancer) whose forwarded-IP headers
	// are trusted. Anything else is treated as the real client.
	TrustedProxies []string `json:"trusted_proxies"`
	// Header holding the real client IP when the peer is trusted.
	ClientIPHeader string `json:"client_ip_header"` // e.g. "CF-Connecting-IP"
	CountryHeader  string `json:"country_header"`   // e.g. "CF-IPCountry"

	// Secret for signing challenge cookies. Generated if empty (cookies then
	// reset on restart, and multiple nodes must share it).
	ChallengeSecret string `json:"challenge_secret"`

	// Connection-level limits (slowloris / connection floods).
	MaxConnsPerIP   int `json:"max_conns_per_ip"`
	MaxHeaderBytes  int `json:"max_header_bytes"`
	ReadHeaderSecs  int `json:"read_header_timeout_secs"`
	IdleTimeoutSecs int `json:"idle_timeout_secs"`

	// Optional webhook (Slack/Discord/Telegram relay) for attack alerts.
	AlertWebhook string `json:"alert_webhook"`
	// Telegram alerts: create a bot with @BotFather, send it any message,
	// then put the bot token and your chat ID here.
	TelegramBotToken string `json:"telegram_bot_token"`
	TelegramChatID   string `json:"telegram_chat_id"`

	LogFile string `json:"log_file"`

	// ---- Multi-server cluster ----
	// "standalone" (default), "controller" (runs the panel, pushes config to
	// nodes, and also filters traffic) or "node" (edge only, synced from the controller).
	Role     string `json:"role"`
	NodeName string `json:"node_name"`
	// Shared secret between the controller and its nodes.
	ClusterToken string `json:"cluster_token"`
	// Controller: where nodes connect (TLS, self-signed, pinned by fingerprint).
	ClusterAddr string `json:"cluster_addr"`
	DataDir     string `json:"data_dir"`
	// Node: how to reach the controller.
	ControllerURL         string `json:"controller_url"`         // e.g. https://198.51.100.10:7946
	ControllerFingerprint string `json:"controller_fingerprint"` // printed by the controller at start
	PublicIP              string `json:"public_ip"`              // optional; detected from the connection otherwise
	SyncSecs              int    `json:"sync_interval_secs"`
	// GitHub repo the installer pulled from (shown in the panel's join command).
	InstallRepo string `json:"install_repo"`
}

func DefaultGlobal() Global {
	return Global{
		HTTPAddr:        ":80",
		HTTPSAddr:       ":443",
		TLSMode:         "autocert",
		ACMECache:       "/var/lib/shieldwall/acme",
		AdminAddr:       "127.0.0.1:9090",
		TenantsFile:     "/var/lib/shieldwall/tenants.json",
		UsersFile:       "/var/lib/shieldwall/users.json",
		ClientIPHeader:  "CF-Connecting-IP",
		CountryHeader:   "CF-IPCountry",
		MaxConnsPerIP:   100,
		MaxHeaderBytes:  32 << 10,
		ReadHeaderSecs:  10,
		IdleTimeoutSecs: 60,
		Role:            "standalone",
		ClusterAddr:     ":7946",
		DataDir:         "/var/lib/shieldwall",
		SyncSecs:        3,
	}
}

func LoadGlobal(path string) (Global, error) {
	g := DefaultGlobal()
	b, err := os.ReadFile(path)
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal(b, &g); err != nil {
		return g, fmt.Errorf("parse %s: %w", path, err)
	}
	switch g.Role {
	case "", "standalone":
		g.Role = "standalone"
	case "controller", "node":
		if len(g.ClusterToken) < 24 {
			return g, errors.New("cluster_token must be set (24+ random characters, same on every server)")
		}
		if g.NodeName == "" {
			h, _ := os.Hostname()
			g.NodeName = h
		}
		if g.Role == "node" && (g.ControllerURL == "" || g.ControllerFingerprint == "") {
			return g, errors.New("node needs controller_url and controller_fingerprint")
		}
	default:
		return g, errors.New("role must be standalone, controller or node")
	}
	if g.Role != "node" && len(g.AdminToken) < 24 {
		return g, errors.New("admin_token must be set (24+ random characters)")
	}
	if g.SyncSecs <= 0 {
		g.SyncSecs = 3
	}
	return g, nil
}

// Tenant is one protected client site.
type Tenant struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"` // hostnames routed to this tenant
	Origin  string   `json:"origin"`  // e.g. "https://203.0.113.10" or "http://10.0.0.5:8080"
	// Host header sent to the origin. Empty = keep the visitor's Host.
	OriginHost string `json:"origin_host,omitempty"`
	// Skip TLS verification to origin (only for self-signed origins).
	OriginInsecure bool   `json:"origin_insecure,omitempty"`
	Enabled        bool   `json:"enabled"`
	Plan           string `json:"plan,omitempty"` // free text for billing: "basic", "pro"…

	// WAF: "off", "detect" (log only) or "block".
	WAFMode string `json:"waf_mode"`
	// Anomaly score at which a request is blocked (default 5).
	WAFThreshold int `json:"waf_threshold,omitempty"`
	// Rule IDs disabled for this tenant (false-positive tuning).
	WAFDisabledRules []string `json:"waf_disabled_rules,omitempty"`
	// Extra block rules: regexes matched against the request path + query.
	CustomBlockPatterns []string `json:"custom_block_patterns,omitempty"`

	// Rate limiting per client IP.
	RateLimitRPS   float64 `json:"rate_limit_rps"`   // sustained requests/sec per IP
	RateLimitBurst int     `json:"rate_limit_burst"` // bucket size
	// Stricter per-IP limits on specific path prefixes (login, search, API).
	PathLimits []PathLimit `json:"path_limits,omitempty"`
	// After this many 429s within a minute the IP is banned for BanMinutes.
	BanAfterViolations int `json:"ban_after_violations"`
	BanMinutes         int `json:"ban_minutes"`

	// Challenge: "off", "auto" (turns on during attacks), "always" (under-attack mode).
	ChallengeMode string `json:"challenge_mode"`
	// Total requests/sec to this tenant that triggers auto challenge.
	AttackRPSThreshold float64 `json:"attack_rps_threshold"`
	// Proof-of-work difficulty in leading zero bits (16 ≈ well under a second).
	ChallengeDifficulty int `json:"challenge_difficulty"`
	// Path prefixes that never get a challenge (APIs, webhooks, mobile apps).
	ChallengeBypassPaths []string `json:"challenge_bypass_paths,omitempty"`

	// Access control.
	AllowIPs       []string `json:"allow_ips,omitempty"` // always allowed, skip all checks
	BlockIPs       []string `json:"block_ips,omitempty"`
	BlockCountries []string `json:"block_countries,omitempty"` // ISO codes, needs country header
	AllowedMethods []string `json:"allowed_methods,omitempty"`
	MaxBodyBytes   int64    `json:"max_body_bytes,omitempty"`
	MaxURLLength   int      `json:"max_url_length,omitempty"`
	BlockEmptyUA   bool     `json:"block_empty_user_agent"`

	// Compiled fields (not serialized).
	allowNets []*net.IPNet
	blockNets []*net.IPNet
	customRx  []*regexp.Regexp
	originURL *url.URL
	disabled  map[string]bool
	countries map[string]bool
	methods   map[string]bool
}

type PathLimit struct {
	Prefix string  `json:"prefix"`
	RPS    float64 `json:"rps"`
	Burst  int     `json:"burst"`
}

// ApplyDefaults fills unset fields with safe defaults.
func (t *Tenant) ApplyDefaults() {
	if t.WAFMode == "" {
		t.WAFMode = "block"
	}
	if t.WAFThreshold <= 0 {
		t.WAFThreshold = 5
	}
	if t.RateLimitRPS <= 0 {
		t.RateLimitRPS = 20
	}
	if t.RateLimitBurst <= 0 {
		t.RateLimitBurst = 60
	}
	if t.BanAfterViolations <= 0 {
		t.BanAfterViolations = 30
	}
	if t.BanMinutes <= 0 {
		t.BanMinutes = 15
	}
	if t.ChallengeMode == "" {
		t.ChallengeMode = "auto"
	}
	if t.AttackRPSThreshold <= 0 {
		t.AttackRPSThreshold = 300
	}
	if t.ChallengeDifficulty <= 0 {
		t.ChallengeDifficulty = 16
	}
	if t.MaxBodyBytes <= 0 {
		t.MaxBodyBytes = 10 << 20
	}
	if t.MaxURLLength <= 0 {
		t.MaxURLLength = 4096
	}
	if len(t.AllowedMethods) == 0 {
		t.AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
}

// Compile validates the tenant and prepares fast lookup structures.
func (t *Tenant) Compile() error {
	t.ApplyDefaults()
	if t.ID == "" {
		return errors.New("id is required")
	}
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`).MatchString(t.ID) {
		return errors.New("id must be lowercase letters, digits and dashes")
	}
	if len(t.Domains) == 0 {
		return errors.New("at least one domain is required")
	}
	for i, d := range t.Domains {
		t.Domains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	u, err := url.Parse(t.Origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("origin must be like https://1.2.3.4 or http://10.0.0.5:8080")
	}
	t.originURL = u
	switch t.WAFMode {
	case "off", "detect", "block":
	default:
		return errors.New("waf_mode must be off, detect or block")
	}
	switch t.ChallengeMode {
	case "off", "auto", "always":
	default:
		return errors.New("challenge_mode must be off, auto or always")
	}
	if t.ChallengeDifficulty > 24 {
		return errors.New("challenge_difficulty above 24 is too slow for phones")
	}
	if t.allowNets, err = parseNets(t.AllowIPs); err != nil {
		return fmt.Errorf("allow_ips: %w", err)
	}
	if t.blockNets, err = parseNets(t.BlockIPs); err != nil {
		return fmt.Errorf("block_ips: %w", err)
	}
	t.customRx = nil
	for _, p := range t.CustomBlockPatterns {
		rx, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("custom_block_patterns %q: %w", p, err)
		}
		t.customRx = append(t.customRx, rx)
	}
	t.disabled = map[string]bool{}
	for _, r := range t.WAFDisabledRules {
		t.disabled[r] = true
	}
	t.countries = map[string]bool{}
	for _, c := range t.BlockCountries {
		t.countries[strings.ToUpper(c)] = true
	}
	t.methods = map[string]bool{}
	for _, m := range t.AllowedMethods {
		t.methods[strings.ToUpper(m)] = true
	}
	return nil
}

func (t *Tenant) OriginURL() *url.URL              { return t.originURL }
func (t *Tenant) CustomPatterns() []*regexp.Regexp { return t.customRx }
func (t *Tenant) RuleDisabled(id string) bool      { return t.disabled[id] }
func (t *Tenant) CountryBlocked(c string) bool     { return c != "" && t.countries[strings.ToUpper(c)] }
func (t *Tenant) MethodAllowed(m string) bool      { return t.methods[m] }
func (t *Tenant) IPAllowed(ip net.IP) bool         { return inNets(ip, t.allowNets) }
func (t *Tenant) IPBlocked(ip net.IP) bool         { return inNets(ip, t.blockNets) }

func ParseNets(list []string) ([]*net.IPNet, error) { return parseNets(list) }
func InNets(ip net.IP, nets []*net.IPNet) bool      { return inNets(ip, nets) }

func parseNets(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Store is the thread-safe tenant registry, persisted as JSON.
type Store struct {
	mu       sync.RWMutex
	path     string
	byID     map[string]*Tenant
	byDomain map[string]*Tenant
	onChange []func()
	version  int64
}

func NewStore(path string) (*Store, error) {
	s := &Store{path: path, byID: map[string]*Tenant{}, byDomain: map[string]*Tenant{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Tenant
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, t := range list {
		if err := t.Compile(); err != nil {
			return nil, fmt.Errorf("tenant %q: %w", t.ID, err)
		}
		if err := s.index(t, ""); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) OnChange(f func()) { s.onChange = append(s.onChange, f) }

func (s *Store) index(t *Tenant, replacing string) error {
	for _, d := range t.Domains {
		if other, ok := s.byDomain[d]; ok && other.ID != t.ID && other.ID != replacing {
			return fmt.Errorf("domain %s already belongs to tenant %s", d, other.ID)
		}
	}
	s.byID[t.ID] = t
	for _, d := range t.Domains {
		s.byDomain[d] = t
	}
	return nil
}

// ByHost finds the tenant for a request Host (port stripped, case-insensitive).
// Supports one wildcard level: "*.example.com".
func (s *Store) ByHost(host string) *Tenant {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.byDomain[host]; ok {
		return t
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		if t, ok := s.byDomain["*"+host[i:]]; ok {
			return t
		}
	}
	return nil
}

func (s *Store) Get(id string) *Tenant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byID[id]
}

func (s *Store) List() []*Tenant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Tenant, 0, len(s.byID))
	for _, t := range s.byID {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Put creates or replaces a tenant and saves to disk.
func (s *Store) Put(t *Tenant) error {
	if err := t.Compile(); err != nil {
		return err
	}
	s.mu.Lock()
	old := s.byID[t.ID]
	if old != nil {
		for _, d := range old.Domains {
			delete(s.byDomain, d)
		}
	}
	if err := s.index(t, t.ID); err != nil {
		if old != nil {
			s.index(old, old.ID)
		} else {
			delete(s.byID, t.ID)
		}
		s.mu.Unlock()
		return err
	}
	err := s.saveLocked()
	s.mu.Unlock()
	s.fire()
	return err
}

// ReplaceAll swaps in the full site list (used by nodes when the controller
// sends a new version). Invalid entries are skipped and returned as errors.
func (s *Store) ReplaceAll(list []*Tenant) []error {
	var errs []error
	byID, byDomain := map[string]*Tenant{}, map[string]*Tenant{}
	for _, t := range list {
		if err := t.Compile(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.ID, err))
			continue
		}
		byID[t.ID] = t
		for _, d := range t.Domains {
			byDomain[d] = t
		}
	}
	s.mu.Lock()
	s.byID, s.byDomain = byID, byDomain
	s.saveLocked()
	s.mu.Unlock()
	s.fire()
	return errs
}

// Version is a cheap change counter for cluster sync.
func (s *Store) Version() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

func (s *Store) Delete(id string) bool {
	s.mu.Lock()
	t, ok := s.byID[id]
	if ok {
		delete(s.byID, id)
		for _, d := range t.Domains {
			delete(s.byDomain, d)
		}
		s.saveLocked()
	}
	s.mu.Unlock()
	if ok {
		s.fire()
	}
	return ok
}

func (s *Store) fire() {
	for _, f := range s.onChange {
		f()
	}
}

func (s *Store) saveLocked() error {
	s.version++
	list := make([]*Tenant, 0, len(s.byID))
	for _, t := range s.byID {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
