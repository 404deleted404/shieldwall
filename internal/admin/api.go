// Package admin serves the control panel (web UI) and its JSON API.
package admin

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"shieldwall/internal/cluster"
	"shieldwall/internal/config"
	"shieldwall/internal/kernelban"
	"shieldwall/internal/limiter"
	"shieldwall/internal/proxy"
	"shieldwall/internal/stats"
	"shieldwall/internal/waf"
)

//go:embed ui
var uiFS embed.FS

const sessionCookie = "sw_panel"

type Server struct {
	FW      *kernelban.Syncer
	Ctrl    *cluster.Controller // nil when standalone
	Shield  *proxy.Shield
	Users   *Users
	Conns   *limiter.ConnLimiter
	started time.Time
	sess    *sessions
	logins  *limiter.Buckets
}

func New(sh *proxy.Shield, users *Users, conns *limiter.ConnLimiter) *Server {
	return &Server{Shield: sh, Users: users, Conns: conns, started: time.Now(),
		sess: newSessions(), logins: limiter.NewBuckets(100_000)}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	ui, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServer(http.FS(ui)))

	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.auth(s.me))
	mux.HandleFunc("GET /api/overview", s.auth(s.overview))
	mux.HandleFunc("GET /api/system", s.auth(s.system))
	mux.HandleFunc("GET /api/tenants", s.auth(s.listTenants))
	mux.HandleFunc("POST /api/tenants", s.auth(s.adminOnly(s.createTenant)))
	mux.HandleFunc("GET /api/tenants/{id}", s.auth(s.tenantAccess(s.getTenant)))
	mux.HandleFunc("PUT /api/tenants/{id}", s.auth(s.tenantAccess(s.updateTenant)))
	mux.HandleFunc("DELETE /api/tenants/{id}", s.auth(s.adminOnly(s.deleteTenant)))
	mux.HandleFunc("POST /api/tenants/{id}/mode", s.auth(s.tenantAccess(s.setMode)))
	mux.HandleFunc("GET /api/tenants/{id}/analytics", s.auth(s.tenantAccess(s.analytics)))
	mux.HandleFunc("GET /api/events", s.auth(s.events))
	mux.HandleFunc("GET /api/bans", s.auth(s.listBans))
	mux.HandleFunc("POST /api/bans", s.auth(s.addBan))
	mux.HandleFunc("DELETE /api/bans", s.auth(s.removeBan))
	mux.HandleFunc("GET /api/waf/rules", s.auth(s.wafRules))
	mux.HandleFunc("POST /api/alerts/test", s.auth(s.adminOnly(s.testAlert)))
	mux.HandleFunc("GET /api/nodes", s.auth(s.adminOnly(s.listNodes)))
	mux.HandleFunc("POST /api/nodes/drain", s.auth(s.adminOnly(s.drainNode)))
	mux.HandleFunc("DELETE /api/nodes", s.auth(s.adminOnly(s.removeNode)))
	mux.HandleFunc("GET /api/users", s.auth(s.adminOnly(s.listUsers)))
	mux.HandleFunc("POST /api/users", s.auth(s.adminOnly(s.putUser)))
	mux.HandleFunc("DELETE /api/users/{name}", s.auth(s.adminOnly(s.deleteUser)))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		// Mutating API calls must come from our own JS (blocks CSRF from other sites).
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.URL.Path != "/api/login" &&
			r.Header.Get("X-Shieldwall") != "1" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			jsonErr(w, http.StatusForbidden, "missing X-Shieldwall header")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// ---------- auth ----------

type ctxHandler func(w http.ResponseWriter, r *http.Request, u *User)

func (s *Server) auth(h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			if s.Users.Token(tok) {
				h(w, r, rootUser)
				return
			}
			jsonErr(w, http.StatusUnauthorized, "bad token")
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err == nil {
			if name := s.sess.get(c.Value); name != "" {
				if u := s.Users.Get(name); u != nil {
					h(w, r, u)
					return
				}
			}
		}
		jsonErr(w, http.StatusUnauthorized, "login required")
	}
}

func (s *Server) adminOnly(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		if !u.IsAdmin() {
			jsonErr(w, http.StatusForbidden, "admins only")
			return
		}
		h(w, r, u)
	}
}

func (s *Server) tenantAccess(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		id := r.PathValue("id")
		if !u.Can(id) || s.Shield.Store.Get(id) == nil {
			jsonErr(w, http.StatusNotFound, "site not found")
			return
		}
		h(w, r, u)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ok, _ := s.logins.Allow("login|"+ip, 5.0/60, 5); !ok {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, wait a minute")
		return
	}
	var in struct{ Username, Password string }
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	u := s.Users.Check(in.Username, in.Password)
	if u == nil {
		jsonErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: s.sess.create(u.Username), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 12 * 3600})
	writeJSON(w, map[string]any{"username": u.Username, "role": u.Role})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sess.drop(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, u *User) {
	writeJSON(w, map[string]any{"username": u.Username, "role": u.Role, "tenants": u.Tenants})
}

// ---------- sites ----------

type tenantView struct {
	*config.Tenant
	UnderAttack bool      `json:"under_attack"`
	AutoAttack  bool      `json:"auto_attack"`
	AttackUntil time.Time `json:"attack_until,omitzero"`
	RPS         float64   `json:"rps"`
}

func (s *Server) view(t *config.Tenant) tenantView {
	active, auto, until := s.Shield.UnderAttack(t)
	return tenantView{Tenant: t, UnderAttack: active, AutoAttack: auto && active, AttackUntil: until,
		RPS: s.Shield.Stats.ClusterRPS(t.ID)}
}

func (s *Server) visible(u *User) []*config.Tenant {
	out := []*config.Tenant{}
	for _, t := range s.Shield.Store.List() {
		if u.Can(t.ID) {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request, u *User) {
	out := []tenantView{}
	for _, t := range s.visible(u) {
		out = append(out, s.view(t))
	}
	writeJSON(w, out)
}

func (s *Server) getTenant(w http.ResponseWriter, r *http.Request, u *User) {
	writeJSON(w, s.view(s.Shield.Store.Get(r.PathValue("id"))))
}

func decodeTenant(r *http.Request) (*config.Tenant, error) {
	t := &config.Tenant{}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(t); err != nil {
		return nil, errors.New("invalid JSON: " + err.Error())
	}
	return t, nil
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request, u *User) {
	t, err := decodeTenant(r)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Shield.Store.Get(t.ID) != nil {
		jsonErr(w, http.StatusConflict, "a site with this ID already exists")
		return
	}
	if err := s.Shield.Store.Put(t); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, s.view(t))
}

func (s *Server) updateTenant(w http.ResponseWriter, r *http.Request, u *User) {
	old := s.Shield.Store.Get(r.PathValue("id"))
	t, err := decodeTenant(r)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t.ID = old.ID
	if !u.IsAdmin() {
		// Clients can tune security but not claim domains or change their plan.
		t.Domains, t.Plan, t.Enabled = old.Domains, old.Plan, old.Enabled
	}
	if err := s.Shield.Store.Put(t); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, s.view(t))
}

func (s *Server) deleteTenant(w http.ResponseWriter, r *http.Request, u *User) {
	if !s.Shield.Store.Delete(r.PathValue("id")) {
		jsonErr(w, http.StatusNotFound, "site not found")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// setMode is the big "Under Attack" switch: always / auto / off, or "end" to
// stop an automatic attack mode early.
func (s *Server) setMode(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ Mode string }
	json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in)
	old := s.Shield.Store.Get(r.PathValue("id"))
	if in.Mode == "end" {
		s.Shield.ClearAttack(old.ID)
		writeJSON(w, s.view(old))
		return
	}
	b, _ := json.Marshal(old)
	t := &config.Tenant{}
	json.Unmarshal(b, t)
	t.ChallengeMode = in.Mode
	if err := s.Shield.Store.Put(t); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Mode != "auto" {
		s.Shield.ClearAttack(t.ID)
	}
	writeJSON(w, s.view(t))
}

func rangeParams(r *http.Request) (time.Duration, time.Duration) {
	switch r.URL.Query().Get("range") {
	case "30m":
		return 30 * time.Minute, time.Minute
	case "6h":
		return 6 * time.Hour, 5 * time.Minute
	case "24h":
		return 24 * time.Hour, 15 * time.Minute
	default:
		return time.Hour, time.Minute
	}
}

func (s *Server) analytics(w http.ResponseWriter, r *http.Request, u *User) {
	span, step := rangeParams(r)
	writeJSON(w, s.Shield.Stats.Summary(r.PathValue("id"), span, step))
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, u *User) {
	span, step := rangeParams(r)
	type site struct {
		tenantView
		Totals stats.Point `json:"totals"`
	}
	var sites []site
	var series []stats.Point
	var rps float64
	attacks := 0
	for _, t := range s.visible(u) {
		sum := s.Shield.Stats.Summary(t.ID, span, step)
		v := s.view(t)
		if v.UnderAttack {
			attacks++
		}
		rps += sum.RPS
		sites = append(sites, site{v, sum.Totals})
		if series == nil {
			series = sum.Series
		} else {
			for i := range series {
				if i < len(sum.Series) {
					series[i].Total += sum.Series[i].Total
					series[i].Blocked += sum.Series[i].Blocked
					series[i].Challenged += sum.Series[i].Challenged
					series[i].Bytes += sum.Series[i].Bytes
				}
			}
		}
	}
	var tot stats.Point
	for _, p := range series {
		tot.Total += p.Total
		tot.Blocked += p.Blocked
		tot.Challenged += p.Challenged
		tot.Bytes += p.Bytes
	}
	writeJSON(w, map[string]any{"sites": sites, "series": series, "rps": rps, "totals": tot, "attacks": attacks})
}

func (s *Server) system(w http.ResponseWriter, r *http.Request, u *User) {
	var dropped int64
	if s.Conns != nil {
		dropped = s.Conns.Dropped.Load()
	}
	cfg := s.Shield.Cfg
	edgeIPs, fp, nodes, online := cfg.EdgeIPs, "", 1, 1
	if s.Ctrl != nil {
		fp = s.Ctrl.Fingerprint
		ns := s.Ctrl.Nodes()
		nodes, online = len(ns), 0
		for _, n := range ns {
			if n.Online {
				online++
			}
		}
		if len(edgeIPs) == 0 {
			edgeIPs = s.Ctrl.EdgeIPs()
		}
	}
	writeJSON(w, map[string]any{
		"role":                cfg.Role,
		"cluster_fingerprint": fp,
		"cluster_addr":        cfg.ClusterAddr,
		"nodes":               nodes,
		"nodes_online":        online,
		"uptime_secs":         int(time.Since(s.started).Seconds()),
		"version":             Version,
		"edge_hostname":       cfg.EdgeHostname,
		"edge_ips":            edgeIPs,
		"tls_mode":            cfg.TLSMode,
		"conns_dropped":       dropped,
		"max_conns_per_ip":    cfg.MaxConnsPerIP,
		"trusted_proxies":     cfg.TrustedProxies,
		"alerts_configured":   s.Shield.AlertsConfigured(),
		"telegram_configured": cfg.TelegramBotToken != "" && cfg.TelegramChatID != "",
		"active_bans":         len(s.Shield.Bans.List(nil)),
		"public_ip":           cfg.PublicIP,
		"fw_active":           s.FW != nil && s.FW.Active(),
		"fw_dropped_packets":  fwPackets(s.FW),
		"fw_dropped_bytes":    fwBytes(s.FW),
		"fw_banned_ips":       fwCount(s.FW),
		"install_repo":        cfg.InstallRepo,
		"cluster_token":       map[bool]string{true: cfg.ClusterToken}[u.IsAdmin()], // admins only
	})
}

var Version = cluster.Version

// ---------- events, bans, rules ----------

func (s *Server) events(w http.ResponseWriter, r *http.Request, u *User) {
	q := r.URL.Query()
	tenant, action, ip := q.Get("tenant"), q.Get("action"), q.Get("ip")
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	writeJSON(w, s.Shield.Stats.Events(limit, func(e stats.Event) bool {
		return u.Can(e.Tenant) && (tenant == "" || e.Tenant == tenant) &&
			(action == "" || e.Action == action) && (ip == "" || e.IP == ip)
	}))
}

func (s *Server) listBans(w http.ResponseWriter, r *http.Request, u *User) {
	tenant := r.URL.Query().Get("tenant")
	writeJSON(w, s.Shield.Bans.List(func(t string) bool {
		if t == "" {
			return u.IsAdmin() && tenant == ""
		}
		return u.Can(t) && (tenant == "" || t == tenant)
	}))
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Tenant, IP, Reason string
		Minutes            int
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || net.ParseIP(in.IP) == nil {
		jsonErr(w, http.StatusBadRequest, "a valid IP is required")
		return
	}
	if (in.Tenant == "" && !u.IsAdmin()) || (in.Tenant != "" && !u.Can(in.Tenant)) {
		jsonErr(w, http.StatusForbidden, "not allowed")
		return
	}
	if in.Minutes <= 0 {
		in.Minutes = 60
	}
	if in.Reason == "" {
		in.Reason = "blocked manually by " + u.Username
	}
	s.Shield.Bans.Add(in.Tenant, in.IP, in.Reason, time.Duration(in.Minutes)*time.Minute)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) removeBan(w http.ResponseWriter, r *http.Request, u *User) {
	tenant, ip := r.URL.Query().Get("tenant"), r.URL.Query().Get("ip")
	if (tenant == "" && !u.IsAdmin()) || (tenant != "" && !u.Can(tenant)) {
		jsonErr(w, http.StatusForbidden, "not allowed")
		return
	}
	writeJSON(w, map[string]bool{"ok": s.Shield.Bans.Remove(tenant, ip)})
}

func (s *Server) wafRules(w http.ResponseWriter, r *http.Request, u *User) {
	type rule struct {
		ID, Category, Desc string
		Score              int
	}
	out := []rule{}
	for _, x := range waf.Rules {
		out = append(out, rule{x.ID, x.Category, x.Desc, x.Score})
	}
	writeJSON(w, out)
}

func (s *Server) testAlert(w http.ResponseWriter, r *http.Request, u *User) {
	if !s.Shield.AlertsConfigured() {
		jsonErr(w, http.StatusBadRequest, "no alert channel set up yet")
		return
	}
	if err := s.Shield.SendAlert("✅ Test alert from your Shieldwall panel. Alerts are working."); err != nil {
		jsonErr(w, http.StatusBadGateway, "sending failed: "+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- cluster nodes ----------

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request, u *User) {
	if s.Ctrl == nil {
		writeJSON(w, []any{})
		return
	}
	writeJSON(w, s.Ctrl.Nodes())
}

func (s *Server) drainNode(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Name  string
		Drain bool
	}
	json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in)
	if s.Ctrl == nil || !s.Ctrl.SetDrain(in.Name, in.Drain) {
		jsonErr(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) removeNode(w http.ResponseWriter, r *http.Request, u *User) {
	if s.Ctrl == nil || !s.Ctrl.Remove(r.URL.Query().Get("name")) {
		jsonErr(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- users ----------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, u *User) {
	writeJSON(w, s.Users.List())
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Username, Password, Role, Email string
		Tenants                         []string
	}
	if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in) != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	for _, t := range in.Tenants {
		if s.Shield.Store.Get(t) == nil {
			jsonErr(w, http.StatusBadRequest, "unknown site: "+t)
			return
		}
	}
	if err := s.Users.Put(in.Username, in.Password, in.Role, in.Email, in.Tenants); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Password != "" {
		s.sess.dropUser(in.Username)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, u *User) {
	name := r.PathValue("name")
	s.sess.dropUser(name)
	writeJSON(w, map[string]bool{"ok": s.Users.Delete(name)})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func fwPackets(f *kernelban.Syncer) int64 {
	if f == nil {
		return 0
	}
	return f.Packets.Load()
}

func fwBytes(f *kernelban.Syncer) int64 {
	if f == nil {
		return 0
	}
	return f.Bytes.Load()
}

func fwCount(f *kernelban.Syncer) int {
	if f == nil {
		return 0
	}
	return f.Count()
}
