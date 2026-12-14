// Package stats keeps per-tenant traffic analytics in memory: live RPS,
// per-minute history for 24h, top talkers and a security event log.
package stats

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Action names used across the proxy and panel.
const (
	Allowed         = "allowed"
	BlockedWAF      = "waf"
	BlockedRate     = "rate_limit"
	BlockedBan      = "banned"
	BlockedIP       = "ip_rule"
	BlockedCountry  = "country"
	BlockedProtocol = "protocol"
	BlockedCustom   = "custom_rule"
	Challenged      = "challenged"
	ChallengePassed = "challenge_passed"
	LoggedWAF       = "waf_logged"
	OriginError     = "origin_error"
)

const minutes = 24 * 60

type minute struct {
	ts      int64 // unix minute
	total   int64
	blocked int64
	chall   int64
	bytes   int64
}

type Tenant struct {
	mu        sync.Mutex
	hist      [minutes]minute
	secs      [10]struct{ ts, n int64 }
	actions   map[string]int64
	topIPs    map[string]int64
	topPaths  map[string]int64
	topCtry   map[string]int64
	topStatus map[int]int64
	windowAt  time.Time
	total     atomic.Int64

	// Set on the controller for data imported from a node.
	remote    bool
	remoteRPS float64
	remoteAt  time.Time
}

func newTenant() *Tenant {
	t := &Tenant{}
	t.resetTops()
	return t
}

func (t *Tenant) resetTops() {
	t.actions = map[string]int64{}
	t.topIPs = map[string]int64{}
	t.topPaths = map[string]int64{}
	t.topCtry = map[string]int64{}
	t.topStatus = map[int]int64{}
	t.windowAt = time.Now()
}

const maxTopKeys = 5000

func bump[K comparable](m map[K]int64, k K) {
	if _, ok := m[k]; !ok && len(m) >= maxTopKeys {
		return
	}
	m[k]++
}

// Record counts one request.
func (t *Tenant) Record(action, ip, path, country string, status int, bytes int64) {
	now := time.Now()
	sec, min := now.Unix(), now.Unix()/60
	t.total.Add(1)
	t.mu.Lock()
	defer t.mu.Unlock()

	s := &t.secs[sec%10]
	if s.ts != sec {
		s.ts, s.n = sec, 0
	}
	s.n++

	m := &t.hist[min%minutes]
	if m.ts != min {
		*m = minute{ts: min}
	}
	m.total++
	m.bytes += bytes
	switch action {
	case Allowed, LoggedWAF, ChallengePassed, OriginError:
	case Challenged:
		m.chall++
	default:
		m.blocked++
	}

	// "Top" tables cover a rolling hour.
	if now.Sub(t.windowAt) > time.Hour {
		t.resetTops()
	}
	t.actions[action]++
	bump(t.topIPs, ip)
	if len(path) > 120 {
		path = path[:120]
	}
	bump(t.topPaths, path)
	if country != "" {
		bump(t.topCtry, country)
	}
	if status > 0 {
		bump(t.topStatus, status)
	}
}

// RPS averages the last 5 complete seconds.
func (t *Tenant) RPS() float64 {
	now := time.Now().Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.remote {
		if time.Since(t.remoteAt) > 15*time.Second {
			return 0
		}
		return t.remoteRPS
	}
	var n int64
	for i := int64(1); i <= 5; i++ {
		s := t.secs[(now-i)%10]
		if s.ts == now-i {
			n += s.n
		}
	}
	return float64(n) / 5
}

// CurrentSecondCount is used for fast attack detection.
func (t *Tenant) LastSecond() int64 {
	now := time.Now().Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.secs[(now-1)%10]
	if s.ts == now-1 {
		return s.n
	}
	return 0
}

type Point struct {
	T          int64 `json:"t"` // unix seconds (start of bucket)
	Total      int64 `json:"total"`
	Blocked    int64 `json:"blocked"`
	Challenged int64 `json:"challenged"`
	Bytes      int64 `json:"bytes"`
}

type KV struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type Summary struct {
	RPS        float64          `json:"rps"`
	Series     []Point          `json:"series"`
	Actions    map[string]int64 `json:"actions"`
	TopIPs     []KV             `json:"top_ips"`
	TopPaths   []KV             `json:"top_paths"`
	TopCountry []KV             `json:"top_countries"`
	Status     []KV             `json:"status_codes"`
	Totals     Point            `json:"totals"`
}

// Summary returns a series covering `span` grouped into `step`-sized buckets.
func (t *Tenant) Summary(span, step time.Duration) Summary {
	rps := t.RPS()
	now := time.Now().Unix() / 60
	spanM, stepM := int64(span/time.Minute), int64(step/time.Minute)
	if spanM > minutes {
		spanM = minutes
	}
	if stepM < 1 {
		stepM = 1
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := Summary{RPS: rps, Actions: map[string]int64{}}
	start := now - spanM + 1
	start -= ((start % stepM) + stepM) % stepM
	for b := start; b <= now; b += stepM {
		p := Point{T: b * 60}
		for m := b; m < b+stepM && m <= now; m++ {
			h := t.hist[((m%minutes)+minutes)%minutes]
			if h.ts == m {
				p.Total += h.total
				p.Blocked += h.blocked
				p.Challenged += h.chall
				p.Bytes += h.bytes
			}
		}
		out.Totals.Total += p.Total
		out.Totals.Blocked += p.Blocked
		out.Totals.Challenged += p.Challenged
		out.Totals.Bytes += p.Bytes
		out.Series = append(out.Series, p)
	}
	for k, v := range t.actions {
		out.Actions[k] = v
	}
	out.TopIPs = top(t.topIPs, 10)
	out.TopPaths = top(t.topPaths, 10)
	out.TopCountry = top(t.topCtry, 10)
	sm := map[string]int64{}
	for k, v := range t.topStatus {
		sm[itoa(k)] = v
	}
	out.Status = top(sm, 10)
	return out
}

func itoa(i int) string {
	b := [8]byte{}
	n := len(b)
	for i > 0 || n == len(b) {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func top(m map[string]int64, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Event is one security-relevant request, shown in the panel's event log.
type Event struct {
	Time    time.Time `json:"time"`
	Tenant  string    `json:"tenant"`
	IP      string    `json:"ip"`
	Country string    `json:"country"`
	Method  string    `json:"method"`
	Host    string    `json:"host"`
	Path    string    `json:"path"`
	UA      string    `json:"user_agent"`
	Action  string    `json:"action"`
	Detail  string    `json:"detail"`
	Rules   []string  `json:"rules,omitempty"`
	Score   int       `json:"score,omitempty"`
	Node    string    `json:"node,omitempty"`
	Seq     int64     `json:"seq"`
}

type Registry struct {
	mu      sync.RWMutex
	tenants map[string]*Tenant

	evMu   sync.Mutex
	events []Event
	evNext int
	evFull bool
	evSeq  int64

	rmu    sync.RWMutex
	remote map[string]map[string]*Tenant // node -> tenant -> stats
}

const maxEvents = 5000

func NewRegistry() *Registry {
	return &Registry{tenants: map[string]*Tenant{}, events: make([]Event, maxEvents),
		remote: map[string]map[string]*Tenant{}}
}

func (r *Registry) For(id string) *Tenant {
	r.mu.RLock()
	t := r.tenants[id]
	r.mu.RUnlock()
	if t != nil {
		return t
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t = r.tenants[id]; t == nil {
		t = newTenant()
		r.tenants[id] = t
	}
	return t
}

// Event log: identical events from one IP within a second are folded so an
// attack can't flush the log in an instant.
func (r *Registry) AddEvent(e Event) {
	if len(e.Path) > 300 {
		e.Path = e.Path[:300]
	}
	if len(e.UA) > 200 {
		e.UA = e.UA[:200]
	}
	r.evMu.Lock()
	defer r.evMu.Unlock()
	prev := (r.evNext - 1 + maxEvents) % maxEvents
	if p := r.events[prev]; !p.Time.IsZero() && p.IP == e.IP && p.Action == e.Action &&
		p.Tenant == e.Tenant && e.Time.Sub(p.Time) < time.Second {
		return
	}
	r.evSeq++
	e.Seq = r.evSeq
	r.events[r.evNext] = e
	r.evNext = (r.evNext + 1) % maxEvents
	if r.evNext == 0 {
		r.evFull = true
	}
}

// Events returns newest first, filtered.
func (r *Registry) Events(limit int, keep func(Event) bool) []Event {
	r.evMu.Lock()
	defer r.evMu.Unlock()
	out := []Event{}
	n := r.evNext
	if r.evFull {
		n = maxEvents
	}
	for i := 0; i < n && len(out) < limit; i++ {
		e := r.events[(r.evNext-1-i+maxEvents)%maxEvents]
		if keep == nil || keep(e) {
			out = append(out, e)
		}
	}
	return out
}

// EventsAfter returns events with Seq > seq, oldest first (for node → controller sync).
func (r *Registry) EventsAfter(seq int64, max int) []Event {
	r.evMu.Lock()
	defer r.evMu.Unlock()
	out := []Event{}
	for _, e := range r.events {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// ---------- cluster: export on nodes, import + merge on the controller ----------

type MinuteRec struct {
	T, Total, Blocked, Chall, Bytes int64
}

// Snapshot is what a node reports for one site every sync.
type Snapshot struct {
	Minutes   []MinuteRec      `json:"m"`
	RPS       float64          `json:"rps"`
	Actions   map[string]int64 `json:"a"`
	TopIPs    map[string]int64 `json:"ip"`
	TopPaths  map[string]int64 `json:"p"`
	TopCtry   map[string]int64 `json:"c"`
	TopStatus map[string]int64 `json:"s"`
}

func topMap(m map[string]int64, n int) map[string]int64 {
	out := map[string]int64{}
	for _, kv := range top(m, n) {
		out[kv.Key] = kv.Count
	}
	return out
}

// Export returns the last few minutes plus rolling top lists.
func (t *Tenant) Export() Snapshot {
	rps := t.RPS()
	now := time.Now().Unix() / 60
	t.mu.Lock()
	defer t.mu.Unlock()
	s := Snapshot{RPS: rps}
	for m := now - 3; m <= now; m++ {
		h := t.hist[m%minutes]
		if h.ts == m {
			s.Minutes = append(s.Minutes, MinuteRec{m, h.total, h.blocked, h.chall, h.bytes})
		}
	}
	s.Actions = map[string]int64{}
	for k, v := range t.actions {
		s.Actions[k] = v
	}
	s.TopIPs = topMap(t.topIPs, 100)
	s.TopPaths = topMap(t.topPaths, 100)
	s.TopCtry = topMap(t.topCtry, 100)
	st := map[string]int64{}
	for k, v := range t.topStatus {
		st[itoa(k)] = v
	}
	s.TopStatus = st
	return s
}

func (t *Tenant) importSnap(s Snapshot) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.remote = true
	t.remoteRPS = s.RPS
	t.remoteAt = time.Now()
	for _, m := range s.Minutes {
		t.hist[m.T%minutes] = minute{ts: m.T, total: m.Total, blocked: m.Blocked, chall: m.Chall, bytes: m.Bytes}
	}
	t.actions, t.topIPs, t.topPaths, t.topCtry = s.Actions, s.TopIPs, s.TopPaths, s.TopCtry
	t.topStatus = map[int]int64{}
	for k, v := range s.TopStatus {
		n := 0
		for _, c := range k {
			n = n*10 + int(c-'0')
		}
		t.topStatus[n] = v
	}
	for _, mp := range []*map[string]int64{&t.actions, &t.topIPs, &t.topPaths, &t.topCtry} {
		if *mp == nil {
			*mp = map[string]int64{}
		}
	}
}

// Import stores a node's snapshot for a site.
func (r *Registry) Import(node, tenant string, s Snapshot) {
	r.rmu.Lock()
	m := r.remote[node]
	if m == nil {
		m = map[string]*Tenant{}
		r.remote[node] = m
	}
	t := m[tenant]
	if t == nil {
		t = newTenant()
		m[tenant] = t
	}
	r.rmu.Unlock()
	t.importSnap(s)
}

// DropNode forgets a removed node's stats.
func (r *Registry) DropNode(node string) {
	r.rmu.Lock()
	delete(r.remote, node)
	r.rmu.Unlock()
}

func (r *Registry) all(id string) []*Tenant {
	out := []*Tenant{r.For(id)}
	r.rmu.RLock()
	for _, m := range r.remote {
		if t := m[id]; t != nil {
			out = append(out, t)
		}
	}
	r.rmu.RUnlock()
	return out
}

// ClusterRate is requests/sec for a site across this server and all nodes.
// Local uses the last full second (fast reaction); nodes use their 5s average.
func (r *Registry) ClusterRate(id string) float64 {
	ts := r.all(id)
	rate := float64(ts[0].LastSecond())
	for _, t := range ts[1:] {
		rate += t.RPS()
	}
	return rate
}

// Summary merges this server's stats for a site with every node's.
func (r *Registry) Summary(id string, span, step time.Duration) Summary {
	ts := r.all(id)
	out := Summary{Actions: map[string]int64{}}
	series := map[int64]*Point{}
	var order []int64
	ips, paths, ctry, status := map[string]int64{}, map[string]int64{}, map[string]int64{}, map[string]int64{}
	for _, t := range ts {
		s := t.Summary(span, step)
		out.RPS += s.RPS
		for _, p := range s.Series {
			q := series[p.T]
			if q == nil {
				q = &Point{T: p.T}
				series[p.T] = q
				order = append(order, p.T)
			}
			q.Total += p.Total
			q.Blocked += p.Blocked
			q.Challenged += p.Challenged
			q.Bytes += p.Bytes
		}
		t.mu.Lock()
		for k, v := range t.actions {
			out.Actions[k] += v
		}
		for k, v := range t.topIPs {
			ips[k] += v
		}
		for k, v := range t.topPaths {
			paths[k] += v
		}
		for k, v := range t.topCtry {
			ctry[k] += v
		}
		for k, v := range t.topStatus {
			status[itoa(k)] += v
		}
		t.mu.Unlock()
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	for _, k := range order {
		p := *series[k]
		out.Series = append(out.Series, p)
		out.Totals.Total += p.Total
		out.Totals.Blocked += p.Blocked
		out.Totals.Challenged += p.Challenged
		out.Totals.Bytes += p.Bytes
	}
	out.TopIPs, out.TopPaths, out.TopCountry, out.Status = top(ips, 10), top(paths, 10), top(ctry, 10), top(status, 10)
	return out
}

// NodeSiteRPS returns per-node RPS for every site (panel's Nodes page).
func (r *Registry) NodeRPS(node string) float64 {
	r.rmu.RLock()
	defer r.rmu.RUnlock()
	var sum float64
	for _, t := range r.remote[node] {
		sum += t.RPS()
	}
	return sum
}

// LocalRPS sums this server's own RPS across sites.
func (r *Registry) LocalRPS() float64 {
	r.mu.RLock()
	list := make([]*Tenant, 0, len(r.tenants))
	for _, t := range r.tenants {
		list = append(list, t)
	}
	r.mu.RUnlock()
	var sum float64
	for _, t := range list {
		sum += t.RPS()
	}
	return sum
}

// Tenants lists site IDs with local stats (used by nodes when reporting).
func (r *Registry) TenantIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.tenants))
	for k := range r.tenants {
		out = append(out, k)
	}
	return out
}

// ClusterRPS is a site's requests/sec summed over every server.
func (r *Registry) ClusterRPS(id string) float64 {
	var sum float64
	for _, t := range r.all(id) {
		sum += t.RPS()
	}
	return sum
}
