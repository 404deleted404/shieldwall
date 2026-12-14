// Package limiter provides sharded per-key token buckets, a ban list and
// per-IP connection counting. Everything is in memory and self-cleaning, so a
// flood of unique IPs can't grow memory without bound.
package limiter

import (
	"encoding/json"
	"hash/fnv"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const shards = 64

type bucket struct {
	tokens     float64
	last       time.Time
	violations int
	violWindow time.Time
}

type shard struct {
	mu sync.Mutex
	m  map[string]*bucket
}

// Buckets is a set of token buckets keyed by string (tenant|ip|path).
type Buckets struct {
	sh      [shards]shard
	maxKeys int // per shard
}

func NewBuckets(maxKeysTotal int) *Buckets {
	b := &Buckets{maxKeys: maxKeysTotal/shards + 1}
	for i := range b.sh {
		b.sh[i].m = make(map[string]*bucket)
	}
	go b.janitor()
	return b
}

func idx(key string) int {
	h := fnv.New32a()
	h.Write([]byte(key))
	return int(h.Sum32() % shards)
}

// Allow takes one token. It returns whether the request is allowed and, when
// denied, how many violations this key has racked up in the last minute.
func (b *Buckets) Allow(key string, rps float64, burst int) (ok bool, violations int) {
	now := time.Now()
	s := &b.sh[idx(key)]
	s.mu.Lock()
	defer s.mu.Unlock()
	bk := s.m[key]
	if bk == nil {
		if len(s.m) >= b.maxKeys {
			// Under a huge random-IP flood: evict an arbitrary entry.
			for k := range s.m {
				delete(s.m, k)
				break
			}
		}
		bk = &bucket{tokens: float64(burst), last: now}
		s.m[key] = bk
	}
	bk.tokens += now.Sub(bk.last).Seconds() * rps
	if bk.tokens > float64(burst) {
		bk.tokens = float64(burst)
	}
	bk.last = now
	if bk.tokens >= 1 {
		bk.tokens--
		return true, 0
	}
	if now.Sub(bk.violWindow) > time.Minute {
		bk.violWindow = now
		bk.violations = 0
	}
	bk.violations++
	return false, bk.violations
}

func (b *Buckets) janitor() {
	for range time.Tick(time.Minute) {
		cut := time.Now().Add(-5 * time.Minute)
		for i := range b.sh {
			s := &b.sh[i]
			s.mu.Lock()
			for k, bk := range s.m {
				if bk.last.Before(cut) {
					delete(s.m, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

// Ban is one temporary or manual block.
type Ban struct {
	IP      string    `json:"ip"`
	Tenant  string    `json:"tenant"` // "" = all tenants
	Reason  string    `json:"reason"`
	Until   time.Time `json:"until"`
	Created time.Time `json:"created"`
	// Auto bans (flood/rate abuse) are also dropped by the server firewall.
	Auto bool `json:"auto,omitempty"`
}

type Bans struct {
	mu sync.RWMutex
	m  map[string]Ban // key: tenant|ip
	// OnAdd lets a cluster node forward its auto-bans to the controller.
	OnAdd   func(Ban)
	version int64
}

func NewBans() *Bans {
	b := &Bans{m: map[string]Ban{}}
	go func() {
		for range time.Tick(30 * time.Second) {
			now := time.Now()
			b.mu.Lock()
			for k, v := range b.m {
				if now.After(v.Until) {
					delete(b.m, k)
				}
			}
			b.mu.Unlock()
		}
	}()
	return b
}

func (b *Bans) Add(tenant, ip, reason string, d time.Duration) {
	b.add(Ban{IP: ip, Tenant: tenant, Reason: reason, Until: time.Now().Add(d), Created: time.Now()})
}

// AddAuto records an automatic ban (eligible for firewall-level dropping).
func (b *Bans) AddAuto(tenant, ip, reason string, d time.Duration) {
	b.add(Ban{IP: ip, Tenant: tenant, Reason: reason, Until: time.Now().Add(d), Created: time.Now(), Auto: true})
}

func (b *Bans) add(ban Ban) {
	b.Put(ban)
	if b.OnAdd != nil {
		b.OnAdd(ban)
	}
}

// Put stores a ban as-is (used when merging bans from other servers).
func (b *Bans) Put(ban Ban) {
	b.mu.Lock()
	b.m[ban.Tenant+"|"+ban.IP] = ban
	b.version++
	b.mu.Unlock()
}

// ReplaceAll sets the ban list to exactly `list` plus `keep` (bans this node
// created that the controller hasn't confirmed yet).
func (b *Bans) ReplaceAll(list, keep []Ban) {
	m := make(map[string]Ban, len(list)+len(keep))
	for _, v := range list {
		m[v.Tenant+"|"+v.IP] = v
	}
	for _, v := range keep {
		m[v.Tenant+"|"+v.IP] = v
	}
	b.mu.Lock()
	b.m = m
	b.version++
	b.mu.Unlock()
}

func (b *Bans) Remove(tenant, ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := tenant + "|" + ip
	_, ok := b.m[k]
	delete(b.m, k)
	b.version++
	return ok
}

// Banned checks both the tenant-specific and the global ("") ban.
func (b *Bans) Banned(tenant, ip string) (Ban, bool) {
	now := time.Now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if v, ok := b.m[tenant+"|"+ip]; ok && now.Before(v.Until) {
		return v, true
	}
	if v, ok := b.m["|"+ip]; ok && now.Before(v.Until) {
		return v, true
	}
	return Ban{}, false
}

// List returns active bans, optionally filtered to some tenants.
func (b *Bans) List(allowed func(tenant string) bool) []Ban {
	now := time.Now()
	b.mu.RLock()
	out := []Ban{}
	for _, v := range b.m {
		if now.Before(v.Until) && (allowed == nil || allowed(v.Tenant)) {
			out = append(out, v)
		}
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// ConnLimiter wraps a listener and caps simultaneous connections per IP,
// which blunts slowloris and connection-exhaustion floods.
type ConnLimiter struct {
	net.Listener
	Max     int
	Exempt  func(ip string) bool // e.g. Cloudflare edge IPs
	mu      sync.Mutex
	counts  map[string]int
	Dropped atomic.Int64
}

func NewConnLimiter(l net.Listener, max int) *ConnLimiter {
	return &ConnLimiter{Listener: l, Max: max, counts: map[string]int{}}
}

func (c *ConnLimiter) Accept() (net.Conn, error) {
	for {
		conn, err := c.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if c.Exempt != nil && c.Exempt(ip) {
			return conn, nil
		}
		c.mu.Lock()
		if c.Max > 0 && c.counts[ip] >= c.Max {
			c.mu.Unlock()
			c.Dropped.Add(1)
			conn.Close()
			continue
		}
		c.counts[ip]++
		c.mu.Unlock()
		return &trackedConn{Conn: conn, ip: ip, l: c}, nil
	}
}

type trackedConn struct {
	net.Conn
	ip   string
	l    *ConnLimiter
	once sync.Once
}

func (t *trackedConn) Close() error {
	t.once.Do(func() {
		t.l.mu.Lock()
		t.l.counts[t.ip]--
		if t.l.counts[t.ip] <= 0 {
			delete(t.l.counts, t.ip)
		}
		t.l.mu.Unlock()
	})
	return t.Conn.Close()
}

// Persist saves active bans to path every 10 seconds (when changed) and loads
// them now, so bans survive restarts of a standalone server or controller.
func (b *Bans) Persist(path string) {
	if data, err := os.ReadFile(path); err == nil {
		var list []Ban
		if json.Unmarshal(data, &list) == nil {
			now := time.Now()
			b.mu.Lock()
			for _, v := range list {
				if now.Before(v.Until) {
					b.m[v.Tenant+"|"+v.IP] = v
				}
			}
			b.mu.Unlock()
		}
	}
	go func() {
		var saved int64 = -1
		for range time.Tick(10 * time.Second) {
			b.mu.RLock()
			v := b.version
			b.mu.RUnlock()
			if v == saved {
				continue
			}
			data, _ := json.Marshal(b.List(nil))
			if os.WriteFile(path+".tmp", data, 0o600) == nil && os.Rename(path+".tmp", path) == nil {
				saved = v
			}
		}
	}()
}

// Version changes whenever the ban list changes.
func (b *Bans) Version() int64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.version
}
