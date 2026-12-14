// Package kernelban pushes banned IPs into the server firewall (nftables) so
// their packets to the web ports are dropped in the kernel, before Shieldwall
// spends any CPU or bandwidth on them. During a flood, an auto-banned bot then
// costs almost nothing.
//
// It needs the sets and rules that deploy/l4-harden.sh creates (table
// "inet shieldwall", sets sw_ban4/sw_ban6, counter sw_dropped) and the
// CAP_NET_ADMIN capability (granted in shieldwall.service). Without them it
// logs once and keeps checking; normal (application-level) bans still work.
//
// Which bans go to the firewall: automatic flood/rate bans and network-wide
// bans. A manual ban for a single site stays at the application level, since a
// firewall drop would block that IP from every site on the server.
// Only ports 80/443 are dropped, so SSH and the panel stay reachable.
package kernelban

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shieldwall/internal/limiter"
)

const (
	table   = "inet shieldwall"
	maxSize = 500000
	// A documentation-range address kept in the set. If it disappears, the
	// firewall was reloaded and the whole list is restored immediately.
	canary = "192.0.2.254"
)

type Syncer struct {
	Bans   *limiter.Bans
	Exempt func(ip string) bool // trusted proxies etc.

	mu      sync.Mutex
	applied map[string]time.Time // ip -> until
	ok      atomic.Bool
	warned  bool
	lastVer int64

	Packets atomic.Int64
	Bytes   atomic.Int64
}

// Start launches the background sync loop.
func Start(bans *limiter.Bans, exempt func(string) bool) *Syncer {
	s := &Syncer{Bans: bans, Exempt: exempt, applied: map[string]time.Time{}, lastVer: -1}
	go s.loop()
	return s
}

// Active reports whether firewall dropping is working on this server.
func (s *Syncer) Active() bool { return s.ok.Load() }

// Count is how many IPs are currently in the firewall drop list.
func (s *Syncer) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.applied)
}

func (s *Syncer) loop() {
	tick := time.NewTicker(2 * time.Second)
	lastFull := time.Time{}
	for range tick.C {
		if !s.available() {
			continue
		}
		full := time.Since(lastFull) > 5*time.Minute ||
			exec.Command("nft", "get", "element", table, "sw_ban4", "{ "+canary+" }").Run() != nil
		ver := s.Bans.Version()
		if full || ver != s.lastVer {
			if err := s.sync(full); err != nil {
				log.Printf("kernelban: %v", err)
				lastFull = time.Time{} // force a full resync next time
				continue
			}
			s.lastVer = ver
			if full {
				lastFull = time.Now()
			}
		}
		s.readCounter()
	}
}

func (s *Syncer) available() bool {
	err := exec.Command("nft", "list", "set", table, "sw_ban4").Run()
	if err != nil {
		if s.ok.Load() || !s.warned {
			log.Printf("kernelban: firewall drop list not available (%v). Banned IPs are still blocked by Shieldwall itself. Re-run the installer to enable it.", err)
			s.warned = true
		}
		s.ok.Store(false)
		s.mu.Lock()
		s.applied = map[string]time.Time{}
		s.mu.Unlock()
		return false
	}
	if !s.ok.Load() {
		log.Printf("kernelban: firewall drop list active — auto-banned IPs are dropped in the kernel")
		s.lastVer = -1
	}
	s.ok.Store(true)
	return true
}

func (s *Syncer) eligible(b limiter.Ban) bool {
	if !(b.Auto || b.Tenant == "") {
		return false
	}
	ip := net.ParseIP(b.IP)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return false
	}
	return s.Exempt == nil || !s.Exempt(b.IP)
}

// sync brings the nftables sets in line with the ban list. A full sync
// flushes and re-adds everything (recovers from firewall reloads).
func (s *Syncer) sync(full bool) error {
	now := time.Now()
	want := map[string]time.Time{}
	for _, b := range s.Bans.List(nil) {
		if s.eligible(b) && b.Until.After(now.Add(2*time.Second)) {
			if cur, ok := want[b.IP]; !ok || b.Until.After(cur) {
				want[b.IP] = b.Until
			}
			if len(want) >= maxSize {
				break
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var script bytes.Buffer
	var add4, add6, del4, del6 []string
	elem := func(ip string, until time.Time) string {
		secs := int(until.Sub(now).Seconds())
		if secs < 1 {
			secs = 1
		}
		return ip + " timeout " + strconv.Itoa(secs) + "s"
	}
	if full {
		script.WriteString("flush set " + table + " sw_ban4\nflush set " + table + " sw_ban6\n")
		script.WriteString("add element " + table + " sw_ban4 { " + canary + " }\n")
		for ip, until := range want {
			if strings.Contains(ip, ":") {
				add6 = append(add6, elem(ip, until))
			} else {
				add4 = append(add4, elem(ip, until))
			}
		}
	} else {
		for ip, until := range want {
			if cur, ok := s.applied[ip]; ok && !until.After(cur.Add(time.Minute)) {
				continue
			}
			if _, ok := s.applied[ip]; ok { // longer ban: replace
				if strings.Contains(ip, ":") {
					del6 = append(del6, ip)
				} else {
					del4 = append(del4, ip)
				}
			}
			if strings.Contains(ip, ":") {
				add6 = append(add6, elem(ip, until))
			} else {
				add4 = append(add4, elem(ip, until))
			}
		}
		for ip := range s.applied {
			if _, ok := want[ip]; !ok && s.applied[ip].After(now) { // unbanned early
				if strings.Contains(ip, ":") {
					del6 = append(del6, ip)
				} else {
					del4 = append(del4, ip)
				}
			}
		}
	}
	// Deletes go in their own run: deleting an element the kernel already
	// expired is an error and would abort the whole batch.
	if len(del4)+len(del6) > 0 {
		var d bytes.Buffer
		writeBatches(&d, "delete", "sw_ban4", del4)
		writeBatches(&d, "delete", "sw_ban6", del6)
		runNft(d.Bytes()) // errors here are harmless
	}
	writeBatches(&script, "add", "sw_ban4", add4)
	writeBatches(&script, "add", "sw_ban6", add6)
	if script.Len() > 0 {
		if out, err := runNft(script.Bytes()); err != nil {
			return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	s.applied = want
	return nil
}

func writeBatches(b *bytes.Buffer, verb, set string, items []string) {
	for i := 0; i < len(items); i += 1000 {
		j := i + 1000
		if j > len(items) {
			j = len(items)
		}
		fmt.Fprintf(b, "%s element %s %s { %s }\n", verb, table, set, strings.Join(items[i:j], ", "))
	}
}

func runNft(script []byte) ([]byte, error) {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewReader(script)
	return cmd.CombinedOutput()
}

func (s *Syncer) readCounter() {
	out, err := exec.Command("nft", "list", "counter", table, "sw_dropped").Output()
	if err != nil {
		return
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "packets":
			if n, err := strconv.ParseInt(f[i+1], 10, 64); err == nil {
				s.Packets.Store(n)
			}
		case "bytes":
			if n, err := strconv.ParseInt(f[i+1], 10, 64); err == nil {
				s.Bytes.Store(n)
			}
		}
	}
}
