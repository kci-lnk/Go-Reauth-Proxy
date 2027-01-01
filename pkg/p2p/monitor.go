package p2p

import (
	"math"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/pion/webrtc/v4"
)

// Viewer is provided by the authenticated bridge, never by the tab.
type Viewer struct{ Name, Principal string }

type Application struct {
	Host  string
	Users uint32
	Rate  uint64
}

func applicationHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// Connection contains no capability, session digest, ICE address or origin URL.
type Connection struct {
	Number                    uint64
	User, Host, State, Reason string
	ChangedAt                 int64
	Direct, Rate              uint64
	RTT                       *uint64
}

// Accounting is per live peer, including all its simultaneous flows. Use
// completed 250 ms buckets so sampling by multiple admins cannot reset speed.
type meter struct {
	number                  uint64
	user, reason, principal string
	changed, preferredUntil time.Time
	total                   uint64
	buckets                 [9]struct {
		tick  int64
		bytes uint64
	}
}

var epoch = time.Now()

func tick(t time.Time) int64 { return int64(t.Sub(epoch) / (250 * time.Millisecond)) }

func (m *meter) add(n uint64, now time.Time) {
	m.total += n
	t := tick(now)
	b := &m.buckets[t%9]
	if b.tick != t {
		b.tick = t
		b.bytes = 0
	}
	b.bytes += n
}

func (m *meter) rate(now time.Time) uint64 {
	var n uint64
	t := tick(now)
	for _, b := range m.buckets {
		if b.tick < t && b.tick >= t-8 {
			n += b.bytes
		}
	}
	return n / 2
}

func (p *Peer) credit(n int64) {
	if n <= 0 {
		return
	}
	p.mu.Lock()
	p.metrics.add(uint64(n), time.Now())
	p.manager.direct.Add(uint64(n))
	p.mu.Unlock()
}

func (p *Peer) native(reason string, remaining int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := &p.metrics
	now := time.Now()
	if remaining <= 0 {
		v.preferredUntil = time.Time{}
		return
	}
	v.preferredUntil = now.Add(time.Duration(min(remaining, 20_000)) * time.Millisecond)
	// Keep the specific reason for a fallback on subsequent native GETs.
	if reason == "page" || v.reason == "" || now.Sub(v.changed) > 20*time.Second {
		v.reason = "native"
		if reason == "page" {
			v.reason = "page"
		}
		v.changed = now
	}
}

func (p *Peer) decision(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.metrics.preferredUntil = time.Time{}
	p.metrics.reason = reason
	p.metrics.changed = time.Now()
}

// Browser hints are limited to the appropriate transitions. Only gateway
// state, never these strings, determines which path is actually active.
func fallbackReason(reason string) string {
	switch reason {
	case "slow", "timeout", "lost", "sequence":
		return reason
	}
	return "takeover"
}

func directRTT(pc *webrtc.PeerConnection) *uint64 {
	if pc == nil || pc.SCTP() == nil || pc.SCTP().Transport() == nil {
		return nil
	}
	transport := pc.SCTP().Transport().ICETransport()
	if transport == nil {
		return nil
	}
	stats, ok := transport.GetSelectedCandidatePairStats()
	if !ok || !(stats.CurrentRoundTripTime > 0) || stats.CurrentRoundTripTime > 60 {
		return nil
	}
	us := uint64(math.Round(stats.CurrentRoundTripTime * 1e6))
	return &us
}

func (m *Manager) Stats() Stats { return m.stats(time.Now()) }

func (m *Manager) stats(now time.Time) Stats {
	// Never hold manager/peer locks while consulting Pion.
	m.mu.Lock()
	peers := make([]*Peer, 0, len(m.peers))
	for _, p := range m.peers {
		peers = append(peers, p)
	}
	m.mu.Unlock()
	var s Stats
	apps := make(map[string]*Application)
	type viewerKey struct{ host, principal string }
	seen := make(map[viewerKey]bool)
	for _, p := range peers {
		p.mu.Lock()
		if p.revoked.Load() || now.UnixMilli() >= p.expires.Load() {
			p.mu.Unlock()
			continue
		}
		s.Peers++
		v := &p.metrics
		c := Connection{
			Number: v.number, User: v.user, Host: applicationHost(p.identity.Host),
			Direct: v.total, Reason: v.reason,
			ChangedAt: v.changed.UnixMilli(), State: "connecting",
		}
		ready := !p.draining && p.ready()
		if ready {
			s.Ready++
			c.State = "idle"
		}
		var direct, https bool
		for _, f := range p.flows {
			switch {
			case f.relay.Load():
				s.TakeoverStreams++
				https = true
			case f.started.Load():
				s.DirectStreams++
				direct = true
			default:
				https = true
			}
		}
		switch {
		case direct && https:
			c.State = "mixed"
		case direct:
			c.State = "direct"
		case https:
			c.State = "https"
		case ready && now.Before(v.preferredUntil):
			c.State = "preferred"
		}
		// Buffered samples from a completed or relayed transfer must not
		// contribute to the live rate when no direct stream remains.
		if direct {
			c.Rate = v.rate(now)
		}
		principal := v.principal
		if principal == "" {
			principal = "session:" + p.identity.Session
		}
		pc := p.pc
		p.mu.Unlock()
		// Only active direct streams count. A connected channel, a native
		// preference, and the tail of a finished transfer are not users.
		if direct {
			app := apps[c.Host]
			if app == nil {
				app = &Application{Host: c.Host}
				apps[c.Host] = app
			}
			key := viewerKey{c.Host, principal}
			if !seen[key] {
				seen[key] = true
				app.Users++
			}
			app.Rate += c.Rate
		}
		if ready {
			c.RTT = directRTT(pc)
		}
		s.Connections = append(s.Connections, c)
	}
	for _, app := range apps {
		s.Applications = append(s.Applications, *app)
	}
	sort.Slice(s.Applications, func(i, j int) bool { return s.Applications[i].Host < s.Applications[j].Host })
	sort.Slice(s.Connections, func(i, j int) bool { return s.Connections[i].Number < s.Connections[j].Number })
	s.DirectBytes = m.direct.Load()
	s.TakeoverBytes = m.relay.Load()
	s.Takeovers = m.takeovers.Load()
	return s
}
