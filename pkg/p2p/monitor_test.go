package p2p

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMonitorRollingRate(t *testing.T) {
	var m meter
	t0 := epoch.Add(time.Second)
	m.add(4096, t0)
	m.add(4096, t0.Add(125*time.Millisecond))
	m.add(1024, t0.Add(time.Second))
	if m.rate(t0) != 0 || m.rate(t0.Add(time.Second)) != 4096 || m.rate(t0.Add(2*time.Second)) != 4608 || m.rate(t0.Add(3*time.Second)) != 512 || m.rate(t0.Add(4*time.Second)) != 0 {
		t.Fatal("not a rolling 2 second average")
	}
	m.add(18, t0.Add(9*time.Second))
	if m.total != 9234 || m.rate(t0.Add(10*time.Second)) != 9 {
		t.Fatal("expired bucket reused")
	}
}

func TestMonitorIsolationAndConcurrentSampling(t *testing.T) {
	m := New()
	defer m.Revoke()
	until := time.Now().Add(time.Minute).UnixMilli()
	id := Binding{"media.example", "private-binding", "http://internal-service"}
	p := m.open(id, until)
	q := m.open(id, until)
	p.metrics.user = "Alice"
	q.metrics.user = "Alice"
	f := &transfer{cancel: func() {}}
	p.flows[1] = f
	if m.Stats().Connections[0].State != "https" {
		t.Fatal("prefix should be HTTPS")
	}
	f.started.Store(true)
	p.decision("switch")
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				p.credit(1024)
				m.Stats()
			}
		}()
	}
	wg.Wait()
	stats := m.Stats()
	a, b := stats.Connections[0], stats.Connections[1]
	if a.Number == b.Number || a.User != "Alice" || a.State != "direct" || a.Reason != "switch" || a.Direct != 2048000 || stats.DirectBytes != a.Direct || b.Direct != 0 || b.State != "connecting" || a.RTT != nil {
		t.Fatalf("wrong per-peer accounting %+v", stats)
	}
	body, _ := json.Marshal(stats)
	for _, secret := range []string{p.key, q.key, id.Route, id.Session} {
		if strings.Contains(string(body), secret) {
			t.Fatal("private details leaked")
		}
	}
	p.flows[2] = &transfer{cancel: func() {}}
	if m.Stats().Connections[0].State != "mixed" {
		t.Fatal("concurrent paths")
	}
	f.relay.Store(true)
	p.decision(fallbackReason("slow"))
	p.native("untrusted", 1<<52)
	if time.Until(p.metrics.preferredUntil) > 20*time.Second {
		t.Fatal("unbounded preference")
	}
	p.native("", 0)
	if !p.metrics.preferredUntil.IsZero() {
		t.Fatal("network change retained preference")
	}
	a = m.Stats().Connections[0]
	if a.State != "https" || a.Reason != "slow" || fallbackReason("user text") != "takeover" {
		t.Fatal("invalid takeover snapshot")
	}
	p.close()
	if m.Stats().Peers != 1 || m.Stats().Connections[0].Number != b.Number {
		t.Fatal("closed peer retained")
	}
}

func TestMonitorActiveApplications(t *testing.T) {
	m := New()
	defer m.Revoke()
	now := time.Now().Add(time.Second)
	add := func(host, session, principal string, n int64, active bool) *Peer {
		p := m.open(Binding{host, session, "internal"}, time.Now().Add(time.Minute).UnixMilli())
		p.metrics.user = "Same name"
		p.metrics.principal = principal
		p.metrics.add(uint64(n), now.Add(-500*time.Millisecond))
		if active {
			f := &transfer{cancel: func() {}}
			f.started.Store(true)
			p.flows[1] = f
		}
		return p
	}
	first := add("Media.example:443", "s1", "owner-key", 1024, true)
	first.flows[2] = &transfer{cancel: func() {}}
	add("media.example", "s2", "owner-key", 2048, true)
	add("media.example", "s3", "another-key", 4096, true)
	add("media.example", "s4", "idle", 16384, false)
	relay := add("media.example", "s5", "relay", 16384, true)
	relay.flows[1].relay.Store(true)
	add("files.example", "s1", "owner-key", 1024, true)
	add("legacy.example", "s6", "", 1024, true)
	add("legacy.example", "s6", "", 1024, true)
	snap := m.stats(now)
	for _, c := range snap.Connections {
		if c.State != "direct" && c.State != "mixed" && c.Rate != 0 {
			t.Fatalf("inactive connection still contributing speed: %+v", c)
		}
	}
	want := []Application{{"files.example", 1, 512}, {"legacy.example", 1, 1024}, {"media.example", 2, 3584}}
	if len(snap.Applications) != len(want) {
		t.Fatalf("%+v", snap)
	}
	for i, a := range want {
		if snap.Applications[i] != a {
			t.Fatalf("got %+v, want %+v", snap.Applications, want)
		}
	}
	body, _ := json.Marshal(snap.Applications)
	for _, private := range []string{"owner-key", "another-key", "Same name", "internal"} {
		if strings.Contains(string(body), private) {
			t.Fatal("leaked private field")
		}
	}
	first.flows[1].relay.Store(true)
	if a := m.stats(now).Applications[2]; a.Users != 2 || a.Rate != 3072 {
		t.Fatalf("bad relay accounting %+v", a)
	}
	m.Revoke()
	if len(m.stats(now).Applications) != 0 {
		t.Fatal("stale application data")
	}
}
