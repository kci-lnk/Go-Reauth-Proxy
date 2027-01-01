package p2p

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAdaptiveHTTPS(t *testing.T) {
	for _, tc := range []struct{ name, command, token string }{
		{"prefer tunnel", "stay", "valid"},
		{"late switch, channel closed", "switch", "valid"},
		{"wrong token", "cancel", "other"},
		{"lost feedback", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			defer m.Revoke()
			p := m.open(Binding{"app", "id", "route"}, time.Now().Add(time.Minute).UnixMilli())
			f := &transfer{token: "valid", adaptive: true, events: make(chan control, 2)}
			if tc.command != "" {
				f.events <- control{Type: tc.command, Token: tc.token}
			}
			raw := bytes.Repeat([]byte("0123456789abcdefg"), 65536)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var out bytes.Buffer
			if err := p.startHTTP(ctx, f, bytes.NewReader(raw), &out, int64(len(raw))); err != nil {
				t.Fatal(err)
			}
			var decoded bytes.Buffer
			for out.Len() > 0 {
				if out.Len() < 8 {
					t.Fatal("truncated header")
				}
				n := int(binary.BigEndian.Uint32(out.Next(4)))
				if n <= 4 || n > httpBlock+4 || n > out.Len() {
					t.Fatalf("invalid length %d", n)
				}
				decoded.Write(out.Next(n)[4:])
			}
			if !bytes.Equal(decoded.Bytes(), raw) || f.start != int64(len(raw)) {
				t.Fatal("HTTPS payload changed")
			}
			if m.Stats().DirectBytes != 0 || m.Stats().Takeovers != 0 {
				t.Fatal("wrong path accounting")
			}
		})
	}
}

func TestAdaptiveTransferStopsOnCancellationAndTruncation(t *testing.T) {
	m := New()
	defer m.Revoke()
	p := m.open(Binding{"app", "id", "route"}, time.Now().Add(time.Minute).UnixMilli())
	f := &transfer{token: "ok", events: make(chan control, 1)}
	if err := p.startHTTP(context.Background(), f, bytes.NewBufferString("a"), io.Discard, 10); err == nil {
		t.Fatal("short read accepted")
	}
	f.events <- control{Token: "ok", Type: "cancel"}
	if err := p.startHTTP(context.Background(), f, bytes.NewBufferString("b"), io.Discard, 10); err != context.Canceled {
		t.Fatal("cancel ignored")
	}
}

func TestAdaptiveTakeoverUsesAbsoluteOffset(t *testing.T) {
	m := New()
	defer m.Revoke()
	p := m.open(Binding{"app", "id", "route"}, time.Now().Add(time.Minute).UnixMilli())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f := &transfer{id: 1, token: "token", claim: make(chan handover), done: make(chan struct{}), cancel: cancel, start: 2*window + 37}
	p.flows[1] = f
	result := make(chan error, 1)
	go func() { result <- p.pump(ctx, f, bytes.NewBufferString("tail"), f.start+4) }()
	w := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, "POST", "https://app.example/", nil)
	p.Takeover(w, req, control{ID: 1, Token: "token", Offset: f.start})
	if err := <-result; err != nil || w.Body.String() != "tail" || w.Header().Get("X-Fn-Offset") != "2097189" {
		t.Fatalf("unexpected tail %v", err)
	}
	stats := m.Stats()
	if stats.DirectBytes != 0 || stats.TakeoverBytes != 4 || stats.Takeovers != 1 {
		t.Fatal("counted HTTPS prefix twice")
	}
}

func TestAdaptiveHistoryScope(t *testing.T) {
	m := New()
	defer m.Revoke()
	id := Binding{"host", "login", "route"}
	now := time.Now()
	until := now.Add(time.Minute).UnixMilli()
	p := m.open(id, until)
	check := func(key Binding, expected int64) {
		t.Helper()
		other := m.open(key, until)
		defer other.close()
		if other.prior.rate != expected {
			t.Fatalf("%v got %d, want %d", key, other.prior.rate, expected)
		}
	}
	p.remember(123, now.Add(-31*time.Second))
	check(id, 0)
	p.remember(1234, now)
	check(id, 1234)
	check(Binding{"other", "login", "route"}, 0)
	check(Binding{"host", "other", "route"}, 0)
	check(Binding{"host", "login", "other"}, 0)
	p.remember(0, now)
	check(id, 0)
	p.remember(1234, now)
	m.Revoke()
	p.remember(5678, now)
	check(id, 0)
}
