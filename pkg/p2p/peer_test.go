package p2p

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBoundControl(t *testing.T) {
	m := New()
	defer m.Revoke()
	id := Binding{"app.example", "session", "upstream"}
	until := time.Now().Add(10 * time.Second).UnixMilli()
	p := m.open(id, until)
	if m.Match(p.key, id) != p {
		t.Fatal("live session missing")
	}
	for _, other := range []Binding{{"elsewhere", "session", "upstream"}, {"app.example", "new", "upstream"}, {"app.example", "session", "other"}} {
		if m.Match(p.key, other) != nil {
			t.Fatal("peer crossed binding")
		}
	}
	for _, tc := range []struct {
		origin   string
		deadline int64
		want     int
	}{
		{"https://app.example", until, 204},
		{"https://other.example", until, 403},
		{"", until, 403},
		{"https://app.example", 0, 410},
	} {
		r := httptest.NewRequest("POST", "https://app.example"+Prefix+"renew", strings.NewReader("{}"))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(ConnectionHeader, p.key)
		w := httptest.NewRecorder()
		m.ServeControl(w, r, id, nil, tc.deadline, Viewer{})
		if w.Code != tc.want {
			t.Errorf("status %d want %d", w.Code, tc.want)
		}
	}
	for i := 1; i < 4; i++ {
		if m.open(id, until) == nil {
			t.Fatal("under session limit")
		}
	}
	if m.open(id, until) != nil {
		t.Fatal("session limit ignored")
	}
	m.Revoke()
	if m.Match(p.key, id) != nil {
		t.Fatal("revoked peer")
	}
}

func TestEligible(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*http.Response)
		want   bool
	}{
		{"range", func(*http.Response) {}, true},
		{"complete", func(r *http.Response) {
			r.StatusCode = 200
			r.Header.Del("Content-Range")
			r.Request.Header.Del("Range")
		}, true},
		{"unknown length", func(r *http.Response) { r.ContentLength = -1 }, false},
		{"encoded", func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }, false},
		{"session cookie", func(r *http.Response) { r.Header.Set("Set-Cookie", "x=y") }, false},
		{"multiple", func(r *http.Response) { r.Request.Header.Set("Range", "bytes=0-9,100-") }, false},
		{"inconsistent total", func(r *http.Response) { r.Header.Set("Content-Range", "bytes 10-262153/262153") }, false},
		{"extra bytes", func(r *http.Response) { r.Header.Set("Content-Range", "bytes 10-262153/262154 xx") }, false},
		{"mismatch", func(r *http.Response) { r.Request.Header.Set("Range", "bytes=0-") }, false},
		{"partial version", func(r *http.Response) { r.Request.Header.Set("If-Range", "etag") }, false},
		{"html", func(r *http.Response) { r.Header.Set("Content-Type", "text/html") }, false},
		{"unsafe", func(r *http.Response) { r.Request.Method = "POST" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://app.example/video", nil)
			req.Header.Set("Range", "bytes=10-")
			resp := &http.Response{Request: req, StatusCode: 206, ContentLength: 262144, Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{"Content-Type": {"video/webm"}, "Content-Range": {"bytes 10-262153/262154"}}}
			tc.modify(resp)
			if eligible(resp) != tc.want {
				t.Fatal("wrong eligibility")
			}
		})
	}
}

func TestTakeoverBeforeFirstByte(t *testing.T) {
	m := New()
	defer m.Revoke()
	p := m.open(Binding{"app", "id", "route"}, time.Now().Add(time.Minute).UnixMilli())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f := &transfer{id: 1, token: "token", claim: make(chan handover), done: make(chan struct{}), cancel: cancel}
	p.flows[1] = f
	w := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, "POST", "https://app.example/", nil)
	p.Takeover(w, req, control{ID: 1, Token: "wrong"})
	if w.Code != 410 {
		t.Fatal("invalid token")
	}
	result := make(chan error, 1)
	go func() { result <- p.pump(ctx, f, strings.NewReader("payload"), 7) }()
	w = httptest.NewRecorder()
	p.Takeover(w, req, control{ID: 1, Token: "token"})
	if err := <-result; err != nil || w.Body.String() != "payload" || w.Header().Get("X-Fn-Offset") != "0" {
		t.Fatalf("bad handover: %v", err)
	}
}
