package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestSyncTraceEcho(t *testing.T) {
	for _, tc := range []struct {
		name, path, id string
		code           int
		want           bool
	}{
		{"match", "/sync/event/register", "12345", 101, true},
		{"other", "/websocket", "12345", 101, false},
		{"mismatch", "/sync/event/register", "12346", 101, false},
		{"plain", "/sync/event/register", "12345", 200, false},
		{"duplicate", "/sync/event/register", "12345", 101, false},
		{"missing", "/sync/event/register", "12345", 101, false},
		{"wrong upgrade", "/sync/event/register", "12345", 101, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			r.Header.Set("Connection", "keep-alive, Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("X-Trace-Id", "12345")
			resp := &http.Response{StatusCode: tc.code, Header: r.Header.Clone()}
			resp.Header.Set("X-Trace-Id", tc.id)
			resp.Header.Set("X-Fn-Knock-Trace-Id", "internal")
			switch tc.name {
			case "duplicate":
				resp.Header.Add("X-Trace-Id", tc.id)
			case "missing":
				r.Header.Del("X-Trace-Id")
			case "wrong upgrade":
				resp.Header.Set("Upgrade", "other")
			}
			filterProxyTraceHeaders(r, resp)
			if (resp.Header.Get("X-Trace-Id") == "12345") != tc.want || (!tc.want && len(resp.Header.Values("X-Trace-Id")) > 0) || resp.Header.Get("X-Fn-Knock-Trace-Id") != "" {
				t.Fatal(resp.Header)
			}
		})
	}
}

func TestSyncTraceWebSocket(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := http.Header{}
		h.Set("X-Trace-Id", r.Header.Get("X-Trace-Id"))
		h.Set("X-Internal-Trace", "hidden")
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, h)
		if err != nil {
			t.Error(err)
			return
		}
		c.Close()
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveReverseProxyWithResponseCoalescer(proxy, newProxyResponseCoalescer(w), r)
	}))
	defer srv.Close()
	for _, path := range []string{"/sync/event/register", "/websocket"} {
		c, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+path, http.Header{"X-Trace-Id": {"12345"}})
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if (res.Header.Get("X-Trace-Id") == "12345") != (path == "/sync/event/register") || res.Header.Get("X-Internal-Trace") != "" {
			t.Fatal(path, res.Header)
		}
	}
}
