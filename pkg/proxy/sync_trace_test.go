package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go-reauth-proxy/pkg/models"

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
		{"duplicate request", "/sync/event/register", "12345", 101, false},
		{"comma", "/sync/event/register", "one,two", 101, false},
		{"blank", "/sync/event/register", "  ", 101, false},
		{"no upstream request", "/sync/event/register", "12345", 101, false},
		{"changed upstream id", "/sync/event/register", "12345", 101, false},
		{"wrong upgrade", "/sync/event/register", "12345", 101, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			r.Header.Set("Connection", "keep-alive, Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("X-Trace-Id", "12345")
			resp := &http.Response{Request: r.Clone(r.Context()), StatusCode: tc.code, Header: r.Header.Clone()}
			resp.Header.Set("X-Trace-Id", tc.id)
			resp.Header.Set("X-Fn-Knock-Trace-Id", "internal")
			switch tc.name {
			case "duplicate":
				resp.Header.Add("X-Trace-Id", tc.id)
			case "missing":
				r.Header.Del("X-Trace-Id")
			case "duplicate request":
				r.Header.Add("X-Trace-Id", tc.id)
			case "comma", "blank":
				r.Header.Set("X-Trace-Id", tc.id)
				resp.Request.Header.Set("X-Trace-Id", tc.id)
			case "no upstream request":
				resp.Request = nil
			case "changed upstream id":
				resp.Request.Header.Set("X-Trace-Id", "other")
			case "wrong upgrade":
				resp.Header.Set("Upgrade", "other")
			}
			filterProxyTraceHeaders(r, resp)
			var want []string
			if tc.want {
				want = []string{tc.id}
			}
			if got := resp.Header.Values("X-Trace-Id"); !slices.Equal(got, want) {
				t.Errorf("X-Trace-Id = %q, want %q", got, want)
			}
			if len(resp.Header.Values(traceIDHeader)) != 0 {
				t.Error("gateway trace ID leaked")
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

func TestSyncTraceRouteRewrite(t *testing.T) {
	const register = "/sync/event/register"
	for _, tc := range []struct {
		name, prefix, targetPath, requestPath, upstreamPath string
		strip, echo                                         bool
	}{
		{"strip prefix", "/nas", "", "/nas" + register + "?v=1", register, true, true},
		{"add prefix", "/sync", "/nas", register, "/nas" + register, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.EscapedPath() != tc.upstreamPath {
					t.Errorf("upstream path = %q, want %q", r.URL.EscapedPath(), tc.upstreamPath)
				}
				headers := http.Header{
					"X-Trace-Id":             r.Header.Values("X-Trace-Id"),
					"X-Sync-Server-Response": {"ack"},
					"X-Trace-Format":         {"v1"},
					"Traceparent":            {"private"},
				}
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, headers)
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
			}))
			defer up.Close()
			handler := &Handler{
				Rules:          []models.Rule{{Path: tc.prefix, Target: up.URL + tc.targetPath, StripPath: tc.strip}},
				authCache:      newAuthStateCache(),
				preflightCache: newPreflightStateCache(),
			}
			handler.publishRequestSnapshotLocked()
			gateway := httptest.NewServer(handler)
			defer gateway.Close()
			dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
			conn, resp, err := dialer.Dial("ws"+strings.TrimPrefix(gateway.URL, "http")+tc.requestPath, http.Header{"X-Trace-Id": {"12345"}})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			ids := resp.Header.Values("X-Trace-Id")
			if tc.echo && (len(ids) != 1 || ids[0] != "12345") || !tc.echo && len(ids) != 0 {
				t.Errorf("X-Trace-Id = %q, want echo = %v", ids, tc.echo)
			}
			if resp.Header.Get("X-Sync-Server-Response") != "ack" || resp.Header.Get("X-Trace-Format") != "v1" || len(resp.Header.Values("Traceparent")) != 0 {
				t.Errorf("unexpected handshake headers: %v", resp.Header)
			}
		})
	}
}
