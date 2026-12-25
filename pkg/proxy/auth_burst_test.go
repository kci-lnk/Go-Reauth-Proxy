package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"go-reauth-proxy/pkg/models"
)

// Model a listener that refuses new dials once 64 are waiting for accept.
// Virtual time makes the burst independent of the host kernel's backlog.
func TestAuthBurstWaitsInsteadOfOverflowingListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const capacity = 64
		const requests = 96
		h := &Handler{proxyTransport: newProxyTransport()}
		defer h.proxyTransport.CloseIdleConnections()
		defer h.authTransport().CloseIdleConnections()
		ready := make(chan struct{})
		var pending, served atomic.Int32
		h.authTransport().DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			n := pending.Add(1)
			defer pending.Add(-1)
			if n > capacity {
				return nil, syscall.ECONNREFUSED
			}
			select {
			case <-ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				r, err := http.ReadRequest(bufio.NewReader(server))
				if err != nil {
					return
				}
				r.Body.Close()
				served.Add(1)
				io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
			return client, nil
		}
		results := make(chan int, requests)
		for range requests {
			go func() {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", "http://auth.test/__auth__/api/auth/bootstrap", nil)
				h.handleAuthProxyRoute(w, r, requestSnapshot{authConfig: models.AuthConfig{AuthPort: 7997}}, "127.0.0.1")
				results <- w.Code
			}()
		}
		synctest.Wait()
		close(ready)
		codes := map[int]int{}
		for range requests {
			codes[<-results]++
		}
		if codes[200] != requests || served.Load() != requests {
			t.Fatalf("responses %v, served %d", codes, served.Load())
		}
	})
}

func TestAuthListenerPoolSharedAcrossRoutes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	for _, tc := range []struct {
		route, path string
		want        int
	}{
		{"host", "/login", 204},
		{"location", "/login", 204},
		{"path", "/auth-path/login", 204},
		{"prefix", "/__auth__/api/auth/bootstrap", 204},
		{"untrusted", "/login", 503},
		{"untrusted_path", "/auth-path/login", 503},
	} {
		t.Run(tc.route, func(t *testing.T) {
			h := newAuthUnmatchedHandler(t, server.URL, tc.route)
			defer h.proxyTransport.CloseIdleConnections()
			// Only the business pool refuses connections. A host name alone
			// must not route another port through the local auth pool.
			defer h.authTransport().CloseIdleConnections()
			h.proxyTransport.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "http://auth.example.com"+tc.path, nil)
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestAuthPoolWaitIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Handler{proxyTransport: newProxyTransport()}
		h.proxyTransport.MaxConnsPerHost = 1
		defer h.authTransport().CloseIdleConnections()
		// A streaming response keeps the only connection busy. A canceled
		// and a timed-out logout must never be dispatched when it frees up.
		var dials, served atomic.Int32
		h.authHMACSecret = "test-only"
		h.authTransport().DialContext = func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				r, err := http.ReadRequest(bufio.NewReader(server))
				if err != nil {
					return
				}
				defer r.Body.Close()
				if r.Header.Get("X-Signature") == "" || r.Method != "POST" {
					t.Error("expected signed POST")
				}
				served.Add(1)
				io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\no")
				time.Sleep(2 * authConnectionWait)
				io.WriteString(server, "k")
			}()
			return client, nil
		}
		do := func(ctx context.Context) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(ctx, "POST", "http://auth.test/__auth__/api/auth/logout", nil)
			w := httptest.NewRecorder()
			h.handleAuthProxyRoute(w, r, requestSnapshot{authConfig: models.AuthConfig{AuthPort: 7997}}, "127.0.0.1")
			return w
		}
		first := make(chan *httptest.ResponseRecorder, 1)
		go func() { first <- do(t.Context()) }()
		synctest.Wait()
		if served.Load() != 1 {
			t.Fatal("initial logout did not reach upstream")
		}

		canceled, abort := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { do(canceled); close(done) }()
		synctest.Wait()
		abort()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("queued logout ignored client cancellation")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		w := do(ctx)
		if ctx.Err() != nil || w.Code != 504 || w.Header().Get(upstreamErrorClassHeader) != "timeout" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("context=%v status=%d headers=%v", ctx.Err(), w.Code, w.Header())
		}
		resp := <-first
		synctest.Wait()
		if resp.Code != 200 || resp.Body.String() != "ok" || served.Load() != 1 || dials.Load() != 1 {
			t.Fatalf("status=%d body=%q served=%d dials=%d", resp.Code, resp.Body.String(), served.Load(), dials.Load())
		}
	})
}
