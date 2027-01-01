package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-reauth-proxy/pkg/grpc/pb"
	"go-reauth-proxy/pkg/p2p"
)

type p2pTestBridge struct{ testAuthBridge }

func (b p2pTestBridge) SupportsCapability(name string) bool {
	return name == "p2p_browser_session_v1" || b.testAuthBridge.SupportsCapability(name)
}

func p2pTestHandler(host, target string) *Handler {
	bridge := p2pTestBridge{testAuthBridge{supports: true, authorize: func(ctx context.Context, req *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
		if req.Mode == pb.HttpAuthMode_HTTP_AUTH_MODE_INSPECT_P2P_SESSION {
			if strings.Contains(req.Context.Cookie, "browser=present") {
				return &pb.AuthorizeHttpResponse{P2PBinding: "session", P2PUser: "Demo User", P2PUntilMs: time.Now().Add(30 * time.Second).UnixMilli()}, nil
			}
			return &pb.AuthorizeHttpResponse{}, nil
		}
		return testAuthBridge{}.AuthorizeHTTP(ctx, req)
	}}}
	h := newCombinedAuthTestHandler(target, bridge, "host", 0)
	h.HostRules[0].Host = host
	h.HostRules[0].P2PEnabled = true
	h.HostRules[0].SuppressToolbar = true
	h.publishRequestSnapshotLocked()
	return h
}

func TestP2PProtectedHost(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(p2p.ConnectionHeader) != "" || r.Header.Get(p2p.RequestHeader) != "" {
			t.Error("opaque marker forwarded")
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>application</body></html>"))
	}))
	defer origin.Close()
	h := p2pTestHandler("app.example", origin.URL)
	defer h.revokeP2P()
	for _, loggedIn := range []bool{false, true} {
		for _, path := range []string{"/", p2p.Prefix + "sessions", "/files"} {
			method := "GET"
			if path == p2p.Prefix+"sessions" {
				method = "POST"
			}
			r := httptest.NewRequest(method, "https://app.example"+path, nil)
			r.Header.Set("Sec-Fetch-Dest", "document")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "https://app.example")
			if path == "/files" {
				r.Header.Set(p2p.ConnectionHeader, "expired")
				r.Header.Set(p2p.RequestHeader, "example")
			}
			if loggedIn {
				r.Header.Set("Cookie", "browser=present")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if method == "POST" {
				if strings.Contains(w.Body.String(), "Demo User") || (w.Code == 200) != loggedIn || strings.Contains(w.Body.String(), "application") {
					t.Fatalf("unexpected control %d %s", w.Code, w.Body.String())
				}
			} else if w.Code != 200 || strings.Contains(w.Body.String(), p2p.Prefix+"bootstrap.js") != (loggedIn && path == "/") {
				t.Fatalf("%v %s %d %s", loggedIn, path, w.Code, w.Body.String())
			}
		}
	}
	if rows := h.P2PStats().Connections; len(rows) != 1 || rows[0].User != "Demo User" || rows[0].Host != "app.example" || rows[0].ConnectionNo == 0 {
		t.Fatalf("missing account binding %v", rows)
	}
	if h.P2PStats().Peers != 1 {
		t.Fatal("expected a signaling session")
	}
	h.InvalidateAuthorizations()
	if h.P2PStats().Peers != 0 || len(h.P2PStats().Connections) != 0 {
		t.Fatal("survived revocation")
	}
}

func TestP2PRuleUpdateLifetime(t *testing.T) {
	for _, single := range []bool{false, true} {
		h := p2pTestHandler("app.example", "https://origin.example")
		defer h.revokeP2P()
		if err := h.SetHostRules(h.GetHostRules()); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "https://app.example"+p2p.Prefix+"sessions", nil)
		r.Header.Set("Cookie", "browser=present")
		r.Header.Set("Origin", "https://app.example")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || h.P2PStats().Peers != 1 {
			t.Fatalf("session creation failed: %d", w.Code)
		}
		rules := h.GetHostRules()
		apply := func() {
			t.Helper()
			if single {
				if err := h.AddHostRule(rules[0]); err != nil {
					t.Fatal(err)
				}
			} else if err := h.SetHostRules(rules); err != nil {
				t.Fatal(err)
			}
		}
		rules[0].P2PStunURLs = []string{"stun:server.example:3478"}
		apply()
		if h.P2PStats().Peers != 1 || len(h.GetHostRules()[0].P2PStunURLs) != 1 {
			t.Errorf("single=%t: STUN-only change dropped the current session or wasn't applied", single)
		}
		rules[0].P2PStunURLs = nil
		rules[0].P2PEnabled = false
		apply()
		if h.P2PStats().Peers != 0 {
			t.Errorf("single=%t: session survived a policy change", single)
		}
	}
}
