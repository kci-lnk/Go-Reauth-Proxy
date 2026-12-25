package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-reauth-proxy/pkg/grpc/pb"
	"go-reauth-proxy/pkg/models"
	"go-reauth-proxy/pkg/rpcbridge"

	"google.golang.org/grpc/metadata"
)

// The real gateway bridge controls admission. This peer holds optional
// verification until released, while answering protected requests normally.
type authHostBridgePeer struct {
	pb.AuthBridgeService_ConnectAuthBridgeServer
	ctx       context.Context
	held      chan struct{}
	release   chan struct{}
	responses chan *pb.AuthBridgeEnvelope
}

func (p *authHostBridgePeer) Context() context.Context     { return p.ctx }
func (p *authHostBridgePeer) SendHeader(metadata.MD) error { return nil }
func (p *authHostBridgePeer) Send(msg *pb.AuthBridgeEnvelope) error {
	mode := msg.GetAuthorizeHttpRequest().GetMode()
	if mode == pb.HttpAuthMode_HTTP_AUTH_MODE_VERIFY_ONLY {
		select {
		case p.held <- struct{}{}:
		default:
		}
		select {
		case <-p.release:
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
	reply := successfulCombinedAuthResponse(mode, pb.AuthCacheScope_AUTH_CACHE_SCOPE_NONE, pb.AuthCacheScope_AUTH_CACHE_SCOPE_NONE, nil)
	select {
	case p.responses <- &pb.AuthBridgeEnvelope{RequestId: msg.RequestId, Payload: &pb.AuthBridgeEnvelope_AuthorizeHttpResponse{AuthorizeHttpResponse: reply}}:
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
}

func (p *authHostBridgePeer) Recv() (*pb.AuthBridgeEnvelope, error) {
	select {
	case msg := <-p.responses:
		return msg, nil
	case <-p.ctx.Done():
		return nil, io.EOF
	}
}

func authHostRequest(method, path string) *http.Request {
	r := httptest.NewRequest(method, "https://auth.example.com"+path, nil)
	r.AddCookie(&http.Cookie{Name: authSessionCookieName, Value: "session"})
	return r
}

func TestAuthHostAssetDoesNotStarveProtectedNavigation(t *testing.T) {
	t.Setenv("FN_KNOCK_AUTH_BRIDGE_MAX_IN_FLIGHT", "1")
	bridge := rpcbridge.NewAuthBridgeManager("test")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(rpcbridge.InternalTokenMetadataKey, "test", rpcbridge.AuthBridgeCapabilityMetadataKey, rpcbridge.CapabilityAuthorizeHTTPV1))
	peer := &authHostBridgePeer{ctx: ctx, held: make(chan struct{}, 1), release: make(chan struct{}), responses: make(chan *pb.AuthBridgeEnvelope, 1)}
	stopped := make(chan error, 1)
	go func() { stopped <- bridge.ConnectAuthBridge(peer) }()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()
	if err := bridge.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		io.WriteString(w, "app()")
	}))
	defer target.Close()
	h := newPublicHostToolbarHandler(target.URL, bridge)
	defer h.Close()
	h.AuthConfig.AuthHost = "auth.example.com"
	h.HostRules[0].Host = h.AuthConfig.AuthHost
	h.AuthConfig.PreflightURL = "/api/auth/preflight"
	h.publishRequestSnapshotLocked()

	asset := authHostRequest(http.MethodGet, "/assets/app.js")
	asset.Header.Set("Sec-Fetch-Dest", "script")
	assetDone := make(chan struct{})
	assetResponse := httptest.NewRecorder()
	go func() { defer close(assetDone); h.ServeHTTP(assetResponse, asset) }()
	select {
	case <-peer.held:
	case <-assetDone:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	nav := httptest.NewRecorder()
	h.ServeHTTP(nav, authHostRequest(http.MethodGet, "/__select__"))
	close(peer.release)
	<-assetDone
	if nav.Code != http.StatusOK || assetResponse.Body.String() != "app()" {
		t.Fatalf("protected navigation status=%d retry-after=%q, asset status=%d", nav.Code, nav.Header().Get("Retry-After"), assetResponse.Code)
	}
}

func TestAuthHostNonDocumentsDoNotApplyToolbarCookies(t *testing.T) {
	for _, tc := range []struct{ method, path, accept, dest string }{
		{"GET", "/assets/app.js", "*/*", "script"},
		{"GET", "/assets/manifest", "*/*", ""},
		{"GET", "/auth/assets/app.css", "text/css", "style"},
		{"GET", "/api/auth/session", "*/*", ""},
		{"GET", "/auth/api/auth/oidc/callback", "text/html", "document"},
		{"POST", "/api/auth/logout", "application/json", "empty"},
		{"HEAD", "/login", "*/*", ""},
		{"GET", "/login", "application/json", "empty"},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			calls := 0
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Set-Cookie", "locale=en")
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, "{}")
			}))
			defer target.Close()
			h := newPublicHostToolbarHandler(target.URL, testAuthBridge{supports: true, authorize: func(_ context.Context, in *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
				calls++
				return successfulCombinedAuthResponse(in.GetMode(), 0, 0, []string{"toolbar=1"}), nil
			}})
			defer h.Close()
			h.AuthConfig.AuthHost = "auth.example.com"
			h.HostRules[0].Host = h.AuthConfig.AuthHost
			h.publishRequestSnapshotLocked()
			req := authHostRequest(tc.method, tc.path)
			req.Header.Set("Accept", tc.accept)
			req.Header.Set("Sec-Fetch-Dest", tc.dest)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if calls != 0 || rec.Code != 200 || strings.Join(rec.Header().Values("Set-Cookie"), ",") != "locale=en" {
				t.Fatalf("optional checks=%d status=%d cookies=%v", calls, rec.Code, rec.Header().Values("Set-Cookie"))
			}
		})
	}
}

// Document classification only applies to optional toolbar verification.
func TestAuthHostNonDocumentStillRequiresExplicitLogin(t *testing.T) {
	const path = "/assets/private.js"
	checked := false
	h := newPublicHostToolbarHandler("http://127.0.0.1:1", testAuthBridge{
		supports: true,
		authorize: func(_ context.Context, in *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
			checked = in.GetMode() == pb.HttpAuthMode_HTTP_AUTH_MODE_PREFLIGHT_AND_VERIFY
			return nil, rpcbridge.ErrAuthBridgeQueueFull
		},
	})
	defer h.Close()
	h.AuthConfig.AuthHost = "auth.example.com"
	h.HostRules[0].Host = h.AuthConfig.AuthHost
	h.HostRules[0].Locations = []models.HostLocation{{
		Path: path, Match: "exact", Action: models.HostLocationActionResponse,
		AuthMode: models.HostLocationAuthModeRequireLogin,
		Response: models.HostLocationResponse{Status: 200, Body: "private content"},
	}}
	h.publishRequestSnapshotLocked()
	req := authHostRequest("GET", path)
	req.Header.Set("Sec-Fetch-Dest", "script")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !checked || rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || strings.Contains(rec.Body.String(), "private content") {
		t.Fatalf("required authorization failed open or lost retry status: checked=%v status=%d", checked, rec.Code)
	}
}

// Logout must still invalidate both decision caches when the optional toolbar
// check is skipped, including behind an ingress or after loading saved config.
func TestAuthHostLogoutUsesRoutedHostAndInvalidatesCaches(t *testing.T) {
	const host = "auth.example.com"
	const logout = authSessionCookieName + "=; Path=/; Max-Age=0"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", logout)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	for _, tc := range []struct{ name, configured, requestHost, forwarded string }{
		{"direct", host, host, ""},
		{"forwarded", host, "ingress.example.com", "AUTH.EXAMPLE.COM:443"},
		{"saved config", "Auth.Example.Com:443", host, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			h := newPublicHostToolbarHandler(target.URL, testAuthBridge{verify: func(context.Context, *pb.VerifyAuthRequest) (*pb.VerifyAuthResponse, error) {
				calls++
				return successfulVerifyAuthResponse(nil), nil
			}})
			defer h.Close()
			h.AuthConfig.AuthHost = tc.configured
			h.HostRules[0].Host = host
			h.publishRequestSnapshotLocked()
			r := authHostRequest(http.MethodPost, "/api/auth/logout")
			r.Host = tc.requestHost
			if tc.forwarded != "" {
				r.Header.Set("X-Forwarded-Host", tc.forwarded)
			}
			key := testAuthCacheKey("prior session decision")
			id := requestIdentityKey(r, "192.0.2.1")
			if id == "" {
				t.Fatal("missing session identity")
			}
			expires := time.Now().Add(time.Minute)
			gen := h.authCacheGeneration.Load()
			h.authCacheStore(key, authCacheEntry{identityKey: id, expiresAt: expires}, gen)
			h.preflightCacheStore(key, preflightCacheEntry{identityKey: id, expiresAt: expires}, gen)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			_, authHit := h.authCacheGet(key, time.Now())
			_, preflightHit := h.preflightCacheGet(key, time.Now())
			if calls != 0 || rec.Code != http.StatusNoContent || authHit || preflightHit || strings.Join(rec.Header().Values("Set-Cookie"), ",") != logout {
				t.Fatalf("toolbar calls=%d status=%d auth cached=%t preflight cached=%t", calls, rec.Code, authHit, preflightHit)
			}
			assertAuthResponseNoStore(t, rec.Header())
		})
	}
}

func TestAuthHostProbeKeepsLoginDocumentsAndOtherHosts(t *testing.T) {
	cfg := models.AuthConfig{AuthURL: "/api/auth/verify", AuthHost: "auth.example.com"}
	portal := models.GatewayPortalConfig{Enabled: true}
	for _, tc := range []struct{ path, forwarded, dest string }{
		{"/login", "", "document"},
		{"/auth/oidc/bind", "AUTH.EXAMPLE.COM:443", "document"},
		{"/ldap/bind", "", "empty"},
		{"/api/help", "docs.example.com", "document"},
	} {
		req := authHostRequest(http.MethodGet, tc.path)
		req.Header.Set("X-Forwarded-Host", tc.forwarded)
		req.Header.Set("Sec-Fetch-Dest", tc.dest)
		req.Header.Set("Accept", "text/html")
		if !shouldProbeAuthForToolbar(req, cfg, portal) {
			t.Errorf("unexpectedly skipped toolbar check for %s%s", requestHostForRouting(req), tc.path)
		}
	}
}
