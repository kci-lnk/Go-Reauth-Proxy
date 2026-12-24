package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-reauth-proxy/pkg/grpc/pb"
	"go-reauth-proxy/pkg/models"
)

// These barriers model an authorization decision made before logout whose RPC
// response arrives afterward. No listener or timing-dependent backend is used.
func TestAuthCacheInvalidationSeparatesPendingAuthorization(t *testing.T) {
	for _, oldAllowed := range []bool{true, false} {
		for _, mode := range []string{"legacy_verify", "combined_verify", "legacy_preflight", "combined_preflight", "combined"} {
			for _, invalidation := range []string{"identity", "clear", "barrier", "logout_cookie", "ttl_reconfigure"} {
				for _, order := range []string{"late_fill", "new_request_before_old_returns"} {
					decisionName := "old_deny"
					if oldAllowed {
						decisionName = "old_allow"
					}
					t.Run(decisionName+"/"+mode+"/"+invalidation+"/"+order, func(t *testing.T) {
						h := &Handler{authCache: newAuthStateCache(), preflightCache: newPreflightStateCache()}
						cfg := models.AuthConfig{AuthURL: "/verify", AuthCacheTTL: 60, AuthCacheFailTTL: 60}
						if invalidation == "ttl_reconfigure" {
							h, _ = newAdditionalProxyTestHandler(t)
						}
						started, freshStarted, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
						var releaseOnce sync.Once
						unblock := func() { releaseOnce.Do(func() { close(release) }) }
						t.Cleanup(unblock)
						var calls atomic.Int32
						oldDecision := func() bool {
							n := calls.Add(1)
							if n == 1 {
								close(started)
								<-release
								return oldAllowed
							}
							if n == 2 {
								close(freshStarted)
							}
							return !oldAllowed
						}
						verify := func(allowed bool) *pb.VerifyAuthResponse {
							if allowed {
								return &pb.VerifyAuthResponse{Success: true, Status: http.StatusOK, LoginAuthenticated: true}
							}
							return &pb.VerifyAuthResponse{Status: http.StatusUnauthorized}
						}
						h.authBridge = testAuthBridge{
							supports: mode != "legacy_verify" && mode != "legacy_preflight",
							verify: func(context.Context, *pb.VerifyAuthRequest) (*pb.VerifyAuthResponse, error) {
								return verify(oldDecision()), nil
							},
							preflight: func(context.Context, *pb.PreflightAuthRequest) (*pb.PreflightAuthResponse, error) {
								return &pb.PreflightAuthResponse{Deny: !oldDecision()}, nil
							},
							authorize: func(context.Context, *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
								allowed := oldDecision()
								return &pb.AuthorizeHttpResponse{
									Preflight: &pb.PreflightAuthResponse{Deny: !allowed}, Verify: verify(allowed),
									PreflightCacheScope: pb.AuthCacheScope_AUTH_CACHE_SCOPE_EXACT_REQUEST,
									VerifyCacheScope:    pb.AuthCacheScope_AUTH_CACHE_SCOPE_HOST,
								}, nil
							},
						}
						request := func() *http.Request {
							r := httptest.NewRequest(http.MethodGet, "https://app.example/private", nil)
							r.AddCookie(&http.Cookie{Name: authSessionCookieName, Value: "revoked-session"})
							return r
						}
						invoke := func() bool {
							r := request()
							auth := newRequestAuthContext(r, "192.0.2.1", "login_first", routedBackend{})
							switch mode {
							case "legacy_preflight", "combined_preflight":
								return !preflightStopsHTTPAuthorization(h.runPreflight(r, cfg, "192.0.2.1", true, "login_first", "", auth))
							case "combined":
								e, used := h.executeCombinedHTTPAuth(r, cfg, "192.0.2.1", "login_first", true, "", auth)
								if !used || preflightStopsHTTPAuthorization(e.preflight) {
									return false
								}
								if e.auth.entry != nil {
									return e.auth.entry.result.allowed
								}
								return e.auth.plan.result.allowed
							default:
								e := h.executeAuthCheck(r, cfg, "192.0.2.1", "login_first", "", auth)
								if e.entry != nil {
									return e.entry.result.allowed
								}
								return e.plan.result.allowed
							}
						}
						oldDone := make(chan bool, 1)
						go func() { oldDone <- invoke() }()
						select {
						case <-started:
						case <-time.After(time.Second):
							t.Fatal("old RPC did not start")
						}
						switch invalidation {
						case "barrier":
							h.InvalidateAuthorizations()
						case "identity":
							h.authCacheInvalidateByIdentityKeys(requestIdentityKey(request(), "192.0.2.1"))
						case "clear":
							h.clearAuthCache()
						case "logout_cookie":
							h.authCacheInvalidateForSetCookieMutation(request(), "192.0.2.1", []string{authSessionCookieName + "=; Max-Age=0; Path=/"})
						case "ttl_reconfigure":
							disabled := cfg
							disabled.AuthCacheTTL, disabled.AuthCacheFailTTL = 0, 0
							if err := h.SetAuthConfig(disabled); err != nil {
								t.Fatal(err)
							}
							if err := h.SetAuthConfig(cfg); err != nil {
								t.Fatal(err)
							}
						}
						if order == "new_request_before_old_returns" {
							freshDone := make(chan bool, 1)
							go func() { freshDone <- invoke() }()
							select {
							case <-freshStarted:
								if got := <-freshDone; got == oldAllowed {
									t.Error("post-invalidation request received the old decision")
								}
							case <-time.After(time.Second):
								t.Error("post-invalidation request joined the old singleflight")
								unblock()
								<-freshDone
							}
							unblock()
						} else {
							unblock()
						}
						if got := <-oldDone; got != oldAllowed {
							t.Error("invalidation changed the original in-flight result")
						}
						if got := invoke(); got == oldAllowed {
							t.Error("old RPC republished its decision after invalidation")
						}
						if calls.Load() < 2 {
							t.Error("post-invalidation authorization was not rechecked")
						}
					})
				}
			}
		}
	}
}

func TestAuthCacheInvalidationPreservesUnrelatedHitsAndInflightDenials(t *testing.T) {
	h := &Handler{authCache: newAuthStateCache(), preflightCache: newPreflightStateCache()}
	now := time.Now()
	key := testAuthCacheKey("unrelated")
	generation := h.authCacheGeneration.Load()
	auth := h.authCacheStore(key, authCacheEntry{identityKey: "other", expiresAt: now.Add(time.Hour)}, generation)
	preflight := h.preflightCacheStore(key, preflightCacheEntry{identityKey: "other", expiresAt: now.Add(time.Hour)}, generation)
	h.authCacheInvalidateByIdentityKeys("revoked")
	if got, ok := h.authCacheGet(key, now); !ok || got != auth {
		t.Fatal("identity invalidation removed an unrelated existing auth entry")
	}
	if got, ok := h.preflightCacheGet(key, now); !ok || got != preflight {
		t.Fatal("identity invalidation removed an unrelated existing preflight entry")
	}
	staleKey := testAuthCacheKey("stale-pending-fill")
	h.authCacheStore(staleKey, authCacheEntry{identityKey: "other", expiresAt: now.Add(time.Hour)}, generation)
	h.preflightCacheStore(staleKey, preflightCacheEntry{identityKey: "other", expiresAt: now.Add(time.Hour)}, generation)
	if _, ok := h.authCacheGet(staleKey, now); ok {
		t.Fatal("global invalidation admitted an old pending auth fill")
	}
	if _, ok := h.preflightCacheGet(staleKey, now); ok {
		t.Fatal("global invalidation admitted an old pending preflight fill")
	}

	// Skipping publication must not turn an already computed denial into the
	// zero-value allow decision in either standalone or combined preflight.
	for _, combined := range []bool{false, true} {
		h.clearAuthCache()
		h.authBridge = testAuthBridge{supports: true, authorize: func(context.Context, *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
			h.clearAuthCache()
			return &pb.AuthorizeHttpResponse{
				Preflight:           &pb.PreflightAuthResponse{Deny: true},
				PreflightCacheScope: pb.AuthCacheScope_AUTH_CACHE_SCOPE_EXACT_REQUEST,
			}, nil
		}}
		r := httptest.NewRequest(http.MethodGet, "https://app.example/denied", nil)
		authContext := newRequestAuthContext(r, "192.0.2.1", "login_first", routedBackend{})
		cfg := models.AuthConfig{AuthURL: "/verify", AuthCacheTTL: 60, AuthCacheFailTTL: 60}
		var decision preflightDecision
		if combined {
			execution, _ := h.executeCombinedHTTPAuth(r, cfg, "192.0.2.1", "login_first", true, "", authContext)
			decision = execution.preflight
		} else {
			decision = h.runPreflight(r, cfg, "192.0.2.1", true, "login_first", "", authContext)
		}
		if !decision.deny {
			t.Fatalf("in-flight denial lost after invalidation, combined=%v", combined)
		}
		if len(h.preflightCache.entries) != 0 {
			t.Fatal("old denial was republished after invalidation")
		}
	}

	generation = h.authCacheGeneration.Load()
	h.authCacheStore(key, authCacheEntry{expiresAt: now}, generation)
	h.preflightCacheStore(key, preflightCacheEntry{expiresAt: now}, generation)
	h.authCacheGet(key, now)
	h.preflightCacheGet(key, now)
	h.authCache.mu.Lock()
	h.authCache.enforceMaxEntriesLocked(0)
	h.authCache.mu.Unlock()
	h.preflightCache.mu.Lock()
	h.preflightCache.enforceMaxEntriesLocked(0)
	h.preflightCache.mu.Unlock()
	if h.authCacheGeneration.Load() != generation {
		t.Fatal("ordinary expiration or eviction invalidated unrelated flights")
	}
}

func TestAuthCacheOldConfigurationSnapshotCannotPublishInNewGeneration(t *testing.T) {
	for _, mode := range []string{"legacy_verify", "legacy_preflight", "combined"} {
		t.Run(mode, func(t *testing.T) {
			h, _ := newAdditionalProxyTestHandler(t)
			cfg := models.AuthConfig{AuthURL: "/verify", AuthCacheTTL: 60, AuthCacheFailTTL: 60}
			if err := h.SetAuthConfig(cfg); err != nil {
				t.Fatal(err)
			}
			oldSnapshot := h.snapshotForRequest()
			disabled := cfg
			disabled.AuthCacheTTL, disabled.AuthCacheFailTTL = 0, 0
			if err := h.SetAuthConfig(disabled); err != nil {
				t.Fatal(err)
			}
			if err := h.SetAuthConfig(cfg); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			verify := func() *pb.VerifyAuthResponse {
				allowed := calls.Add(1) == 1
				return &pb.VerifyAuthResponse{Success: allowed, LoginAuthenticated: allowed}
			}
			h.authBridge = testAuthBridge{
				supports: mode == "combined",
				verify: func(context.Context, *pb.VerifyAuthRequest) (*pb.VerifyAuthResponse, error) {
					return verify(), nil
				},
				preflight: func(context.Context, *pb.PreflightAuthRequest) (*pb.PreflightAuthResponse, error) {
					return &pb.PreflightAuthResponse{Deny: calls.Add(1) != 1}, nil
				},
				authorize: func(context.Context, *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
					return &pb.AuthorizeHttpResponse{
						Preflight: &pb.PreflightAuthResponse{}, Verify: verify(),
						PreflightCacheScope: pb.AuthCacheScope_AUTH_CACHE_SCOPE_EXACT_REQUEST,
						VerifyCacheScope:    pb.AuthCacheScope_AUTH_CACHE_SCOPE_HOST,
					}, nil
				},
			}
			invoke := func(snapshot requestSnapshot) bool {
				r := httptest.NewRequest(http.MethodGet, "https://app.example/old-config", nil)
				auth := newRequestAuthContext(r, "192.0.2.1", "login_first", routedBackend{}).withCacheGeneration(snapshot.authCacheGeneration)
				switch mode {
				case "legacy_preflight":
					return !h.runPreflight(r, snapshot.authConfig, "192.0.2.1", true, "login_first", "", auth).deny
				case "combined":
					e, _ := h.executeCombinedHTTPAuth(r, snapshot.authConfig, "192.0.2.1", "login_first", true, "", auth)
					if e.auth.entry != nil {
						return e.auth.entry.result.allowed
					}
					return e.auth.plan.result.allowed
				default:
					e := h.executeAuthCheck(r, snapshot.authConfig, "192.0.2.1", "login_first", "", auth)
					if e.entry != nil {
						return e.entry.result.allowed
					}
					return e.plan.result.allowed
				}
			}
			// The old request enters authorization only AFTER the setter returns.
			if !invoke(oldSnapshot) {
				t.Fatal("original request result changed")
			}
			if invoke(h.snapshotForRequest()) || calls.Load() < 2 {
				t.Fatal("request with old configuration published into the new generation")
			}
		})
	}
}

func TestAuthorityCacheExpiry(t *testing.T) {
	now := time.Now()
	deadline := now.Add(125 * time.Millisecond).UnixMilli()
	if cacheDeadline(now, time.Minute, deadline).UnixMilli() != deadline {
		t.Fatal("cache exceeded authority lifetime")
	}
	if cacheDeadline(now, time.Millisecond, deadline) != now.Add(time.Millisecond) {
		t.Fatal("authority extended local TTL")
	}
	if authCacheTTL(models.AuthConfig{AuthCacheTTL: 60}, authCheckResult{allowed: true, authenticated: true, cacheUntilUnixMs: -1}) != 0 {
		t.Fatal("uncertain authorization cached")
	}
}

func TestCacheBarrierRechecksBeforeForwarding(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		var upstream, calls atomic.Int32
		target := newCombinedAuthTestTarget(t, &upstream)
		var handler *Handler
		bridge := testAuthBridge{supports: true, authorize: func(_ context.Context, req *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
			n := calls.Add(1)
			result := successfulCombinedAuthResponse(req.GetMode(), pb.AuthCacheScope_AUTH_CACHE_SCOPE_EXACT_REQUEST, pb.AuthCacheScope_AUTH_CACHE_SCOPE_HOST, nil)
			if n == 1 {
				handler.InvalidateAuthorizations()
			} else if revoked {
				result.Preflight = &pb.PreflightAuthResponse{Deny: true, AccessDeniedReason: "revoked"}
				result.Verify = nil
			}
			return result, nil
		}}
		handler = newCombinedAuthTestHandler(target.URL, bridge, "host", 60)
		rec, recovered := serveCombinedAuthTestRequest(handler, newCombinedAuthTestRequest("host", "/cutover"))
		target.Close()
		if (recovered != nil && (!revoked || recovered != http.ErrAbortHandler)) || calls.Load() != 2 {
			t.Fatalf("unexpected retry count %d or panic %v", calls.Load(), recovered)
		}
		if revoked && (upstream.Load() != 0 || recovered != http.ErrAbortHandler) {
			t.Fatalf("revoked response escaped to upstream: %d", rec.Code)
		}
		if !revoked && (upstream.Load() != 1 || rec.Code != http.StatusOK) {
			t.Fatalf("unrelated invalidation broke request: %d", rec.Code)
		}
	}
}

func TestProtectedRouteRejectsRepeatedRevocation(t *testing.T) {
	for _, kind := range []string{"host", "path"} {
		t.Run(kind, func(t *testing.T) {
			var upstream, calls atomic.Int32
			target := newCombinedAuthTestTarget(t, &upstream)
			defer target.Close()
			var h *Handler
			bridge := testAuthBridge{supports: true, authorize: func(_ context.Context, req *pb.AuthorizeHttpRequest) (*pb.AuthorizeHttpResponse, error) {
				calls.Add(1)
				// Even the retry's positive result has been revoked before use.
				h.InvalidateAuthorizations()
				return successfulCombinedAuthResponse(req.GetMode(), pb.AuthCacheScope_AUTH_CACHE_SCOPE_EXACT_REQUEST, pb.AuthCacheScope_AUTH_CACHE_SCOPE_HOST, []string{"stale=1"}), nil
			}}
			h = newCombinedAuthTestHandler(target.URL, bridge, kind, 60)
			defer h.Close()
			rec, recovered := serveCombinedAuthTestRequest(h, newCombinedAuthTestRequest(kind, "/protected/cutover"))
			if recovered != nil || calls.Load() != 2 || upstream.Load() != 0 || rec.Code != http.StatusServiceUnavailable || len(rec.Result().Cookies()) != 0 {
				t.Fatalf("panic=%v calls=%d upstream=%d status=%d cookies=%d", recovered, calls.Load(), upstream.Load(), rec.Code, len(rec.Result().Cookies()))
			}
		})
	}
}
