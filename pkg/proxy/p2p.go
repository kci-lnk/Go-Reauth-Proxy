package proxy

import (
	"context"
	"net/http"
	"strings"
	"time"

	"go-reauth-proxy/pkg/grpc/pb"
	"go-reauth-proxy/pkg/models"
	"go-reauth-proxy/pkg/p2p"
	"go-reauth-proxy/pkg/rpcbridge"
)

type p2pRequest struct {
	inject  bool
	peer    *p2p.Peer
	request string
}

func (h *Handler) peers() *p2p.Manager {
	if m := h.p2pManager.Load(); m != nil {
		return m
	}
	h.p2pManager.CompareAndSwap(nil, p2p.New())
	return h.p2pManager.Load()
}

func (h *Handler) revokeP2P() {
	if m := h.p2pManager.Load(); m != nil {
		m.Revoke()
	}
}

// STUN is used for new ICE negotiations only. Preserve established transfers
// only if every other persisted rule field and every policy is unchanged.
// Called with h.mu held, after persistence and before publishing the new rules.
func (h *Handler) revokeP2PForRuleChangeLocked(next []models.HostRule, policies map[string]models.CompiledIPSet) {
	if h.p2pManager.Load() == nil {
		return
	}
	if len(next) == len(h.HostRules) {
		comparable := append([]models.HostRule(nil), next...)
		for i := range comparable {
			comparable[i].P2PStunURLs = h.HostRules[i].P2PStunURLs
		}
		if hostRulesConfigurationEqual(h.HostRules, comparable, h.VisibilityPolicies, policies) {
			return
		}
	}
	h.revokeP2P()
}

func (h *Handler) P2PStats() *pb.P2PStats {
	s := h.peers().Stats()
	out := &pb.P2PStats{
		Peers: s.Peers, ReadyPeers: s.Ready, DirectStreams: s.DirectStreams, TakeoverStreams: s.TakeoverStreams,
		DirectBytes: s.DirectBytes, TakeoverBytes: s.TakeoverBytes, Takeovers: s.Takeovers,
	}
	for _, app := range s.Applications {
		out.Applications = append(out.Applications, &pb.P2PApplication{
			Host: app.Host, DirectUsers: app.Users, DirectBytesPerSecond: app.Rate,
		})
	}
	for _, c := range s.Connections {
		out.Connections = append(out.Connections, &pb.P2PConnection{
			ConnectionNo: c.Number, User: c.User, Host: c.Host, State: c.State, Reason: c.Reason,
			DirectBytesPerSecond: c.Rate, DirectBytes: c.Direct, RttUs: c.RTT, ChangedAtMs: c.ChangedAt,
		})
	}
	return out
}

// Ordinary authorization (including WAF and route policy) runs first. Only
// the Rust bridge can attest a live login, even for trusted client IPs.
func (h *Handler) prepareP2P(w http.ResponseWriter, r *http.Request, rule *models.HostRule, clientIP string, backend routedBackend, key, request string, eligible bool) (p2pRequest, bool) {
	reserved := strings.HasPrefix(r.URL.Path, p2p.Prefix)
	document := r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Dest") == "document"
	transfer := r.Method == http.MethodGet && key != "" && request != ""
	if !reserved && !document && !transfer {
		return p2pRequest{}, false
	}
	deny := func() (p2pRequest, bool) {
		if reserved {
			if !rule.P2PEnabled && r.Method == "GET" && r.URL.Path == p2p.Prefix+"sw.js" {
				w.Header().Set("Content-Type", "text/javascript")
				w.Header().Set("Service-Worker-Allowed", "/")
				w.Header().Set("Cache-Control", "no-store")
				w.Write([]byte("self.skipWaiting();self.onactivate=e=>e.waitUntil(self.registration.unregister())"))
			} else {
				http.NotFound(w, r)
			}
		}
		return p2pRequest{}, reserved
	}
	if !eligible || !rule.P2PEnabled || normalizeRequestHost(r.Host) != rule.Host || normalizeRequestHost(requestHostForRouting(r)) != rule.Host || (r.TLS == nil && requestScheme(r) != "https") {
		return deny()
	}
	bridge := h.authBridgeManager()
	if bridge == nil || !bridge.SupportsCapability(rpcbridge.CapabilityP2PBrowserSessionV1) || !bridge.SupportsCapability(rpcbridge.CapabilityAuthorizeHTTPV1) {
		return deny()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	result, err := bridge.AuthorizeHTTP(ctx, &pb.AuthorizeHttpRequest{
		Context: newRequestAuthContext(r, clientIP, rule.AccessMode, backend).proto(false),
		Mode:    pb.HttpAuthMode_HTTP_AUTH_MODE_INSPECT_P2P_SESSION,
	})
	if err != nil || result.GetP2PBinding() == "" || result.GetP2PUntilMs() <= time.Now().UnixMilli() {
		return deny()
	}
	id := p2p.Binding{Host: r.Host, Session: result.GetP2PBinding(), Route: rule.Target}
	if reserved {
		if !p2p.Asset(w, r) {
			r.Header.Set(p2p.ConnectionHeader, key)
			defer r.Header.Del(p2p.ConnectionHeader)
			h.peers().ServeControl(w, r, id, rule.P2PStunURLs, result.GetP2PUntilMs(), p2p.Viewer{
				Name: result.GetP2PUser(), Principal: result.GetP2PPrincipal(),
			})
		}
		return p2pRequest{}, true
	}
	if transfer {
		return p2pRequest{peer: h.peers().Match(key, id), request: request}, false
	}
	return p2pRequest{inject: document}, false
}
