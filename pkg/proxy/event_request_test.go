package proxy

import (
	"go-reauth-proxy/pkg/models"
	"net/http/httptest"
	"testing"
)

func TestThrottleRetainsOnlyFirstBlockedAccessLog(t *testing.T) {
	h := &Handler{reverseProxyThrottle: newReverseProxyThrottle(models.ReverseProxyThrottleConfig{Enabled: true, RequestsPerSecond: 1, Burst: 1, BlockSeconds: 30})}
	for i := 0; i < 100; i++ {
		writer := &trafficResponseWriter{ResponseWriter: httptest.NewRecorder()}
		request := httptest.NewRequest("GET", "https://example.test/auth", nil)
		allowed := h.allowReverseProxyRequest(writer, request, "192.0.2.3", true, nil, nil, nil, false, "")
		if allowed != (i == 0) || writer.skipAccessLog != (i > 1) {
			t.Fatalf("request %d: allowed=%t, suppressed=%t", i, allowed, writer.skipAccessLog)
		}
	}
}

func TestGatewayRequestLinkUsesGeneratedID(t *testing.T) {
	id := newRequestTraceID()
	req := withRequestTraceID(httptest.NewRequest("POST", "https://example.test/api/auth/logout", nil), id)
	req.Header.Set(traceIDHeader, "untrusted")
	req.Header.Set("X-Fn-Knock-Trace-Signature", "untrusted")
	dst := req.Clone(req.Context())
	applyInternalAuthProxyHeaders(dst, req, nil, "192.0.2.1", models.AuthConfig{}, "test-key", "")
	if dst.Header.Get(traceIDHeader) != id || len(dst.Header.Get("X-Fn-Knock-Trace-Signature")) != 64 {
		t.Fatal("missing signed request link")
	}
	applyInternalAuthProxyHeaders(dst, req, nil, "192.0.2.1", models.AuthConfig{}, "", "")
	if dst.Header.Get(traceIDHeader) != "" || dst.Header.Get("X-Fn-Knock-Trace-Signature") != "" {
		t.Fatal("unsigned request metadata")
	}
}
