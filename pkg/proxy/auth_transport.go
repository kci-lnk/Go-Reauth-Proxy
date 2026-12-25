package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// Limit simultaneous cold dials to the local Rust listener, independently
	// of the business pool and the gRPC authorization bridge.
	authMaxConnsPerHost       = 64
	authConnectionWait        = 6 * time.Second
	authResponseHeaderTimeout = 30 * time.Second
)

// Authentication endpoints must not hold gateway requests forever when Rust
// is alive but stalled. This deadline ends at headers, preserving streaming
// bodies, and does not change ordinary business-upstream timeouts.
func (h *Handler) authTransport() *http.Transport {
	h.authTransportOnce.Do(func() {
		if h.proxyTransport != nil {
			h.authProxyTransport = h.proxyTransport.Clone()
		} else {
			h.authProxyTransport = newProxyTransport()
		}
		tr := h.authProxyTransport
		if tr.MaxConnsPerHost <= 0 || tr.MaxConnsPerHost > authMaxConnsPerHost {
			tr.MaxConnsPerHost = authMaxConnsPerHost
		}
		tr.ResponseHeaderTimeout = authResponseHeaderTimeout
	})
	return h.authProxyTransport
}

// Pool selection follows the actual listener. Trust in auth response headers
// and cookie handling remain separate decisions made by the route.
func (h *Handler) serveTargetProxy(proxy *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request, internalAuth bool) {
	if internalAuth {
		proxy.Transport = h.monitoredTransport(h.authTransport())
		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)

		// DialContext and ResponseHeaderTimeout both exclude pool queue time.
		// Bound each acquisition, including net/http's stale connection fallback.
		// Stop the timer before uploading a body or streaming a response.
		var timer *time.Timer
		stop := func() {
			if timer != nil {
				if !timer.Stop() {
					cancel(context.DeadlineExceeded)
				}
				timer = nil
			}
		}
		defer stop()
		trace := &httptrace.ClientTrace{
			GetConn: func(string) {
				stop()
				timer = time.AfterFunc(authConnectionWait, func() { cancel(context.DeadlineExceeded) })
			},
			GotConn: func(httptrace.GotConnInfo) { stop() },
		}
		r = r.WithContext(httptrace.WithClientTrace(ctx, trace))
	} else {
		transport := h.proxyTransport
		if transport == nil {
			transport = newProxyTransport()
		}
		proxy.Transport = h.monitoredTransport(transport)
	}
	serveReverseProxyWithResponseCoalescing(proxy, w, r)
}

func isInternalAuthTarget(target *url.URL, authPort int) bool {
	if target == nil || target.Scheme != "http" || authPort <= 0 {
		return false
	}
	ip := net.ParseIP(target.Hostname())
	return (strings.EqualFold(target.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())) && target.Port() == strconv.Itoa(authPort)
}
