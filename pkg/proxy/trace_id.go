package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"
)

const traceIDHeader = "X-Fn-Knock-Trace-ID"

type requestTraceIDContextKey struct{}

var traceIDFallbackCounter atomic.Uint64

func newRequestTraceID() string {
	var uuid [16]byte
	if _, err := rand.Read(uuid[:]); err != nil {
		binary.BigEndian.PutUint64(uuid[0:8], uint64(time.Now().UnixNano()))
		binary.BigEndian.PutUint64(uuid[8:16], traceIDFallbackCounter.Add(1))
	}
	uuid[6] = (uuid[6] & 0x0f) | 0x40
	uuid[8] = (uuid[8] & 0x3f) | 0x80

	var buf [40]byte
	copy(buf[:], "trc_")
	hex.Encode(buf[4:12], uuid[0:4])
	buf[12] = '-'
	hex.Encode(buf[13:17], uuid[4:6])
	buf[17] = '-'
	hex.Encode(buf[18:22], uuid[6:8])
	buf[22] = '-'
	hex.Encode(buf[23:27], uuid[8:10])
	buf[27] = '-'
	hex.Encode(buf[28:40], uuid[10:16])
	return string(buf[:])
}

func withRequestTraceID(r *http.Request, traceID string) *http.Request {
	if r == nil {
		return nil
	}
	return r.WithContext(context.WithValue(r.Context(), requestTraceIDContextKey{}, traceID))
}

func requestTraceID(r *http.Request) string {
	if r == nil {
		return ""
	}
	traceID, _ := r.Context().Value(requestTraceIDContextKey{}).(string)
	return traceID
}

// Older fnOS sync servers acknowledge registration by echoing the client's
// trace ID. Never expose an upstream-generated ID or a second value.
func filterProxyTraceHeaders(r *http.Request, resp *http.Response) {
	const key = "X-Trace-Id"
	// A route may add or remove a prefix before forwarding the request.
	// Verify the actual upstream path and all three copies of the ID.
	upstream := resp.Request
	var echo string
	if resp.StatusCode == http.StatusSwitchingProtocols && r.Method == http.MethodGet &&
		upstream != nil && upstream.URL != nil && upstream.Method == http.MethodGet &&
		upstream.URL.EscapedPath() == "/sync/event/register" &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") &&
		strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
		httpguts.HeaderValuesContainsToken(resp.Header.Values("Connection"), "upgrade") {
		in, sent, out := r.Header.Values(key), upstream.Header.Values(key), resp.Header.Values(key)
		if len(in) == 1 && len(sent) == 1 && len(out) == 1 &&
			in[0] == sent[0] && in[0] == out[0] &&
			strings.TrimSpace(in[0]) != "" && !strings.Contains(in[0], ",") {
			echo = in[0]
		}
	}
	stripTraceResponseHeaders(resp.Header)
	if echo != "" {
		resp.Header.Set(key, echo)
	}
}

func stripTraceResponseHeaders(header http.Header) {
	for name, values := range header {
		if isTraceResponseHeader(name) {
			delete(header, name)
			continue
		}
		if strings.EqualFold(name, "Trailer") {
			values = stripTraceTrailerNames(values)
			if len(values) == 0 {
				delete(header, name)
			} else {
				header[name] = values
			}
		}
	}
}

// Match complete names only. Applications may use "trace" in unrelated
// fields. Apply this same policy to headers and both forms of trailers.
var traceResponseHeaders = [...]string{
	traceIDHeader, "X-Fn-Knock-Trace-Signature", "X-Fn-Knock-WAF-Trace-ID", "X-Fn-Knock-Scanner-Trace",
	"Traceparent", "Tracestate",
	"B3", "X-B3-TraceId", "X-B3-SpanId", "X-B3-ParentSpanId", "X-B3-Sampled", "X-B3-Flags",
	"X-Ot-Span-Context", "Uber-Trace-Id", "X-Amzn-Trace-Id", "X-Cloud-Trace-Context", "X-Datadog-Trace-Id",
	"X-Trace-Id", "X-Internal-Trace", "X-Custom-Trace-Token",
}

func isTraceResponseHeader(name string) bool {
	name = strings.TrimSpace(name)
	if len(name) >= len(http.TrailerPrefix) && equalFoldASCIIString(name[:len(http.TrailerPrefix)], http.TrailerPrefix) {
		name = strings.TrimSpace(name[len(http.TrailerPrefix):])
	}
	for _, candidate := range traceResponseHeaders[:] {
		if equalFoldASCIIString(name, candidate) {
			return true
		}
	}
	return false
}

func stripTraceTrailerNames(values []string) []string {
	kept := values[:0]
	for _, value := range values {
		for _, name := range strings.Split(value, ",") {
			name = strings.TrimSpace(name)
			if name != "" && !isTraceResponseHeader(name) {
				kept = append(kept, name)
			}
		}
	}
	return kept
}
