// Package p2p transfers authorized HTTP response bodies. It never dials an
// application URL. Only the reverse proxy owns the upstream request.
package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	chunkSize = 16*1024 - 20
	window    = 1024 * 1024
	maxFlows  = 2
)

type control struct {
	Remaining int64  `json:"remaining,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Type      string `json:"type"`
	ID        uint32 `json:"id"`
	Offset    int64  `json:"offset"`
	Token     string `json:"token"`
}

type handover struct {
	reason string
	ctx    context.Context
	pos    int64
	out    http.ResponseWriter
	result chan error
}
type transfer struct {
	adaptive       bool
	start          int64
	started, relay atomic.Bool
	id             uint32
	token          string
	events         chan control
	claim          chan handover
	done           chan struct{}
	cancel         context.CancelFunc
}
type controlBody struct {
	*io.PipeReader
	upstream io.ReadCloser
	cancel   context.CancelFunc
	once     sync.Once
}

func (b *controlBody) Close() error {
	b.once.Do(func() { b.cancel(); b.PipeReader.Close(); b.upstream.Close() })
	return nil
}

// Divert replaces the proxy's response only once both ends agreed on a
// transport. The original ServeHTTP lifetime owns the body and both writers.
func (p *Peer) Divert(ctx context.Context, resp *http.Response, request string) bool {
	if !eligible(resp) || request == "" || len(request) > 80 {
		return false
	}
	adaptive := strings.HasPrefix(request, "auto.")
	if adaptive && resp.ContentLength < window {
		return false
	}
	p.mu.Lock()
	if p.draining || !p.ready() || len(p.flows) >= maxFlows || p.next == ^uint32(0) {
		p.mu.Unlock()
		return false
	}
	p.next++
	ctx, cancel := context.WithCancel(ctx)
	f := &transfer{adaptive: adaptive, cancel: cancel, id: p.next, token: rand.Text(), events: make(chan control, 64), claim: make(chan handover), done: make(chan struct{})}
	p.flows[f.id] = f
	p.metrics.preferredUntil = time.Time{}
	if adaptive {
		p.metrics.reason = "evaluating"
		p.metrics.changed = time.Now()
	}
	p.mu.Unlock()
	headers := http.Header{}
	for _, key := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Cache-Control", "X-Content-Type-Options", "Content-Security-Policy", "Cross-Origin-Resource-Policy", "Referrer-Policy"} {
		if v := resp.Header.Get(key); v != "" {
			headers.Set(key, v)
		}
	}
	size := resp.ContentLength
	headers.Set("Content-Length", fmt.Sprint(size))
	meta, _ := json.Marshal(map[string]any{"id": f.id, "token": f.token, "request": request, "status": resp.StatusCode, "headers": headers, "size": size})
	rd, wr := io.Pipe()
	b := &controlBody{PipeReader: rd, upstream: resp.Body, cancel: cancel}
	resp.Body = b
	resp.StatusCode = 200
	resp.Status = "200 OK"
	resp.ContentLength = -1
	resp.Header = http.Header{"Content-Type": {"text/event-stream"}, "Cache-Control": {"private, no-store, no-transform"}, "X-Accel-Buffering": {"no"}, "X-Content-Type-Options": {"nosniff"}, "X-Fn-P2p": {"v1"}}
	if f.adaptive {
		resp.Header.Set("X-Fn-P2p", "auto")
		resp.Header.Set("Content-Type", "application/octet-stream")
	}
	stop := context.AfterFunc(ctx, func() {
		wr.CloseWithError(ctx.Err())
	})
	go func() {
		defer stop()
		defer func() {
			p.mu.Lock()
			delete(p.flows, f.id)
			if len(p.flows) == 0 && p.metrics.reason == "evaluating" {
				p.metrics.reason = "stay"
				p.metrics.changed = time.Now()
			}
			drained := p.draining && len(p.flows) == 0
			p.mu.Unlock()
			if drained {
				p.close()
			}
			close(f.done)
			wr.Close()
		}()
		if f.adaptive {
			if err := writeRecord(wr, meta); err != nil {
				return
			}
			if err := p.startHTTP(ctx, f, b.upstream, wr, size); err != nil || f.start == size {
				return
			}
		} else if _, err := fmt.Fprintf(wr, "data: %s\n\n", meta); err != nil {
			return
		}

		finished := make(chan error, 1)
		go func() { finished <- p.pump(ctx, f, b.upstream, size) }()
		tick := time.NewTicker(8 * time.Second)
		defer tick.Stop()
		for {
			select {
			case err := <-finished:
				if err != nil {
					io.WriteString(wr, "event: error\ndata: {}\n\n")
				} else {
					io.WriteString(wr, "event: done\ndata: {}\n\n")
				}
				return
			case <-tick.C:
				if _, err := io.WriteString(wr, ": ping\n\n"); err != nil {
					cancel()
					<-finished
					return
				}
			}
		}
	}()
	return true
}

// The HTTP handler waits until the pump is finished with ResponseWriter, even
// if the caller cancels. No writes are allowed after ServeHTTP returns.
func (p *Peer) Takeover(w http.ResponseWriter, r *http.Request, c control) {
	p.mu.Lock()
	f := p.flows[c.ID]
	p.mu.Unlock()
	if f == nil || c.Token != f.token || c.Offset < 0 {
		http.Error(w, "expired", 410)
		return
	}
	h := handover{fallbackReason(c.Reason), r.Context(), c.Offset, w, make(chan error, 1)}
	select {
	case f.claim <- h:
		if err := <-h.result; err != nil {
			panic(http.ErrAbortHandler)
		}
	case <-f.done:
		http.Error(w, "expired", 410)
	case <-r.Context().Done():
	case <-time.After(4 * time.Second):
		http.Error(w, "timeout", 504)
	}
}

func (p *Peer) pump(ctx context.Context, f *transfer, src io.Reader, size int64) error {
	// Only this goroutine reads upstream. Retain exactly the unacknowledged
	// prefix in a bounded sliding window so that the two paths never race.
	ack, sent := f.start, f.start
	active := false
	pending := make([]byte, window)
	frame := make([]byte, 20+chunkSize)
	frame[0], frame[1] = 1, 1
	binary.BigEndian.PutUint32(frame[4:], f.id)
	var began, reported time.Time
	last := time.Now()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p.revoked.Load() || p.expires.Load() <= time.Now().UnixMilli() || time.Since(last) > 30*time.Second {
			return errors.New("expired transfer")
		}
		var send chan struct{}
		if active && sent < size && sent-ack <= window-chunkSize && p.writable() {
			send = immediate
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case h := <-f.claim:
			if h.pos < ack || h.pos > sent || h.pos >= size {
				http.Error(h.out, "offset", 409)
				h.result <- nil
				return errors.New("offset")
			}
			h.out.Header().Set("Content-Type", "application/octet-stream")
			h.out.Header().Set("Content-Length", fmt.Sprint(size-h.pos))
			h.out.Header().Set("X-Fn-Offset", fmt.Sprint(h.pos))
			h.out.Header().Set("Cache-Control", "no-store")
			f.relay.Store(true)
			p.remember(0, time.Now())
			p.manager.takeovers.Add(1)
			start := h.pos % window
			buffered := sent - h.pos
			first := min(buffered, window-start)
			remainder := io.MultiReader(bytes.NewReader(pending[start:start+first]), bytes.NewReader(pending[:buffered-first]), src)
			p.credit(h.pos - ack)
			p.decision(h.reason)
			stop := context.AfterFunc(h.ctx, f.cancel)
			err := p.relay(ctx, h, remainder, size-h.pos)
			stop()
			h.result <- err
			return err
		case e := <-f.events:
			switch e.Type {
			case "ready":
				if e.Token == f.token && e.Offset == f.start && !active {
					active = true
					f.started.Store(true)
					switch {
					case f.adaptive:
						p.decision("switch")
					case e.Reason == "warm":
						p.decision("warm")
					default:
						p.decision("reuse")
					}
					last = time.Now()
					began = last
				}
			case "cancel":
				return context.Canceled
			case "ack":
				if began.IsZero() || e.Offset > sent || e.Offset < ack {
					return errors.New("ack")
				}
				if e.Offset > ack {
					delta := e.Offset - ack
					p.credit(delta)

					ack = e.Offset
					last = time.Now()
					// The prefix may already have travelled over HTTPS. Only
					// count direct bytes actually acknowledged by this client.
					elapsed := last.Sub(began)
					if ack-f.start >= 512<<10 && elapsed > 0 && (ack == size || last.Sub(reported) >= time.Second) {
						p.remember(int64(float64(ack-f.start)/elapsed.Seconds()), last)
						reported = last
					}
					if ack == size {
						return nil
					}
				}
			}
		case <-tick.C:
		case <-send:
			n, err := io.ReadFull(src, frame[20:20+min(int64(chunkSize), size-sent)])
			if err != nil {
				return err
			}
			binary.BigEndian.PutUint64(frame[8:], uint64(sent))
			binary.BigEndian.PutUint32(frame[16:], uint32(n))
			part := copy(pending[sent%window:], frame[20:20+n])
			copy(pending, frame[20+part:20+n])
			sent += int64(n)
			if !p.send(frame[:20+n]) {
				active = false
			}
		}
	}
}

var immediate = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

func (p *Peer) relay(ctx context.Context, h handover, r io.Reader, left int64) error {
	buf := make([]byte, 32*1024)
	for left > 0 {
		if ctx.Err() != nil || h.ctx.Err() != nil || p.revoked.Load() {
			return context.Canceled
		}
		n, err := io.ReadFull(r, buf[:min(int64(len(buf)), left)])
		if err != nil {
			return err
		}
		if ctx.Err() != nil || h.ctx.Err() != nil || p.revoked.Load() || p.expires.Load() <= time.Now().UnixMilli() {
			return context.Canceled
		}
		if _, err = h.out.Write(buf[:n]); err != nil {
			return err
		}
		left -= int64(n)
		p.manager.relay.Add(uint64(n))
	}
	return nil
}
