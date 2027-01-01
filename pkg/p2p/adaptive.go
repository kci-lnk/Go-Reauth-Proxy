package p2p

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// The adaptive envelope carries real HTTPS bytes first, never a second GET.
// A zero length at a frame boundary commits the pivot to the existing RTC
// pump. Only then may the receiver acknowledge direct data or claim takeover.
const httpBlock = 64 << 10

// A throughput hint is never an authorization. Keep only aggregate ACK
// goodput for recent attempts under the exact same protected route.
type throughput struct {
	rate  int64 // bytes / second
	until time.Time
}

func (p *Peer) remember(rate int64, now time.Time) {
	m := p.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.revoked.Load() || m.peers[p.key] != p || p.expires.Load() <= now.UnixMilli() {
		return
	}
	if rate <= 0 {
		delete(m.history, p.identity)
		return
	}
	if m.history == nil {
		m.history = make(map[Binding]throughput)
	}
	for id, sample := range m.history {
		if !now.Before(sample.until) {
			delete(m.history, id)
		}
	}
	if _, known := m.history[p.identity]; known || len(m.history) < 32 {
		m.history[p.identity] = throughput{rate, now.Add(30 * time.Second)}
	}
}

func (p *Peer) readyForPivot() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.draining && p.ready()
}

func writeRecord(w io.Writer, data []byte) error {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

// Limit read-ahead while the browser is comparing the paths. A missing
// receipt must never make a healthy HTTPS transfer depend on WebRTC.
func (p *Peer) startHTTP(ctx context.Context, f *transfer, src io.Reader, out io.Writer, size int64) error {
	buf := make([]byte, httpBlock+8)
	var delivered int64
	locked := false
	bounded := true
	for f.start < size {
		if ctx.Err() != nil || p.revoked.Load() || time.Now().UnixMilli() >= p.expires.Load() {
			return context.Canceled
		}
		if !locked {
			var timeout <-chan time.Time
			var proceed <-chan struct{}
			if bounded && f.start-delivered >= window/2 {
				timeout = time.After(140 * time.Millisecond)
			} else {
				proceed = immediate
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case c := <-f.events:
				if c.Token != f.token {
					continue
				}
				switch c.Type {
				case "progress":
					if c.Offset > delivered && c.Offset <= f.start {
						delivered = c.Offset
					}
				case "stay":
					if c.Reason == "fast" {
						p.decision("fast")
					} else {
						p.decision("stay")
					}
					locked = true
				case "cancel":
					return context.Canceled
				case "switch":
					if size-f.start >= 256*1024 && p.readyForPivot() {
						if err := writeRecord(out, nil); err != nil {
							return err
						}
						return nil
					}
					locked = true
				}
				continue
			case <-timeout:
				// A drained peer can no longer provide feedback.
				bounded = false
				if !p.writable() {
					locked = true
				}
			case <-proceed:
				// Prioritize pending feedback before consuming another block.
				if len(f.events) > 0 {
					continue
				}
			}
		}
		began := time.Now()
		n, err := src.Read(buf[8 : 8+min(int64(httpBlock), size-f.start)])
		upstreamMicros := time.Since(began).Microseconds()
		if n > 0 {
			if ctx.Err() != nil || p.revoked.Load() || time.Now().UnixMilli() >= p.expires.Load() {
				return context.Canceled
			}
			// Bound any estimated improvement by the source's actual read rate.
			binary.BigEndian.PutUint32(buf[:4], uint32(4+n))
			binary.BigEndian.PutUint32(buf[4:8], uint32(min(upstreamMicros, int64(60_000_000))))
			if _, e := out.Write(buf[:8+n]); e != nil {
				return e
			}
			f.start += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && f.start == size {
				return nil
			}
			return err
		}
	}
	return nil
}
