package p2p

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

const Prefix = "/__fnknock_p2p__/v1/"
const ConnectionHeader = "X-Fn-Peer"
const RequestHeader = "X-Fn-Request"

//go:embed timing.js
var timing []byte

//go:embed bootstrap.js
var bootstrapBody []byte

// The helper functions are private to this page script.
var bootstrap = []byte("(()=>{\n\"use strict\";\n" + string(timing) + string(bootstrapBody) + "\n})();")

//go:embed routing.js
var routing []byte

//go:embed sw.js
var workerBody []byte

var worker = append(routing[:len(routing):len(routing)], workerBody...)

type Binding struct{ Host, Session, Route string }
type Manager struct {
	mu                       sync.Mutex
	peers                    map[string]*Peer
	history                  map[Binding]throughput
	nextNumber               uint64
	direct, relay, takeovers atomic.Uint64
}
type Peer struct {
	manager          *Manager
	key              string
	identity         Binding
	mu               sync.Mutex
	next             uint32
	pc               *webrtc.PeerConnection
	dc               *webrtc.DataChannel
	flows            map[uint32]*transfer
	revoked, offered atomic.Bool
	draining         bool
	prior            throughput
	metrics          meter
	expires          atomic.Int64
}

func New() *Manager { return &Manager{peers: make(map[string]*Peer)} }

type Stats struct {
	Applications                                 []Application
	Connections                                  []Connection
	Peers, Ready, DirectStreams, TakeoverStreams uint32
	DirectBytes, TakeoverBytes, Takeovers        uint64
}

func (p *Peer) ready() bool {
	return !p.revoked.Load() && p.expires.Load() > time.Now().UnixMilli() && p.dc != nil && p.dc.ReadyState() == webrtc.DataChannelStateOpen
}
func (p *Peer) writable() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ready() && p.dc.BufferedAmount() < 512*1024
}
func (p *Peer) send(data []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ready() && p.dc.Send(data) == nil
}
func (m *Manager) Match(key string, id Binding) *Peer {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[key]
	if p == nil || p.identity != id || p.revoked.Load() || p.expires.Load() <= time.Now().UnixMilli() {
		return nil
	}
	return p
}
func (m *Manager) Revoke() {
	m.mu.Lock()
	old := m.peers
	m.history = nil
	m.peers = make(map[string]*Peer)
	m.mu.Unlock()
	for _, p := range old {
		p.close()
	}
}

// Lost channels cannot start new streams. Keep a peer with in-flight
// responses until the last HTTPS takeover has finished.
func (p *Peer) drain() {
	p.mu.Lock()
	p.draining = true
	idle := len(p.flows) == 0
	p.mu.Unlock()
	if idle {
		p.close()
	}
}

func (p *Peer) close() {
	if p.revoked.Swap(true) {
		return
	}
	p.manager.mu.Lock()
	delete(p.manager.peers, p.key)
	p.manager.mu.Unlock()
	p.mu.Lock()
	pc := p.pc
	for _, f := range p.flows {
		f.cancel()
	}
	p.mu.Unlock()
	if pc != nil {
		pc.Close()
	}
}
func (p *Peer) expire() {
	if left := time.Until(time.UnixMilli(p.expires.Load())); left > 0 {
		time.AfterFunc(left, p.expire)
		return
	}
	p.close()
}
func (m *Manager) open(id Binding, until int64) *Peer {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id.Session == "" || len(m.peers) >= 16 {
		return nil
	}
	count := 0
	for _, p := range m.peers {
		if p.identity.Session == id.Session {
			count++
		}
	}
	if count >= 4 {
		return nil
	}
	p := &Peer{key: rand.Text(), manager: m, identity: id, flows: make(map[uint32]*transfer)}
	if sample, ok := m.history[id]; ok && time.Now().Before(sample.until) {
		p.prior = sample
	}
	m.nextNumber++
	p.metrics = meter{number: m.nextNumber, changed: time.Now()}
	m.peers[p.key] = p
	p.expires.Store(until)
	time.AfterFunc(time.Until(time.UnixMilli(until)), p.expire)
	return p
}
func (p *Peer) answer(ctx context.Context, offer webrtc.SessionDescription, urls []string) (*webrtc.SessionDescription, error) {
	if offer.Type != webrtc.SDPTypeOffer || strings.Count(offer.SDP, "m=") != 1 || !strings.Contains(offer.SDP, "m=application") || strings.Count(offer.SDP, "a=candidate:") > 32 || p.offered.Swap(true) {
		return nil, fmt.Errorf("invalid offer")
	}
	var se webrtc.SettingEngine
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetRemoteIPFilter(func(ip net.IP) bool { return ip.IsGlobalUnicast() && !ip.IsPrivate() })
	cfg := webrtc.Configuration{}
	if len(urls) > 0 {
		cfg.ICEServers = []webrtc.ICEServer{{URLs: urls}}
	}
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(cfg)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.revoked.Load() {
		p.mu.Unlock()
		pc.Close()
		return nil, context.Canceled
	}
	p.pc = pc
	p.mu.Unlock()
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		p.mu.Lock()
		if !dc.Ordered() || dc.MaxRetransmits() != nil || dc.MaxPacketLifeTime() != nil || dc.Label() != "fnknock.body.v1" || p.dc != nil || p.revoked.Load() {
			p.mu.Unlock()
			dc.Close()
			return
		}
		p.dc = dc
		p.mu.Unlock()
		dc.OnClose(func() { go p.drain() })
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			if !msg.IsString || len(msg.Data) > 512 {
				return
			}
			var c control
			if json.Unmarshal(msg.Data, &c) != nil {
				return
			}
			if c.Type == "native" && c.ID == 0 {
				p.native(c.Reason, c.Remaining)
				return
			}
			p.mu.Lock()
			f := p.flows[c.ID]
			p.mu.Unlock()
			if f != nil {
				if c.Type != "progress" && c.Type != "stay" && c.Type != "switch" && c.Type != "ready" && c.Type != "ack" && c.Type != "cancel" {
					return
				}
				select {
				case f.events <- c:
				default:
				}
			}
		})
	})
	if err = pc.SetRemoteDescription(offer); err != nil {
		return nil, err
	}
	a, err := pc.CreateAnswer(nil)
	if err != nil {
		return nil, err
	}
	done := webrtc.GatheringCompletePromise(pc)
	if err = pc.SetLocalDescription(a); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		return nil, context.DeadlineExceeded
	case <-done:
		return pc.LocalDescription(), nil
	}
}

func Asset(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" {
		return false
	}
	var data []byte
	switch r.URL.Path {
	case Prefix + "bootstrap.js":
		data = bootstrap
	case Prefix + "sw.js":
		data = worker
		w.Header().Set("Service-Worker-Allowed", "/")
	default:
		return false
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(data)
	return true
}

// ServeControl is called only after the gateway has authenticated the
// browser and resolved the current protected route.
func (m *Manager) ServeControl(w http.ResponseWriter, r *http.Request, id Binding, urls []string, until int64, viewer Viewer) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "POST" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || id.Session == "" {
		http.Error(w, "denied", 403)
		return
	}
	until = min(until, time.Now().Add(30*time.Second).UnixMilli())
	if until <= time.Now().UnixMilli() {
		http.Error(w, "expired", 410)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, Prefix)
	if action == "sessions" {
		p := m.open(id, until)
		if p == nil {
			http.Error(w, "busy", 429)
			return
		}
		p.mu.Lock()
		p.metrics.user = viewer.Name
		p.metrics.principal = viewer.Principal
		p.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"peer": p.key, "urls": urls,
			"recentBps": p.prior.rate, "recentMs": max(int64(0), time.Until(p.prior.until).Milliseconds())})
		return
	}
	p := m.Match(r.Header.Get(ConnectionHeader), id)
	if p == nil {
		http.Error(w, "expired", 410)
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	switch action {
	case "offer":
		var offer webrtc.SessionDescription
		if dec.Decode(&offer) != nil {
			http.Error(w, "offer", 400)
			return
		}
		answer, err := p.answer(r.Context(), offer, urls)
		if err != nil {
			p.close()
			http.Error(w, "negotiation", 400)
			return
		}
		json.NewEncoder(w).Encode(answer)
	case "renew":
		p.expires.Store(until)
		w.WriteHeader(204)
	case "takeover":
		var c control
		if dec.Decode(&c) != nil {
			http.Error(w, "request", 400)
			return
		}
		p.Takeover(w, r, c)
	case "close":
		p.drain()
		w.WriteHeader(204)
	default:
		http.NotFound(w, r)
	}
}

func eligible(r *http.Response) bool {
	if r.Request == nil || r.Request.Method != "GET" || r.Body == nil || r.ContentLength < 256*1024 || len(r.Trailer) != 0 || len(r.Header.Values("Set-Cookie")) > 0 || len(r.Header.Values("Content-Range")) > 1 || len(r.Request.Header.Values("Range")) > 1 || r.Request.Header.Get("If-Range") != "" || r.Header.Get("Content-Encoding") != "" || r.Uncompressed {
		return false
	}
	typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	disp, _, _ := mime.ParseMediaType(r.Header.Get("Content-Disposition"))
	if !strings.HasPrefix(typ, "video/") && !strings.HasPrefix(typ, "audio/") && typ != "application/octet-stream" && disp != "attachment" {
		return false
	}
	rg := r.Request.Header.Get("Range")
	if r.StatusCode == 200 {
		return rg == "" && r.Header.Get("Content-Range") == ""
	}
	if r.StatusCode != 206 {
		return false
	}
	var a, b, total int64
	if n, _ := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &a, &b, &total); n != 3 || a < 0 || b < a || b >= total || b-a+1 != r.ContentLength {
		return false
	}
	if r.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", a, b, total) {
		return false
	}
	return rg == fmt.Sprintf("bytes=%d-%d", a, b) || (b == total-1 && rg == fmt.Sprintf("bytes=%d-", a))
}
