package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Manual HTTPS fixture with a real proxy and an isolated test auth bridge.
func TestBrowserFixture(t *testing.T) {
	root := os.Getenv("FN_RTC_FIXTURE")
	if root == "" {
		t.Skip("set FN_RTC_FIXTURE for HTTPS browser tests")
	}
	var gets atomic.Int32
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4*1024*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/files/") && !strings.Contains(r.Header.Get("Cookie"), "auth=fixture") {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Set-Cookie", "auth=fixture; Path=/files; HttpOnly; Secure")
			library := "/video.min.js"
			if r.URL.Query().Has("full") {
				library = "/video.js"
			}
			fmt.Fprintf(w, `<!doctype html><html><head>
   <link rel="stylesheet" href="/video.css"><script src="%s"></script></head><body>
   <video id="player" controls muted></video>
   <button onclick="const v=videojs('player'); v.src({src:'/files/demo.webm',type:'video/webm'}); v.play()">play</button>
   <a download="test.bin" href="/files/test.bin">Download</a></body></html>`, library)
		case "/video.css":
			http.ServeFile(w, r, filepath.Join(root, "node_modules/video.js/dist/video-js.min.css"))
		case "/video.js":
			http.ServeFile(w, r, filepath.Join(root, "node_modules/video.js/dist/video.js"))
		case "/video.min.js":
			http.ServeFile(w, r, filepath.Join(root, "node_modules/video.js/dist/video.min.js"))
		case "/files/demo.webm":
			http.ServeFile(w, r, filepath.Join(root, "demo.webm"))
		case "/files/test.bin":
			gets.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename=test.bin")
			http.ServeContent(w, r, "test.bin", time.Time{}, bytes.NewReader(payload))
		default:
			w.WriteHeader(404)
		}
	}))
	defer origin.Close()
	proxy := p2pTestHandler("localhost", origin.URL)
	defer proxy.revokeP2P()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.Query().Has("reset") {
			proxy.revokeP2P()
		}
		if r.URL.Path == "/stats" {
			stats := proxy.P2PStats()
			if r.URL.Query().Has("connections") {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(stats.Connections)
				return
			}
			fmt.Fprintf(w, "%d %d %d %d %d", stats.Peers, stats.DirectBytes, stats.TakeoverBytes, stats.Takeovers, gets.Load())
			return
		}
		r.AddCookie(&http.Cookie{Name: "browser", Value: "present"})
		proxy.ServeHTTP(w, r)
	})
	t.Fatal(http.ListenAndServeTLS("127.0.0.1:39255", filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem"), handler))
}
