package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLANAccess(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "::", "203.0.113.1", "2001:db8::1"} {
		if localIP(netip.MustParseAddr(ip)) {
			t.Errorf("unexpectedly allowed bind to %s", ip)
		}
	}
	const lan = "192.168.1.50:29000"
	const peer = "192.168.1.22:45000"
	for _, tc := range []struct {
		name, bind, host, client, origin string
		want                             int
	}{
		{"LAN", lan, lan, peer, "http://" + lan, 200},
		{"LAN without origin", lan, lan, peer, "", 200},
		{"default port", "192.168.1.50:80", "192.168.1.50", peer, "", 200},
		{"IPv6", "[fd00::1]:29000", "[fd00::1]:29000", "[fd00::2]:45000", "", 200},
		{"wrong host", lan, "192.168.1.51:29000", peer, "", 403},
		{"wrong port", lan, "192.168.1.50:9999", peer, "", 403},
		{"public peer", lan, lan, "203.0.113.1:45000", "", 403},
		{"foreign origin", lan, lan, peer, "http://attacker.invalid", 403},
		{"loopback not opted in", "127.0.0.1:29000", lan, peer, "", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddrPort(tc.bind)
			if !localIP(addr.Addr()) {
				t.Fatal("expected valid bind address")
			}
			ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, net.TCPAddrFromAddrPort(addr))
			r := httptest.NewRequestWithContext(ctx, "GET", "http://"+tc.host+"/api/state", nil)
			r.RemoteAddr = tc.client
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			w := httptest.NewRecorder()
			new(gateway).handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got HTTP %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestWebAndLocalAccess(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	g, err := startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	srv := httptest.NewServer(g.handler())
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, path := range []string{"/", "/app.js", "/style.css", "/theme.js", "/api/state", "/api/events"} {
		r, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(r.Body).ReadString('\n')
		r.Body.Close()
		if r.StatusCode != 200 || len(line) == 0 {
			t.Errorf("unavailable %s: %d", path, r.StatusCode)
		}
		if path == "/api/events" && !strings.HasPrefix(line, "data: {") {
			t.Errorf("no initial event: %s", line)
		}
	}
	for _, tc := range []struct{ host, origin, header string }{
		{"attacker.invalid", "", "1"},
		{"localhost", "http://attacker.invalid", "1"},
		{"127.0.0.1", "", ""},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/nodes", strings.NewReader("{}"))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Relay", tc.header)
		w := httptest.NewRecorder()
		g.handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("untrusted request: got %d", w.Code)
		}
	}
}

func apiRequest(t *testing.T, g *gateway, method, path string, data any, expected int) []byte {
	t.Helper()
	var body io.Reader
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:29000"+path, body)
	r.Header.Set("Origin", "http://127.0.0.1:29000")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Relay", "1")
	w := httptest.NewRecorder()
	g.handler().ServeHTTP(w, r)
	if w.Code != expected {
		t.Fatalf("%s %s: HTTP %d (want %d): %s", method, path, w.Code, expected, w.Body)
	}
	return w.Body.Bytes()
}

func TestBadNodeInput(t *testing.T) {
	g := &gateway{ctx: t.Context()}
	apiRequest(t, g, "POST", "/api/nodes", map[string]any{"unknown": true}, 400)
	apiRequest(t, g, "POST", "/api/nodes", map[string]any{"listen_port": 65536}, 400)
	apiRequest(t, g, "POST", "/api/nodes", map[string]any{"name": "x"}, 400)
	apiRequest(t, g, "DELETE", "/api/nodes/missing", nil, 404)
}
