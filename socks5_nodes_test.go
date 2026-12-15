//go:build with_utls

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

type testProxyMode string

const (
	proxyOK             testProxyMode = "ok"
	proxyWrongMethod    testProxyMode = "wrong-method"
	proxyNoAccept       testProxyMode = "no-accept"
	proxyAuthFail       testProxyMode = "auth-fail"
	proxyBadAuthVersion testProxyMode = "bad-auth-version"
	proxyShortAuth      testProxyMode = "short-auth"
	proxyHangAuth       testProxyMode = "hang-auth"
	proxyHangUserPass   testProxyMode = "hang-userpass"
	proxyHangConnect    testProxyMode = "hang-connect"
	proxyShortConnect   testProxyMode = "short-connect"
	proxyBadConnectVer  testProxyMode = "bad-connect-version"
	proxyRepFail        testProxyMode = "rep-fail"
	proxyBannerWithResp testProxyMode = "banner"
)

type testSOCKSProxy struct {
	t        *testing.T
	ln       net.Listener
	mode     testProxyMode
	auth     string
	username string
	password string
	label    string
	// forward maps "ip:port" destined by CONNECT to another local address.
	forward    map[string]string
	rejectAuth atomic.Bool
	done       chan struct{}
	wg         sync.WaitGroup

	mu       sync.Mutex
	offers   [][]byte
	auths    []string
	requests []socks5.Request
	conns    int
}

func startTestSOCKSProxy(t *testing.T, p *testSOCKSProxy) *testSOCKSProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.t = t
	p.ln = ln
	if p.mode == "" {
		p.mode = proxyOK
	}
	if p.auth == "" {
		if p.username != "" || p.password != "" {
			p.auth = socksAuthPass
		} else {
			p.auth = socksAuthNone
		}
	}
	if p.label == "" {
		p.label = "SOCKS"
	}
	p.done = make(chan struct{})
	t.Cleanup(func() {
		close(p.done)
		ln.Close()
		p.wg.Wait()
	})
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.conns++
			p.mu.Unlock()
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer c.Close()
				p.handle(c)
			}()
		}
	}()
	return p
}

func (p *testSOCKSProxy) addr() string { return p.ln.Addr().String() }
func (p *testSOCKSProxy) port() uint16 { return uint16(p.ln.Addr().(*net.TCPAddr).Port) }

func (p *testSOCKSProxy) recordOffer(v []byte) {
	p.mu.Lock()
	p.offers = append(p.offers, append([]byte(nil), v...))
	p.mu.Unlock()
}
func (p *testSOCKSProxy) recordRequest(r socks5.Request) {
	p.mu.Lock()
	p.requests = append(p.requests, r)
	p.mu.Unlock()
}
func (p *testSOCKSProxy) snapshot() (offers [][]byte, requests []socks5.Request, auths []string, conns int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, v := range p.offers {
		offers = append(offers, append([]byte(nil), v...))
	}
	requests = append(requests, p.requests...)
	auths = append(auths, p.auths...)
	return offers, requests, auths, p.conns
}

func (p *testSOCKSProxy) hang(c net.Conn) {
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
}

func (p *testSOCKSProxy) handle(c net.Conn) {
	rd := varbin.StubReader(c)
	authReq, err := socks5.ReadAuthRequest(rd)
	if err != nil {
		return
	}
	p.recordOffer(authReq.Methods)
	mode := p.mode
	if mode == proxyHangAuth {
		p.hang(c)
		return
	}
	wantMethod := socks5.AuthTypeNotRequired
	if p.auth == socksAuthPass {
		wantMethod = socks5.AuthTypeUsernamePassword
	}
	switch mode {
	case proxyNoAccept:
		socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeNoAcceptedMethods})
		return
	case proxyWrongMethod:
		if wantMethod == socks5.AuthTypeNotRequired {
			socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeUsernamePassword})
		} else {
			socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeNotRequired})
		}
		return
	case proxyBadAuthVersion:
		c.Write([]byte{4, wantMethod})
		return
	case proxyShortAuth:
		c.Write([]byte{5})
		return
	}
	if err := socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: wantMethod}); err != nil {
		return
	}
	if p.auth == socksAuthPass {
		ur, err := socks5.ReadUsernamePasswordAuthRequest(rd)
		if err != nil {
			return
		}
		if mode == proxyHangUserPass {
			p.hang(c)
			return
		}
		ok := ur.Username == p.username && ur.Password == p.password
		p.mu.Lock()
		p.auths = append(p.auths, ur.Username+":"+ur.Password)
		p.mu.Unlock()
		if !ok || mode == proxyAuthFail || p.rejectAuth.Load() {
			socks5.WriteUsernamePasswordAuthResponse(c, socks5.UsernamePasswordAuthResponse{Status: socks5.UsernamePasswordStatusFailure})
			return
		}
		socks5.WriteUsernamePasswordAuthResponse(c, socks5.UsernamePasswordAuthResponse{Status: socks5.UsernamePasswordStatusSuccess})
	}
	req, err := socks5.ReadRequest(rd)
	if err != nil {
		return
	}
	p.recordRequest(req)
	switch mode {
	case proxyHangConnect:
		p.hang(c)
		return
	case proxyRepFail:
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeNotAllowed})
		return
	case proxyShortConnect:
		c.Write([]byte{5, 0, 0})
		return
	case proxyBadConnectVer:
		c.Write([]byte{4, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		return
	}
	var peer net.Conn
	target := req.Destination
	switch {
	case target.Fqdn == "probe.test":
		// Serve the probe directly with a bounded HTTP response.
		if mode == proxyBannerWithResp {
			socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess})
			io.WriteString(c, p.label)
			return
		}
		if err := socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}); err != nil {
			return
		}
		if r, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			r.Body.Close()
			io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
		return
	case target.Fqdn == "exit.test":
		if err := socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}); err != nil {
			return
		}
		if mode == proxyBannerWithResp {
			io.WriteString(c, p.label)
			return
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err == nil {
			io.WriteString(c, p.label)
		}
		return
	case target.Fqdn == "banner.test":
		if err := socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}); err != nil {
			return
		}
		io.WriteString(c, p.label)
		return
	}
	addr := target.String()
	if target.IsIPv6() && target.Addr.Is4In6() {
		addr = net.JoinHostPort(target.Addr.Unmap().String(), fmt.Sprint(target.Port))
	}
	p.mu.Lock()
	mapped, ok := p.forward[addr]
	p.mu.Unlock()
	if ok {
		addr = mapped
	}
	peer, err = net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeConnectionRefused})
		return
	}
	defer peer.Close()
	if err := socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		io.Copy(peer, c)
		if tc, ok := peer.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		close(done)
	}()
	io.Copy(c, peer)
	<-done
}

func socksNode(id, name string, listenPort uint16, server string, serverPort uint16, auth, user, pass string) node {
	return node{
		ID: id,
		fields: fields{
			Type: nodeTypeSOCKS5, Name: name, ListenPort: listenPort, Server: server, ServerPort: serverPort, SocksAuth: auth,
		},
		credentials: credentials{SocksUsername: user, SocksPassword: pass},
	}
}

func testMappedDialer(mapping map[string]string) lowerDialerFactory {
	return func(ctx context.Context, options option.DialerOptions) (N.Dialer, error) {
		if options.Detour != "" {
			return newSocketLowerDialer(ctx, options)
		}
		return mappedSOCKSDialer{mapping: mapping}, nil
	}
}

type mappedSOCKSDialer struct{ mapping map[string]string }

func (d mappedSOCKSDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	addr := destination.String()
	if mapped, ok := d.mapping[addr]; ok {
		addr = mapped
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func (mappedSOCKSDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func testSOCKSNodeInput(n node, includeCreds bool) map[string]any {
	m := map[string]any{
		"type": "socks5", "name": n.Name, "listen_port": n.ListenPort, "relay_enabled": n.RelayEnabled,
		"server": n.Server, "server_port": n.ServerPort, "socks_auth": n.SocksAuth,
	}
	if includeCreds && n.SocksAuth == socksAuthPass {
		m["socks_username"] = n.SocksUsername
		m["socks_password"] = n.SocksPassword
	}
	return m
}

func TestSOCKS5StrictHandshakeModes(t *testing.T) {
	cases := []struct {
		name        string
		proxy       *testSOCKSProxy
		auth        string
		wantErr     error
		wantConn    int // proxy CONNECT count
		wantAuth    int // password credentials received by proxy
		timeout     bool
		cancelAfter bool
	}{
		{"none ok", &testSOCKSProxy{label: "NONE"}, socksAuthNone, nil, 1, 0, false, false},
		{"password ok", &testSOCKSProxy{label: "PASS", username: "u", password: " p "}, socksAuthPass, nil, 1, 1, false, false},
		{"none ok after cancel", &testSOCKSProxy{label: "CANCEL"}, socksAuthNone, nil, 1, 0, false, true},
		{"password ok after cancel", &testSOCKSProxy{label: "CANCELP"}, socksAuthPass, nil, 1, 1, false, true},
		{"method substituted", &testSOCKSProxy{mode: proxyWrongMethod}, socksAuthPass, errSocksMethod, 0, 0, false, false},
		{"method substituted none", &testSOCKSProxy{mode: proxyWrongMethod}, socksAuthNone, errSocksMethod, 0, 0, false, false},
		{"no accepted method", &testSOCKSProxy{mode: proxyNoAccept}, socksAuthPass, errSocksMethod, 0, 0, false, false},
		{"auth rejected", &testSOCKSProxy{mode: proxyAuthFail, username: "u", password: "p"}, socksAuthPass, errSocksAuth, 0, 1, false, false},
		{"auth bad version", &testSOCKSProxy{mode: proxyBadAuthVersion}, socksAuthPass, errSocksProtocol, 0, 0, false, false},
		{"short auth response", &testSOCKSProxy{mode: proxyShortAuth}, socksAuthNone, errSocksProtocol, 0, 0, false, false},
		{"bad connect version", &testSOCKSProxy{mode: proxyBadConnectVer}, socksAuthNone, errSocksProtocol, 1, 0, false, false},
		{"short connect response", &testSOCKSProxy{mode: proxyShortConnect}, socksAuthNone, errSocksProtocol, 1, 0, false, false},
		{"connect rejected", &testSOCKSProxy{mode: proxyRepFail}, socksAuthNone, errSocksReply, 1, 0, false, false},
		{"hang auth", &testSOCKSProxy{mode: proxyHangAuth}, socksAuthNone, errSocksCanceled, 0, 0, true, false},
		{"hang userpass", &testSOCKSProxy{mode: proxyHangUserPass}, socksAuthPass, errSocksCanceled, 0, 0, true, false},
		{"hang connect", &testSOCKSProxy{mode: proxyHangConnect}, socksAuthNone, errSocksCanceled, 1, 0, true, false},
		{"banner and success data", &testSOCKSProxy{mode: proxyBannerWithResp, label: "BANNER"}, socksAuthNone, nil, 1, 0, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Configure the whole proxy before starting it so its auth mode and
			// expected method are fixed for the scenario.
			if tc.proxy.auth == "" {
				tc.proxy.auth = tc.auth
			}
			if tc.auth == socksAuthPass && (tc.proxy.username == "" || tc.proxy.password == "") {
				tc.proxy.username, tc.proxy.password = "u", " p "
			}
			p := startTestSOCKSProxy(t, tc.proxy)
			n := socksNode("P", "P", testPort(t), "127.0.0.1", p.port(), tc.auth, p.username, p.password)
			nw, err := buildNetwork(t.Context(), []node{n})
			if err != nil {
				t.Fatal(err)
			}
			defer nw.scope.Close()
			dialCtx := t.Context()
			var cancel context.CancelFunc
			if tc.timeout {
				dialCtx, cancel = context.WithTimeout(t.Context(), 150*time.Millisecond)
				defer cancel()
			} else if tc.cancelAfter {
				dialCtx, cancel = context.WithCancel(t.Context())
				defer cancel()
			}
			c, err := nw.dials[path{exit: "P"}](dialCtx, M.ParseSocksaddr("exit.test:80"))
			if tc.wantErr != nil {
				if err == nil {
					c.Close()
					t.Fatal("expected handshake failure")
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got error %v, want %v", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if tc.cancelAfter {
					cancel()
				}
				// The established tunnel must survive cancellation of the dial context.
				if _, err := c.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(p.label))
				if _, err := io.ReadFull(c, buf); err != nil || string(buf) != p.label {
					t.Fatalf("label %q err %v", buf, err)
				}
			}
			offers, requests, auths, _ := p.snapshot()
			wantMethod := byte(socks5.AuthTypeNotRequired)
			if tc.auth == socksAuthPass {
				wantMethod = socks5.AuthTypeUsernamePassword
			}
			if len(offers) == 0 {
				t.Fatal("proxy received no auth offer")
			}
			for _, offer := range offers {
				if len(offer) != 1 || offer[0] != wantMethod {
					t.Fatalf("offered methods %v, want only %d", offer, wantMethod)
				}
			}
			if len(requests) != tc.wantConn {
				t.Fatalf("CONNECT count %d, want %d (requests=%v)", len(requests), tc.wantConn, requests)
			}
			if tc.wantConn > 0 && requests[0].Command != socks5.CommandConnect {
				t.Fatalf("unexpected command %v", requests[0].Command)
			}
			if len(auths) != tc.wantAuth {
				t.Fatalf("auth attempts %v, want %d", auths, tc.wantAuth)
			}
			if tc.wantAuth > 0 && auths[0] != p.username+":"+p.password {
				t.Fatalf("unexpected auth credentials %q", auths[0])
			}
		})
	}
}

func TestSOCKS5NoLocalDNSAndUnicodeCredentials(t *testing.T) {
	p := startTestSOCKSProxy(t, &testSOCKSProxy{label: "U", username: "пользователь", password: " пароль "})
	n := socksNode("P", "P", testPort(t), "127.0.0.1", p.port(), socksAuthPass, "пользователь", " пароль ")
	nw, err := buildNetwork(t.Context(), []node{n})
	if err != nil {
		t.Fatal(err)
	}
	defer nw.scope.Close()
	c, err := nw.dials[path{exit: "P"}](t.Context(), M.ParseSocksaddr("exit.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{1})
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "U" {
		t.Fatalf("got %q err %v", buf, err)
	}
	_, requests, _, _ := p.snapshot()
	if len(requests) != 1 || requests[0].Destination.Fqdn != "exit.test" || requests[0].Destination.Port != 80 {
		t.Fatalf("destination not preserved: %+v", requests)
	}
}

func TestSOCKS5MixedGraphAllSixRows(t *testing.T) {
	// VLESS exit on loopback (test VPS). Its relay role disabled.
	fin := localVPS(t, &testVPS{name: "FIN"})
	fin.RelayEnabled = false
	// SOCKS5 exit on TEST-NET, mapped to a local proxy by a test lower dialer.
	exitProxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "PX", username: "exit-u", password: "exit-p"})
	const testNetAddr = "198.51.100.20:1080"
	exitNode := socksNode("PX", "PX", testPort(t), "198.51.100.20", 1080, socksAuthPass, "exit-u", "exit-p")
	exitNode.RelayEnabled = true
	// SOCKS5 relay on loopback with different credentials.
	relayProxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "RX", username: "relay-u", password: "relay-p"})
	relayNode := socksNode("RX", "RX", testPort(t), "127.0.0.1", relayProxy.port(), socksAuthPass, "relay-u", "relay-p")
	relayNode.RelayEnabled = true
	// VLESS relay which can only reach the SOCKS5 exit address through its test peer mapping.
	vlessRelay := &testVPS{
		name:     "GER",
		peer:     M.ParseSocksaddrHostPort("198.51.100.20", 1080),
		peerAddr: exitProxy.addr(),
	}
	vlessRelay.forward.Store(true)
	vlessRelay.routes = map[string]string{
		testNetAddr: exitProxy.addr(),
		fmt.Sprintf("%s:%d", fin.Server, fin.ServerPort): fmt.Sprintf("%s:%d", fin.Server, fin.ServerPort),
	}
	ger := localVPS(t, vlessRelay)

	// For path PX/RX: RX receives CONNECT for TEST-NET and forwards to exitProxy.
	relayProxy.forward = map[string]string{testNetAddr: exitProxy.addr()}

	nodes := []node{fin, exitNode, relayNode, ger}
	nw, err := buildNetworkWith(t.Context(), nodes, testMappedDialer(map[string]string{testNetAddr: exitProxy.addr()}))
	if err != nil {
		t.Fatal(err)
	}
	defer nw.scope.Close()
	// Check path list restrictions: local SOCKS exit only direct.
	for _, p := range []path{{exit: "PX"}, {exit: "FIN"}, {exit: "FIN", via: "PX"}, {exit: "FIN", via: "RX"}, {exit: "PX", via: "GER"}, {exit: "PX", via: "RX"}, {exit: "RX"}} {
		if nw.dials[p] == nil {
			t.Fatalf("missing path %v", p)
		}
	}
	rows := []struct {
		name  string
		p     path
		want  string
		check func(t *testing.T)
	}{
		{"no-via VLESS", path{exit: "FIN"}, "FIN", nil},
		{"no-via SOCKS5", path{exit: "PX"}, "PX", func(t *testing.T) {
			_, reqs, _, _ := exitProxy.snapshot()
			if len(reqs) == 0 || reqs[len(reqs)-1].Destination.Fqdn != "exit.test" {
				t.Fatalf("exit proxy did not receive target CONNECT: %v", reqs)
			}
		}},
		{"VLESS via VLESS", path{exit: "FIN", via: "GER"}, "FIN", nil},
		{"VLESS via SOCKS5", path{exit: "FIN", via: "RX"}, "FIN", func(t *testing.T) {
			_, reqs, _, _ := relayProxy.snapshot()
			found := false
			for _, r := range reqs {
				if r.Destination.IsValid() && r.Destination.String() == net.JoinHostPort(fin.Server, fmt.Sprint(fin.ServerPort)) {
					found = true
				}
			}
			if !found {
				t.Fatalf("SOCKS relay did not get VLESS address: %+v", reqs)
			}
		}},
		{"SOCKS5 via VLESS", path{exit: "PX", via: "GER"}, "PX", nil},
		{"SOCKS5 via SOCKS5", path{exit: "PX", via: "RX"}, "PX", func(t *testing.T) {
			_, reqs, auths, _ := relayProxy.snapshot()
			found := false
			for _, r := range reqs {
				if r.Destination.IsValid() && r.Destination.String() == testNetAddr {
					found = true
				}
			}
			if !found {
				t.Fatalf("first proxy did not get second proxy address: %+v", reqs)
			}
			for _, a := range auths {
				if !strings.HasPrefix(a, "relay-u:") {
					t.Fatalf("first proxy received foreign credentials: %v", auths)
				}
			}
			_, exitReqs, exitAuths, _ := exitProxy.snapshot()
			if len(exitReqs) == 0 || exitReqs[len(exitReqs)-1].Destination.Fqdn != "exit.test" {
				t.Fatalf("second proxy did not get target: %+v", exitReqs)
			}
			for _, a := range exitAuths {
				if !strings.HasPrefix(a, "exit-u:") {
					t.Fatalf("second proxy received foreign credentials: %v", exitAuths)
				}
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			c, err := nw.dials[row.p](ctx, M.ParseSocksaddr("exit.test:80"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(row.want))
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != row.want {
				t.Fatalf("got %q want %s err %v", buf, row.want, err)
			}
			if row.check != nil {
				row.check(t)
			}
		})
	}
}

func TestSOCKS5PathRestrictions(t *testing.T) {
	// SOCKS5 exit on loopback must not build relay paths.
	lbExit := startTestSOCKSProxy(t, &testSOCKSProxy{})
	local := socksNode("LOCAL", "LOCAL", testPort(t), "127.0.0.1", lbExit.port(), socksAuthNone, "", "")
	fin := localVPS(t, &testVPS{name: "FIN"})
	// SOCKS5 relay loopback is still allowed as first node for other exits.
	lbRelay := startTestSOCKSProxy(t, &testSOCKSProxy{})
	relay := socksNode("RELAY", "RELAY", testPort(t), "127.0.0.1", lbRelay.port(), socksAuthNone, "", "")
	relay.RelayEnabled = true
	paths := pathList([]node{local, fin, relay})
	for _, p := range paths {
		if p.exit == "LOCAL" && p.via != "" {
			t.Fatalf("relay path for loopback SOCKS5 exit built: %v", p)
		}
	}
	found := false
	for _, p := range paths {
		if p == (path{exit: "FIN", via: "RELAY"}) {
			found = true
		}
	}
	if !found {
		t.Fatal("local SOCKS5 relay must be usable as via for other exit")
	}
}

func TestSOCKS5APIEditingAndSnapshots(t *testing.T) {
	p := startTestSOCKSProxy(t, &testSOCKSProxy{label: "PX", username: "old-user", password: "old-password"})
	g, db := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	defer func() { _ = db }()
	n := socksNode("", "PX", testPort(t), "127.0.0.1", p.port(), socksAuthPass, "old-user", "old-password")
	apiRequest(t, g, "POST", "/api/nodes", testSOCKSNodeInput(n, true), 204)
	s := waitState(t, g, func(s snapshot) bool { return len(s.Nodes) == 1 && s.Nodes[0].Status == "DIRECT" })
	id := s.Nodes[0].ID
	raw := apiRequest(t, g, "GET", "/api/state", nil, 200)
	for _, secret := range []string{"old-user", "old-password", `"uuid"`, `"server_name"`, `"flow"`, `"public_key"`, `"short_id"`} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("SOCKS5 state leaked or included foreign field %q: %s", secret, raw)
		}
	}
	var snap snapshot
	json.Unmarshal(raw, &snap)
	if len(snap.Nodes) != 1 || snap.Nodes[0].Type != "socks5" || snap.Nodes[0].SocksAuth != "password" {
		t.Fatalf("bad node view: %+v", snap.Nodes)
	}
	// Wrong pair shape is rejected.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(), "socks_auth": "password",
		"socks_username": "new",
	}, 400)
	// Changing type is forbidden.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "vless", "name": "PX", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(),
		"socks_auth": "password", "socks_username": "new", "socks_password": "new",
	}, 400)
	// Foreign VLESS field present even empty is rejected.
	apiRequest(t, g, "POST", "/api/nodes", map[string]any{
		"type": "socks5", "name": "BAD", "listen_port": testPort(t), "server": "127.0.0.1", "server_port": 1080,
		"socks_auth": "none", "flow": "",
	}, 400)
	// Null is rejected.
	apiRequest(t, g, "POST", "/api/nodes", map[string]any{
		"type": "socks5", "name": "BAD2", "listen_port": testPort(t), "server": "127.0.0.1", "server_port": 1080,
		"socks_auth": "none", "socks_username": nil,
	}, 400)
	// Rename / port change preserves the saved pair without reading it.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX-2", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(), "socks_auth": "password",
	}, 204)
	// Changing remote address without a new pair is rejected.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX-2", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port() + 1, "socks_auth": "password",
	}, 400)
	// Replace pair with spaces preserved.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX-2", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(), "socks_auth": "password",
		"socks_username": "new-user", "socks_password": " new-pass ",
	}, 204)
	// Disable auth: pair removed from stored JSON.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX-2", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(), "socks_auth": "none",
	}, 204)
	var cfg string
	if err := db.QueryRow(`SELECT config FROM nodes WHERE id=?`, id).Scan(&cfg); err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"new-user", " new-pass ", "old-user", "old-password", "socks_username", "socks_password"} {
		if strings.Contains(cfg, leaked) {
			t.Fatalf("stored config still contains %q: %s", leaked, cfg)
		}
	}
	if !strings.Contains(cfg, `"type":"socks5"`) || !strings.Contains(cfg, `"socks_auth":"none"`) {
		t.Fatalf("unexpected stored config: %s", cfg)
	}
	// Returning to password without a pair fails; old pair does not return.
	apiRequest(t, g, "PUT", "/api/nodes/"+id, map[string]any{
		"type": "socks5", "name": "PX-2", "listen_port": n.ListenPort, "server": "127.0.0.1", "server_port": p.port(), "socks_auth": "password",
	}, 400)
}

func TestSOCKS5ProxyEndpointRecursionAndDBValidation(t *testing.T) {
	// IPv4-mapped unspecified and multicast representations must be rejected
	// before any routing or collision checks.
	for _, addr := range []string{"::ffff:0.0.0.0", "::ffff:224.0.0.1"} {
		bad := socksNode("BAD", "BAD", testPort(t), addr, 1080, socksAuthNone, "", "")
		if err := validate([]node{bad}); err == nil {
			t.Fatalf("validate accepted normalized unspecified/multicast address %s", addr)
		}
		if err := validateConfig([]node{bad}, nil); err == nil {
			t.Fatalf("validateConfig accepted %s", addr)
		}
	}
	// Proxy address equal to Relay own input is rejected for any proposed config.
	port := testPort(t)
	n := socksNode("A", "A", port, "127.0.0.1", port, socksAuthNone, "", "")
	if err := validateProxyEndpoints([]node{n}, nil, "127.0.0.1"); err == nil {
		t.Fatal("expected self-input recursion rejection")
	}
	// Full API path: mapped loopback proxy pointing at its own input is rejected.
	apiG, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	for _, body := range []map[string]any{
		{"type": "socks5", "name": "MappedSelf", "listen_port": port, "server": "::ffff:127.0.0.1", "server_port": port, "socks_auth": "none"},
		{"type": "socks5", "name": "MappedUnspecified", "listen_port": testPort(t), "server": "::ffff:0.0.0.0", "server_port": 1080, "socks_auth": "none"},
	} {
		apiRequest(t, apiG, "POST", "/api/nodes", body, 400)
	}
	if s := apiG.state(); len(s.Nodes) != 0 {
		t.Fatalf("rejected mapped addresses created nodes: %+v", s.Nodes)
	}
	b := balancer{ID: "b", Name: "B", ListenPort: port, Policy: policyFastest}
	n2 := socksNode("A", "A", testPort(t), "127.0.0.1", port, socksAuthNone, "", "")
	if err := validateProxyEndpoints([]node{n2}, []balancer{b}, "127.0.0.1"); err == nil {
		t.Fatal("expected balancer input recursion rejection")
	}
	// Normalized IPv6 forms compare equal.
	n3 := socksNode("A", "A", port, "::ffff:127.0.0.1", port, socksAuthNone, "", "")
	if err := validateProxyEndpoints([]node{n3}, nil, "127.0.0.1"); err == nil {
		t.Fatal("expected IPv4-mapped address rejection")
	}

	// Old VLESS JSON without type works; unknown type stops startup.
	filename := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"id": "FIN", "name": "FIN", "listen_port": testPort(t), "relay_enabled": false,
		"server": "192.0.2.1", "server_port": 443, "server_name": "example.org", "fingerprint": "chrome", "flow": "",
		"uuid": "00000000-0000-0000-0000-000000000001", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "",
	}
	data, _ := json.Marshal(legacy)
	if _, err := raw.Exec(`INSERT INTO nodes(id, config) VALUES(?, ?)`, "FIN", string(data)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]any{"id": "BAD", "type": "http", "name": "BAD", "listen_port": testPort(t), "server": "192.0.2.2", "server_port": 80}
	badData, _ := json.Marshal(bad)
	if _, err := raw.Exec(`INSERT INTO nodes(id, config) VALUES(?, ?)`, "BAD", string(badData)); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err := openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := startGateway(t.Context(), db, testSettings()); err == nil {
		t.Fatal("unknown node type must fail startup")
	}
	if _, err := db.Exec(`DELETE FROM nodes WHERE id='BAD'`); err != nil {
		t.Fatal(err)
	}
	g, err := startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatalf("legacy VLESS startup failed: %v", err)
	}
	defer g.close()
	if s := g.state(); len(s.Nodes) != 1 || s.Nodes[0].Type != "vless" {
		t.Fatalf("legacy node view: %+v", s.Nodes)
	}
}

func TestSOCKS5RelayScenarioF(t *testing.T) {
	vps := localVPS(t, &testVPS{name: "B"})
	actualB := net.JoinHostPort(vps.Server, fmt.Sprint(vps.ServerPort))
	// B is only reachable through relay A. Its direct address is a local link
	// that accepts and immediately closes connections, so direct probes fail
	// without depending on external network routing.
	rejectPort, rejectUp := testLink(t, actualB)
	rejectUp.Store(false)
	bVia := net.JoinHostPort("127.0.0.1", fmt.Sprint(rejectPort))
	vps.Server, vps.ServerPort = "127.0.0.1", rejectPort
	vps.RelayEnabled = false
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{
		label: "A", username: "relay-login", password: "relay-pass", forward: map[string]string{bVia: actualB},
	})
	relay := socksNode("A", "A", testPort(t), "127.0.0.1", proxy.port(), socksAuthPass, "relay-login", "relay-pass")
	relay.RelayEnabled = true
	g, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	apiRequest(t, g, "POST", "/api/nodes", testSOCKSNodeInput(relay, true), 204)
	apiRequest(t, g, "POST", "/api/nodes", vlessInput(vps), 204)
	// B starts NO_ROUTE while direct probes fail; A is DIRECT. Then B/A becomes healthy.
	s := waitState(t, g, func(s snapshot) bool {
		for _, n := range s.Nodes {
			if n.Name == "B" && n.Status == "RELAY" && n.Via == nodeIDByName(s, "A") {
				return true
			}
		}
		return false
	})
	bID := nodeIDByName(s, "B")
	aID := nodeIDByName(s, "A")
	// Direct B path must be unhealthy; only B/A is usable.
	g.mu.Lock()
	directB := g.routes[path{exit: bID}]
	viaA := g.routes[path{exit: bID, via: aID}]
	directHealthy := directB != nil && directB.healthy
	viaHealthy := viaA != nil && g.routes.usable(viaA)
	g.mu.Unlock()
	if directHealthy || !viaHealthy {
		t.Fatalf("unexpected health: direct=%v via=%v", directHealthy, viaHealthy)
	}
	// Two client connections to B without local proxy credentials succeed,
	// with Relay authenticating to A on a fresh connection each time.
	openB := func() (net.Conn, error) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vps.ListenPort), time.Second)
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		code, err := socks5ClientConnect(c, "exit.test:80")
		if err != nil || code != socks5.ReplyCodeSuccess {
			c.Close()
			return nil, fmt.Errorf("CONNECT code=%d err=%v", code, err)
		}
		return c, nil
	}
	_, reqBefore, authBefore, _ := proxy.snapshot()
	conns := make([]net.Conn, 0, 2)
	for range 2 {
		c, err := openB()
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte{1})
		buf := make([]byte, 1)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "B" {
			t.Fatalf("exit label %q err %v", buf, err)
		}
		conns = append(conns, c)
	}
	_, reqAfter, authAfter, _ := proxy.snapshot()
	if len(reqAfter)-len(reqBefore) < 2 {
		t.Fatalf("A did not receive CONNECT for each client tunnel: before=%d after=%d", len(reqBefore), len(reqAfter))
	}
	if len(authAfter)-len(authBefore) < 2 {
		t.Fatalf("A did not authenticate each client tunnel: before=%d after=%d", len(authBefore), len(authAfter))
	}
	bViaCount := 0
	for i, r := range reqAfter {
		if i < len(reqBefore) {
			continue
		}
		if r.Destination.Fqdn == "exit.test" {
			t.Fatalf("A received site destination %v; it must only get the proxy address", r.Destination)
		}
		if r.Destination.String() == bVia {
			bViaCount++
		}
	}
	if bViaCount < 2 {
		t.Fatalf("A received %d B CONNECTs, want at least 2", bViaCount)
	}
	for _, a := range authAfter {
		if a != "relay-login:relay-pass" {
			t.Fatalf("unexpected A credentials %q", a)
		}
	}
	// New connection rejected at A auth: no CONNECT on that connection, client 0x03.
	proxy.rejectAuth.Store(true)
	_, reqRejectBefore, _, _ := proxy.snapshot()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vps.ListenPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	code, err := socks5ClientConnect(c, "exit.test:80")
	if err != nil || code != socks5.ReplyCodeNetworkUnreachable {
		t.Fatalf("auth failure should yield 0x03, got code=%d err=%v", code, err)
	}
	_, reqRejectAfter, _, _ := proxy.snapshot()
	// Background probes may also fail auth, but they must not send CONNECT either.
	if len(reqRejectAfter) != len(reqRejectBefore) {
		t.Fatalf("rejected auth sent CONNECT: before=%d after=%d", len(reqRejectBefore), len(reqRejectAfter))
	}
	for _, c := range conns {
		c.Close()
	}
}

func TestSOCKS5GatewayDirectRelayAndSticky(t *testing.T) {
	// Direct SOCKS proxy + VLESS relay; direct proxy probe succeeds, and the
	// gateway port forwards through it. Also check sticky only DIRECT.
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "PX"})
	cfg := stickyTestSettings()
	g, _ := newIntegrationGatewayWithConfig(t, cfg)
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Sticky", "listen_port": balPort, "policy": policyStickyFastest}, 204)
	fin := localVPS(t, &testVPS{name: "FIN"})
	fin.RelayEnabled = false
	inFin := vlessInput(fin)
	apiRequest(t, g, "POST", "/api/nodes", inFin, 204)
	px := socksNode("", "PX", testPort(t), "127.0.0.1", proxy.port(), socksAuthNone, "", "")
	apiRequest(t, g, "POST", "/api/nodes", testSOCKSNodeInput(px, false), 204)
	s := waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 2 && s.Nodes[0].Status == "DIRECT" && s.Nodes[1].Status == "DIRECT" && len(s.Balancers) == 1 && s.Balancers[0].Status == "READY"
	})
	if s.Balancers[0].HealthyExits != 2 {
		t.Fatalf("sticky should see both DIRECT exits: %+v", s.Balancers[0])
	}
	pxID := nodeIDByName(s, "PX")
	finID := nodeIDByName(s, "FIN")
	// Make metrics deterministic: PX must be the preferred DIRECT exit.
	g.mu.Lock()
	now := time.Now()
	for id, latency := range map[string]time.Duration{pxID: 10 * time.Millisecond, finID: 80 * time.Millisecond} {
		r := g.routes[path{exit: id}]
		r.health = health{healthy: true, checked: now, latency: latency}
		r.deprioritizedUntil = time.Time{}
	}
	g.mu.Unlock()
	if preferred := g.state().Balancers[0].PreferredExit; preferred != pxID {
		t.Fatalf("preferred exit = %q, want PX %s", preferred, pxID)
	}
	for _, port := range []uint16{px.ListenPort, balPort} {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		resp, err := socks5ClientConnect(c, "exit.test:80")
		if err != nil || resp != socsSuccess {
			t.Fatalf("port %d CONNECT: %v %v", port, resp, err)
		}
		c.Write([]byte{1})
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "PX" {
			t.Fatalf("port %d exit label %q err %v", port, buf, err)
		}
		c.Close()
	}
	balID := s.Balancers[0].ID
	g.mu.Lock()
	table := g.sticky[balID]
	bindingCount := 0
	bindingExit := ""
	if table != nil {
		bindingCount = len(table.bindings)
		for _, binding := range table.bindings {
			bindingExit = binding.exit
		}
	}
	g.mu.Unlock()
	if bindingCount != 1 || bindingExit != pxID {
		t.Fatalf("expected one sticky binding to PX %s, got count=%d exit=%q", pxID, bindingCount, bindingExit)
	}
}

func TestSOCKS5CredentialBoundaries(t *testing.T) {
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "B"})
	g, db := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	listenPort := testPort(t)
	base := func(auth string) map[string]any {
		return map[string]any{
			"type": "socks5", "name": "Bounds", "listen_port": listenPort, "relay_enabled": false,
			"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": auth,
		}
	}
	readConfig := func(id string) map[string]any {
		t.Helper()
		var raw string
		if err := db.QueryRow(`SELECT config FROM nodes WHERE id=?`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	put := func(id string, auth, user, pass string) (int, []byte) {
		t.Helper()
		body := base(auth)
		if auth == socksAuthPass {
			body["socks_username"] = user
			body["socks_password"] = pass
		}
		var buf bytes.Buffer
		enc, _ := json.Marshal(body)
		req := httptest.NewRequest("PUT", "http://127.0.0.1:29000/api/nodes/"+id, bytes.NewReader(enc))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Relay", "1")
		w := httptest.NewRecorder()
		g.handler().ServeHTTP(w, req)
		buf.Write(w.Body.Bytes())
		return w.Code, buf.Bytes()
	}
	// 0 bytes and 256 bytes are rejected; 1 and 255 bytes are accepted.
	apiRequest(t, g, "POST", "/api/nodes", func() map[string]any {
		b := base(socksAuthPass)
		b["socks_username"], b["socks_password"] = "u", "p"
		return b
	}(), 204)
	id := g.state().Nodes[0].ID
	if cfg := readConfig(id); cfg["socks_username"] != "u" || cfg["socks_password"] != "p" {
		t.Fatalf("short credentials not stored: %+v", cfg)
	}
	for _, creds := range []struct {
		name, user, pass string
		code             int
	}{
		{"empty both", "", "", 400},
		{"empty user", "", "p", 400},
		{"empty pass", "u", "", 400},
		{"256 ascii", "u", strings.Repeat("x", 256), 400},
		{"256 utf8", "u", strings.Repeat("ё", 128), 400},
		{"255 ascii", strings.Repeat("u", 255), strings.Repeat("p", 255), 204},
		{"254 utf8", " user ", strings.Repeat("ё", 127), 204},
	} {
		code, body := put(id, socksAuthPass, creds.user, creds.pass)
		if code != creds.code {
			t.Fatalf("%s: HTTP %d want %d: %s", creds.name, code, creds.code, body)
		}
		if code == 204 {
			cfg := readConfig(id)
			if cfg["socks_username"] != creds.user || cfg["socks_password"] != creds.pass {
				t.Fatalf("%s: credentials altered: %#v", creds.name, cfg)
			}
		}
	}
	// Invalid error response must not echo rejected credentials.
	marker := "NEVER_ECHO_SECRET"
	code, errBody := put(id, socksAuthPass, marker, strings.Repeat("z", 256))
	if code != 400 || bytes.Contains(errBody, []byte(marker)) {
		t.Fatalf("bad credential response code=%d body=%s", code, errBody)
	}
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSOCKS5SecretsNotInSSEOrLogs(t *testing.T) {
	oldWriter := log.Writer()
	logs := new(lockedLogBuffer)
	log.SetOutput(logs)
	defer log.SetOutput(oldWriter)

	const secretUser = "UNIQUE_SOCKS_USER_9f3c"
	const secretPass = "UNIQUE_SOCKS_PASS_7a2e"
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "PX", username: secretUser, password: secretPass})
	g, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	body := map[string]any{
		"type": "socks5", "name": "Secrets", "listen_port": testPort(t), "relay_enabled": true,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "password",
		"socks_username": secretUser, "socks_password": secretPass,
	}
	apiRequest(t, g, "POST", "/api/nodes", body, 204)
	waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 1 && s.Nodes[0].Status == "DIRECT"
	})
	id := g.state().Nodes[0].ID
	// Error response with malformed pair must not echo values or field names.
	bad := map[string]any{
		"type": "socks5", "name": "Secrets", "listen_port": g.state().Nodes[0].ListenPort, "relay_enabled": true,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "password",
		"socks_username": secretUser,
	}
	errBody := apiRequest(t, g, "PUT", "/api/nodes/"+id, bad, 400)
	stateRaw := apiRequest(t, g, "GET", "/api/state", nil, 200)

	// Fetch the initial SSE snapshot from the real streaming endpoint.
	srv := httptest.NewServer(g.handler())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sseLine, err := bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	if err != nil || !strings.HasPrefix(sseLine, "data: ") {
		t.Fatalf("bad SSE snapshot: %q err=%v", sseLine, err)
	}
	g.close()
	outputs := map[string][]byte{
		"state": stateRaw, "sse": []byte(sseLine), "error": errBody,
		"logs": []byte(logs.String()),
	}
	for name, out := range outputs {
		for _, forbidden := range []string{secretUser, secretPass, "socks_username", "socks_password", "password="} {
			if bytes.Contains(out, []byte(forbidden)) {
				t.Fatalf("%s leaked %q: %s", name, forbidden, out)
			}
		}
	}
}

func TestSOCKS5MixedHealthResetOnPairChange(t *testing.T) {
	const testNetAddr = "198.51.100.20:1080"
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "P", username: "old-u", password: "old-p"})
	eVPS := &testVPS{name: "E", routes: map[string]string{testNetAddr: proxy.addr()}}
	e := localVPS(t, eVPS)
	e.RelayEnabled = true
	p := socksNode("P", "P", testPort(t), "198.51.100.20", 1080, socksAuthPass, "old-u", "old-p")
	p.RelayEnabled = true
	cfg := stickyTestSettings()
	cfg.socksDialer = testMappedDialer(map[string]string{testNetAddr: proxy.addr()})
	g, _ := newIntegrationGatewayWithConfig(t, cfg)
	apiRequest(t, g, "POST", "/api/nodes", testSOCKSNodeInput(p, true), 204)
	apiRequest(t, g, "POST", "/api/nodes", vlessInput(e), 204)
	s := waitState(t, g, func(s snapshot) bool { return len(s.Nodes) == 2 })
	pID := nodeIDByName(s, "P")
	eID := nodeIDByName(s, "E")
	// Wait for the initial checks to finish, then set synthetic health results.
	deadline := time.Now().Add(3 * time.Second)
	for {
		g.mu.Lock()
		busy := false
		for _, r := range g.routes {
			if r.busy {
				busy = true
			}
		}
		g.mu.Unlock()
		if !busy || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	oldChecked := time.Now()
	g.mu.Lock()
	for _, pth := range []path{{exit: pID}, {exit: pID, via: eID}, {exit: eID, via: pID}, {exit: eID}} {
		r := g.routes[pth]
		if r == nil {
			g.mu.Unlock()
			t.Fatalf("missing route %v", pth)
		}
		r.health = health{healthy: true, checked: oldChecked, latency: 321 * time.Millisecond, failures: 1}
		r.lastStart = oldChecked
	}
	g.mu.Unlock()
	apiRequest(t, g, "PUT", "/api/nodes/"+pID, map[string]any{
		"type": "socks5", "name": "P", "listen_port": p.ListenPort, "relay_enabled": true,
		"server": "198.51.100.20", "server_port": 1080, "socks_auth": "password",
		"socks_username": "new-u", "socks_password": "new-p",
	}, 204)
	g.mu.Lock()
	kept := g.routes[path{exit: eID}]
	if kept == nil || !kept.checked.Equal(oldChecked) || kept.latency != 321*time.Millisecond || kept.failures != 1 || !kept.healthy {
		g.mu.Unlock()
		t.Fatalf("unrelated E/ health was not preserved: %+v", kept)
	}
	for _, pth := range []path{{exit: pID}, {exit: pID, via: eID}, {exit: eID, via: pID}} {
		r := g.routes[pth]
		if r == nil {
			g.mu.Unlock()
			t.Fatalf("missing route %v after update", pth)
		}
		if r.checked.Equal(oldChecked) {
			g.mu.Unlock()
			t.Fatalf("route %v kept stale health after P credential change: %+v", pth, r)
		}
	}
	g.mu.Unlock()
}

func TestSOCKS5ConfigVersionConflict(t *testing.T) {
	proxy := startTestSOCKSProxy(t, &testSOCKSProxy{label: "V", username: "u", password: "p"})
	g, db := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	port := testPort(t)
	body := map[string]any{
		"type": "socks5", "name": "Versioned", "listen_port": port, "relay_enabled": false,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "password",
		"socks_username": "u", "socks_password": "p",
	}
	apiRequest(t, g, "POST", "/api/nodes", body, 204)
	s := g.state()
	id := s.Nodes[0].ID
	if s.Nodes[0].ConfigVersion != 1 {
		t.Fatalf("initial config_version=%d, want 1", s.Nodes[0].ConfigVersion)
	}
	// First update with the current version succeeds and increments it.
	req1 := map[string]any{
		"type": "socks5", "name": "Versioned", "listen_port": port, "relay_enabled": false,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "password",
		"config_version": 1,
	}
	apiRequest(t, g, "PUT", "/api/nodes/"+id, req1, 204)
	if got := g.state().Nodes[0].ConfigVersion; got != 2 {
		t.Fatalf("config_version after update=%d, want 2", got)
	}
	// A stale form trying to disable auth must be rejected and keep the pair.
	stale := map[string]any{
		"type": "socks5", "name": "Stale rename", "listen_port": port, "relay_enabled": false,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "none",
		"config_version": 1,
	}
	errBody := apiRequest(t, g, "PUT", "/api/nodes/"+id, stale, 409)
	if !bytes.Contains(errBody, []byte("изменена")) {
		t.Fatalf("unexpected conflict error: %s", errBody)
	}
	var raw string
	if err := db.QueryRow(`SELECT config FROM nodes WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if stored["socks_auth"] != "password" || stored["socks_username"] != "u" || stored["socks_password"] != "p" {
		t.Fatalf("stale update changed stored credentials: %#v", stored)
	}
	if got := g.state().Nodes[0]; got.ConfigVersion != 2 || got.Name != "Versioned" {
		t.Fatalf("stale update changed node: %+v", got)
	}
	// Requests without config_version remain backward compatible.
	legacy := map[string]any{
		"type": "socks5", "name": "Legacy put", "listen_port": port, "relay_enabled": false,
		"server": "127.0.0.1", "server_port": proxy.port(), "socks_auth": "password",
	}
	apiRequest(t, g, "PUT", "/api/nodes/"+id, legacy, 204)
	if got := g.state().Nodes[0]; got.ConfigVersion != 3 || got.Name != "Legacy put" {
		t.Fatalf("legacy PUT state: %+v", got)
	}
}

const socsSuccess = socks5.ReplyCodeSuccess

func socks5ClientConnect(c net.Conn, target string) (byte, error) {
	rd := varbin.StubReader(c)
	c.Write([]byte{5, 1, 0})
	var auth [2]byte
	if _, err := io.ReadFull(c, auth[:]); err != nil {
		return 0xff, err
	}
	dst := M.ParseSocksaddr(target)
	req := []byte{5, 1, 0}
	var buf bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&buf, dst); err != nil {
		return 0xff, err
	}
	req = append(req, buf.Bytes()...)
	if _, err := c.Write(req); err != nil {
		return 0xff, err
	}
	resp, err := socks5.ReadResponse(rd)
	return resp.ReplyCode, err
}

func vlessInput(n node) map[string]any {
	return map[string]any{
		"type": "vless", "name": n.Name, "listen_port": n.ListenPort, "relay_enabled": n.RelayEnabled,
		"server": n.Server, "server_port": n.ServerPort, "server_name": n.ServerName,
		"fingerprint": n.Fingerprint, "flow": n.Flow,
		"uuid": n.UUID, "public_key": n.PublicKey, "short_id": n.ShortID,
	}
}

// Silence unused imports that may be used conditionally during iteration.
var _ = log.New
