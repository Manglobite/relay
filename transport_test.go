//go:build with_utls

package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	boxtls "github.com/sagernet/sing-box/common/tls"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	singio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

// A loopback-only VLESS Reality endpoint. It never dials the Internet: just
// one explicitly wired test peer and two synthetic domain destinations.
type testVPS struct {
	name     string
	egress   string
	peer     M.Socksaddr
	peerAddr string
	routes   map[string]string
	forward  atomic.Bool
}

func (v *testVPS) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (v *testVPS) NewConnectionEx(ctx context.Context, c net.Conn, _, dest M.Socksaddr, _ N.CloseHandlerFunc) {
	switch dest.Fqdn {
	case "probe.test":
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
	case "exit.test":
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err == nil {
			io.WriteString(c, v.name)
		}
	default:
		addr := dest.String()
		if mapped, ok := v.routes[addr]; ok {
			peer, err := net.DialTimeout("tcp", mapped, time.Second)
			if err != nil {
				return
			}
			defer peer.Close()
			singio.CopyConn(ctx, c, peer)
			return
		}
		if addr != v.egress {
			if !v.forward.Load() || !v.peer.IsValid() || dest != v.peer {
				return
			}
			// Use the loopback FIN listener through GER's own interface.
			if v.peerAddr != "" {
				addr = v.peerAddr
			}
		}
		peer, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return
		}
		defer peer.Close()
		singio.CopyConn(ctx, c, peer)
	}
}

func testPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func localVPS(t *testing.T, v *testVPS) node {
	t.Helper()
	origin := httptest.NewUnstartedServer(http.NotFoundHandler())
	origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	origin.StartTLS()
	t.Cleanup(origin.Close)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	logger := boxlog.NewNOPFactory().Logger()
	n := node{ID: v.name, fields: fields{Type: nodeTypeVLESS, Name: v.name, Server: "127.0.0.1", ServerPort: uint16(ln.Addr().(*net.TCPAddr).Port), ServerName: "example.com", Fingerprint: "chrome", Flow: "xtls-rprx-vision", ListenPort: testPort(t), RelayEnabled: true}, credentials: credentials{UUID: uuid.Must(uuid.NewV4()).String(), PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}
	tlsOpts := option.InboundTLSOptions{Enabled: true, ServerName: n.ServerName, Reality: &option.InboundRealityOptions{Enabled: true, PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes())}}
	tlsOpts.Reality.Handshake.Server = "127.0.0.1"
	tlsOpts.Reality.Handshake.ServerPort = uint16(origin.Listener.Addr().(*net.TCPAddr).Port)
	ctx := t.Context()
	tls, err := boxtls.NewRealityServer(ctx, logger, tlsOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tls.Close() })
	svc := vless.NewService[int](logger, v)
	svc.UpdateUsers([]int{1}, []string{n.UUID}, []string{n.Flow})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				conn, err := boxtls.ServerHandshake(ctx, c, tls)
				if err == nil {
					svc.NewConnection(ctx, conn, M.SocksaddrFromNet(c.RemoteAddr()), nil)
				}
			}()
		}
	}()
	return n
}

func TestRealityDirectAndDetour(t *testing.T) {
	// Only FIN may reach this TLS origin; GER can only forward to FIN.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	fin := localVPS(t, &testVPS{name: "FIN", egress: origin.Listener.Addr().String()})
	relay := &testVPS{name: "GER", peer: M.ParseSocksaddrHostPort(fin.Server, fin.ServerPort)}
	relay.forward.Store(true)
	ger := localVPS(t, relay)
	nw, err := buildNetwork(t.Context(), []node{fin, ger})
	if err != nil {
		t.Fatal(err)
	}
	defer nw.scope.Close()
	for _, p := range []path{{exit: "FIN"}, {exit: "GER"}, {exit: "FIN", via: "GER"}} {
		t.Run(p.tag(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			c, err := nw.dials[p](ctx, M.ParseSocksaddr("exit.test:80"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			checkExit(t, c, p.exit)
			if p.exit == "FIN" {
				transport := origin.Client().Transport.(*http.Transport).Clone()
				transport.DisableKeepAlives = true
				transport.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
					return nw.dials[p](ctx, M.ParseSocksaddr(addr))
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
				resp, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 204 {
					t.Fatal(resp.Status)
				}
			}
		})
	}
}

func checkExit(t *testing.T, c net.Conn, want string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var b [3]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != want {
		t.Fatalf("exit: %q, want %s, error %v", b, want, err)
	}
}

func checkSOCKS(t *testing.T, n node, want string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", n.ListenPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	resp, err := socks.ClientHandshake5(c, socks5.CommandConnect, M.ParseSocksaddr("exit.test:80"), "", "")
	if want == "" {
		if err == nil || resp.ReplyCode != socks5.ReplyCodeNetworkUnreachable {
			t.Fatalf("want NO_ROUTE, got %v %v", resp, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	checkExit(t, c, want)
}
