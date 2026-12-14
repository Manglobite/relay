//go:build with_utls

package main

import (
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	singio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

// A TCP link that can reject new connections without shutting down FIN itself.
// This is test-only; there is no fault injection mode in the gateway.
func testLink(t *testing.T, dest string) (uint16, *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	up := new(atomic.Bool)
	up.Store(true)
	ctx := t.Context()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if !up.Load() {
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				peer, err := net.DialTimeout("tcp", dest, time.Second)
				if err != nil {
					return
				}
				defer peer.Close()
				singio.CopyConn(ctx, c, peer)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), up
}

func TestSOCKSFailoverAndRecovery(t *testing.T) {
	fin := localVPS(t, &testVPS{name: "FIN"})
	fin.RelayEnabled = false
	addr := M.ParseSocksaddrHostPort(fin.Server, fin.ServerPort).String()
	port, direct := testLink(t, addr)
	fin.ServerPort = port
	relay := &testVPS{name: "GER", peer: M.ParseSocksaddrHostPort(fin.Server, port), peerAddr: addr}
	relay.forward.Store(true)
	ger := localVPS(t, relay)
	db, err := openDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, n := range []node{fin, ger} {
		if err := saveNode(db, n, false); err != nil {
			t.Fatal(err)
		}
	}
	g, err := startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	verify := func(status, via, want string) {
		t.Helper()
		deadline := time.NewTimer(6 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			s := g.state()
			ok := 0
			for _, node := range s.Nodes {
				if node.ID == "FIN" && node.Status == status && node.Via == via || node.ID == "GER" && node.Status == "DIRECT" {
					ok++
				}
			}
			if ok == 2 {
				break
			}
			select {
			case <-tick.C:
			case <-deadline.C:
				t.Fatalf("waiting for FIN=%s, GER=DIRECT; got %+v", status, s.Nodes)
			}
		}
		checkSOCKS(t, fin, want)
		checkSOCKS(t, ger, "GER")
	}
	verify("DIRECT", "", "FIN")
	direct.Store(false)
	verify("RELAY", "GER", "FIN")
	relay.forward.Store(false)
	verify("NO_ROUTE", "", "")
	direct.Store(true)
	verify("DIRECT", "", "FIN")
}
