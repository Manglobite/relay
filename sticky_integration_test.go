//go:build with_utls

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func newIntegrationGatewayWithConfig(t *testing.T, cfg settings) (*gateway, *sql.DB) {
	t.Helper()
	db, err := openDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := startGateway(t.Context(), db, cfg)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		g.close()
		db.Close()
	})
	return g, db
}

func stickyTestSettings() settings {
	cfg := testSettings()
	cfg.interval = 10 * time.Second
	cfg.standby = 30 * time.Second
	cfg.retry = 5 * time.Second
	cfg.timeout = 2 * time.Second
	return cfg
}

func nodeIDByName(s snapshot, name string) string {
	for _, n := range s.Nodes {
		if n.Name == name {
			return n.ID
		}
	}
	return ""
}

func dialSOCKSFrom(t *testing.T, ip string, port uint16, wantExit string) (net.Conn, error) {
	t.Helper()
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)},
		Timeout:   time.Second,
	}
	c, err := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := socks.ClientHandshake5(c, socks5.CommandConnect, M.ParseSocksaddr("exit.test:80"), "", "")
	if wantExit == "" {
		if err == nil || resp.ReplyCode != socks5.ReplyCodeNetworkUnreachable {
			c.Close()
			return nil, fmt.Errorf("want 0x03, got %v err=%v", resp, err)
		}
		c.Close()
		return nil, nil
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.ReplyCode != socks5.ReplyCodeSuccess {
		c.Close()
		return nil, fmt.Errorf("SOCKS reply %v", resp)
	}
	checkExit(t, c, wantExit)
	return c, nil
}

func TestStickySocksByClientIPAndPolicyLifecycle(t *testing.T) {
	g, db := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Stable", "listen_port": balPort, "policy": "sticky-fastest"}, 204)
	balID := g.state().Balancers[0].ID

	fin := localVPS(t, &testVPS{name: "FIN"})
	ger := localVPS(t, &testVPS{name: "GER"})
	for _, n := range []node{fin, ger} {
		in := nodeInput{fields: n.fields, UUID: &n.UUID, PublicKey: &n.PublicKey, ShortID: &n.ShortID}
		apiRequest(t, g, "POST", "/api/nodes", in, 204)
	}
	s := waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 2 && s.Nodes[0].Status == "DIRECT" && s.Nodes[1].Status == "DIRECT" &&
			len(s.Balancers) == 1 && s.Balancers[0].Status == "READY" && s.Balancers[0].HealthyExits == 2
	})
	finID := nodeIDByName(s, "FIN")
	gerID := nodeIDByName(s, "GER")

	setLatency := func(fin, ger time.Duration) {
		g.mu.Lock()
		defer g.mu.Unlock()
		now := time.Now()
		for id, lat := range map[string]time.Duration{finID: fin, gerID: ger} {
			r := g.routes[path{exit: id}]
			r.health = health{healthy: true, checked: now, latency: lat}
		}
	}
	setLatency(30*time.Millisecond, 50*time.Millisecond)

	requestExit := func(ip, want string) {
		t.Helper()
		c, err := dialSOCKSFrom(t, ip, balPort, want)
		if err != nil {
			t.Fatal(err)
		}
		if c != nil {
			c.Close()
		}
	}

	const ipA, ipB, ipC = "127.0.0.2", "127.0.0.3", "127.0.0.4"
	requestExit(ipA, "FIN")
	setLatency(60*time.Millisecond, 20*time.Millisecond)
	requestExit(ipA, "FIN") // existing binding ignores newer faster exit
	requestExit(ipB, "GER")

	g.mu.Lock()
	table := g.sticky[balID]
	boundA, boundB := table.bindings[netip.MustParseAddr(ipA)], table.bindings[netip.MustParseAddr(ipB)]
	// Stale metrics must not invalidate an existing binding, but are counted in state.
	g.routes[path{exit: finID}].checked = time.Now().Add(-time.Hour)
	g.mu.Unlock()
	if boundA == nil || boundA.exit != finID || boundB == nil || boundB.exit != gerID {
		t.Fatalf("unexpected bindings A=%+v B=%+v", boundA, boundB)
	}
	requestExit(ipA, "FIN")

	// Reading state shows preferred for a new IP and never creates/mutates bindings.
	s = g.state()
	if b := s.Balancers[0]; b.Policy != policyStickyFastest || b.PreferredExit != gerID || b.PreferredVia != "" || b.HealthyExits != 2 || b.StaleExits != 1 {
		t.Fatalf("unexpected sticky state: %+v", b)
	}
	rawState, _ := json.Marshal(s)
	if strings.Contains(string(rawState), ipB) {
		t.Fatal("client IP leaked into state")
	}
	g.mu.Lock()
	if len(g.sticky[balID].bindings) != 2 {
		g.mu.Unlock()
		t.Fatal("state read changed bindings")
	}
	g.mu.Unlock()

	// FIN loses DIRECT and becomes reachable only via GER. Bindings to FIN are
	// removed; A must pick GER directly, never GER -> FIN.
	g.mu.Lock()
	finRoute := g.routes[path{exit: finID}]
	finRoute.health = health{healthy: false, recovering: true, checked: time.Now(), failures: 2}
	viaGER := path{exit: finID, via: gerID}
	viaRoute := g.routes[viaGER]
	viaRoute.health = health{healthy: true, checked: time.Now(), latency: 20 * time.Millisecond}
	g.selectRoutes()
	activeFIN := g.active[finID]
	g.mu.Unlock()
	if activeFIN.via != gerID {
		t.Fatalf("FIN should be RELAY via GER, got %v", activeFIN)
	}
	requestExit(ipA, "GER")
	s = g.state()
	if b := s.Balancers[0]; b.HealthyExits != 1 || b.PreferredExit != gerID || b.PreferredVia != "" {
		t.Fatalf("sticky state must count only DIRECT exits: %+v", b)
	}
	g.mu.Lock()
	if g.sticky[balID].bindings[netip.MustParseAddr(ipA)].exit != gerID {
		g.mu.Unlock()
		t.Fatal("A was not rebound to GER")
	}
	g.mu.Unlock()

	// FIN recovers and becomes faster; A and B stay on GER, new IP C gets FIN.
	g.mu.Lock()
	finRoute.health = health{healthy: true, checked: time.Now(), latency: 10 * time.Millisecond}
	g.selectRoutes()
	if g.active[finID] != (path{exit: finID}) {
		g.mu.Unlock()
		t.Fatal("FIN did not recover to DIRECT")
	}
	g.mu.Unlock()
	requestExit(ipA, "GER")
	requestExit(ipB, "GER")
	requestExit(ipC, "FIN")

	// Rename preserves table and bindings; port change clears and allocates a new table.
	g.mu.Lock()
	preserved := g.sticky[balID]
	preservedCount := len(preserved.bindings)
	g.mu.Unlock()
	// Rejected update must leave the table and bindings untouched.
	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "", "listen_port": balPort, "policy": policyStickyFastest}, 400)
	g.mu.Lock()
	if g.sticky[balID] != preserved || len(preserved.bindings) != preservedCount {
		g.mu.Unlock()
		t.Fatal("rejected update changed sticky bindings")
	}
	g.mu.Unlock()
	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Renamed", "listen_port": balPort, "policy": policyStickyFastest}, 204)
	g.mu.Lock()
	if g.sticky[balID] != preserved || len(preserved.bindings) != preservedCount {
		g.mu.Unlock()
		t.Fatal("rename cleared sticky bindings or replaced table")
	}
	g.mu.Unlock()

	newPort := reservePorts(t, 1)[0]
	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Renamed", "listen_port": newPort, "policy": policyStickyFastest}, 204)
	g.mu.Lock()
	if g.sticky[balID] == preserved || len(g.sticky[balID].bindings) != 0 {
		g.mu.Unlock()
		t.Fatal("port change did not replace sticky table")
	}
	g.mu.Unlock()

	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Renamed", "listen_port": newPort, "policy": policyFastest}, 204)
	g.mu.Lock()
	if _, ok := g.sticky[balID]; ok {
		g.mu.Unlock()
		t.Fatal("fastest policy left sticky table behind")
	}
	g.mu.Unlock()
	if s = g.state(); s.Balancers[0].Policy != policyFastest {
		t.Fatalf("policy not saved: %+v", s.Balancers[0])
	}
	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Renamed", "listen_port": newPort, "policy": policyStickyFastest}, 204)
	g.mu.Lock()
	if g.sticky[balID] == nil || len(g.sticky[balID].bindings) != 0 {
		g.mu.Unlock()
		t.Fatal("enabling sticky-fastest did not create empty table")
	}
	g.mu.Unlock()

	// Client IPs are never exposed in state (already checked above). Persistence
	// of policy without bindings is covered by the restart test.
	_ = db
}

func TestStickyRestartPersistsPolicyNotBindings(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "state.db")
	db, err := openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	port := testPort(t)
	if err := saveBalancer(db, balancer{ID: "sticky-id", Name: "Stable", ListenPort: port, Policy: policyStickyFastest}, false); err != nil {
		t.Fatal(err)
	}
	g, err := startGateway(t.Context(), db, stickyTestSettings())
	if err != nil {
		t.Fatal(err)
	}
	if s := g.state(); len(s.Balancers) != 1 || s.Balancers[0].Policy != policyStickyFastest || s.Balancers[0].ListenPort != port {
		t.Fatalf("sticky policy not loaded: %+v", s.Balancers)
	}
	ip := netip.MustParseAddr("203.0.113.77")
	g.mu.Lock()
	g.sticky["sticky-id"].bindings[ip] = &stickyBinding{exit: "FIN"}
	g.mu.Unlock()
	g.close()

	g2, err := startGateway(t.Context(), db, stickyTestSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer g2.close()
	g2.mu.Lock()
	table := g2.sticky["sticky-id"]
	g2.mu.Unlock()
	if table == nil || len(table.bindings) != 0 {
		t.Fatal("restart restored in-memory sticky bindings")
	}
	if s := g2.state(); s.Balancers[0].Policy != policyStickyFastest {
		t.Fatalf("policy lost after restart: %+v", s.Balancers[0])
	}
	rawState, _ := json.Marshal(g2.state())
	if strings.Contains(string(rawState), ip.String()) {
		t.Fatal("client IP leaked into state")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rawDB, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDB), ip.String()) {
		t.Fatal("client IP leaked into SQLite")
	}
}

func TestStickyLateErrorAfterRenameAndDeleteDuringDial(t *testing.T) {
	g, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Stable", "listen_port": balPort, "policy": policyStickyFastest}, 204)
	balID := g.state().Balancers[0].ID
	fin := localVPS(t, &testVPS{name: "FIN"})
	ger := localVPS(t, &testVPS{name: "GER"})
	for _, n := range []node{fin, ger} {
		in := nodeInput{fields: n.fields, UUID: &n.UUID, PublicKey: &n.PublicKey, ShortID: &n.ShortID}
		apiRequest(t, g, "POST", "/api/nodes", in, 204)
	}
	s := waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 2 && s.Nodes[0].Status == "DIRECT" && s.Nodes[1].Status == "DIRECT" &&
			len(s.Balancers) == 1 && s.Balancers[0].Status == "READY"
	})
	finID := nodeIDByName(s, "FIN")
	gerID := nodeIDByName(s, "GER")
	g.mu.Lock()
	now := time.Now()
	g.routes[path{exit: finID}].health = health{healthy: true, checked: now, latency: 10 * time.Millisecond}
	g.routes[path{exit: gerID}].health = health{healthy: true, checked: now, latency: 100 * time.Millisecond}
	g.mu.Unlock()

	key := listenerKey{kindBalancer, balID}
	g.mu.Lock()
	l := g.listeners[key]
	g.mu.Unlock()
	ipA := netip.MustParseAddr("127.0.0.10")

	// Block an old-generation dial to FIN, then rename FIN so apply rebuilds
	// the VLESS network and route objects while that dial is still in flight.
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	g.mu.Lock()
	oldRoute := g.routes[path{exit: finID}]
	oldTable := g.sticky[balID]
	oldRoute.dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		once.Do(func() { close(started) })
		<-release
		return nil, errors.New("late route generation failure")
	}
	g.mu.Unlock()

	done := make(chan *session, 1)
	go func() { done <- g.connect(key, l, ipA, M.ParseSocksaddr("exit.test:80")) }()
	<-started
	g.mu.Lock()
	oldBinding := oldTable.bindings[ipA]
	g.mu.Unlock()
	if oldBinding == nil || oldBinding.exit != finID {
		t.Fatalf("A not bound to FIN before rename: %+v", oldBinding)
	}

	renamed := fin.fields
	renamed.Name = "FIN-renamed"
	apiRequest(t, g, "PUT", "/api/nodes/"+finID, nodeInput{fields: renamed}, 204)

	// A new connection of the same IP succeeds through the new FIN generation
	// and keeps the existing binding.
	c, err := dialSOCKSFrom(t, ipA.String(), balPort, "FIN")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	close(release)
	if s := <-done; s != nil {
		t.Fatalf("stale old-generation handler must not retry: %+v", s)
	}
	g.mu.Lock()
	if g.sticky[balID] != oldTable || oldTable.bindings[ipA] != oldBinding || oldBinding.exit != finID {
		g.mu.Unlock()
		t.Fatal("late error from old route generation changed current binding")
	}
	g.mu.Unlock()

	// Deleting the bound node while an old dial is in flight clears its
	// bindings, but still allows this CONNECT to retry another DIRECT exit.
	ipB := netip.MustParseAddr("127.0.0.11")
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	var once2 sync.Once
	g.mu.Lock()
	g.routes[path{exit: finID}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		once2.Do(func() { close(started2) })
		<-release2
		return nil, errors.New("deleted node dial failure")
	}
	g.mu.Unlock()
	done2 := make(chan *session, 1)
	go func() { done2 <- g.connect(key, l, ipB, M.ParseSocksaddr("exit.test:80")) }()
	<-started2
	g.mu.Lock()
	if g.sticky[balID].bindings[ipB] == nil || g.sticky[balID].bindings[ipB].exit != finID {
		g.mu.Unlock()
		t.Fatal("B not bound to FIN before deletion")
	}
	g.mu.Unlock()

	apiRequest(t, g, "DELETE", "/api/nodes/"+finID, nil, 204)
	close(release2)
	sess := <-done2
	if sess == nil || sess.exit != gerID {
		t.Fatalf("CONNECT after deleting bound node should retry GER, got %+v", sess)
	}
	sess.remote.Close()
	g.mu.Lock()
	if g.sticky[balID].bindings[ipA] != nil {
		g.mu.Unlock()
		t.Fatal("deleted FIN binding for A was not cleared")
	}
	if b := g.sticky[balID].bindings[ipB]; b == nil || b.exit != gerID {
		g.mu.Unlock()
		t.Fatalf("B was not rebound to GER after node deletion: %+v", b)
	}
	g.mu.Unlock()
}

func TestStickyPolicyChangeDuringDialAbortsRetry(t *testing.T) {
	g, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Stable", "listen_port": balPort, "policy": policyStickyFastest}, 204)
	balID := g.state().Balancers[0].ID
	fin := localVPS(t, &testVPS{name: "FIN"})
	in := nodeInput{fields: fin.fields, UUID: &fin.UUID, PublicKey: &fin.PublicKey, ShortID: &fin.ShortID}
	apiRequest(t, g, "POST", "/api/nodes", in, 204)
	waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 1 && s.Nodes[0].Status == "DIRECT" && len(s.Balancers) == 1 && s.Balancers[0].Status == "READY"
	})
	finID := g.state().Nodes[0].ID
	key := listenerKey{kindBalancer, balID}
	ip := netip.MustParseAddr("127.0.0.12")
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	g.mu.Lock()
	l := g.listeners[key]
	oldTable := g.sticky[balID]
	g.routes[path{exit: finID}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		once.Do(func() { close(started) })
		<-release
		return nil, errors.New("late dial after policy change")
	}
	g.mu.Unlock()
	done := make(chan *session, 1)
	go func() { done <- g.connect(key, l, ip, M.ParseSocksaddr("exit.test:80")) }()
	<-started
	g.mu.Lock()
	if oldTable.bindings[ip] == nil || oldTable.bindings[ip].exit != finID {
		g.mu.Unlock()
		t.Fatal("expected binding before policy change")
	}
	g.mu.Unlock()

	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Stable", "listen_port": balPort, "policy": policyFastest}, 204)
	close(release)
	if s := <-done; s != nil {
		t.Fatalf("handler must not retry after policy changed during dial: %+v", s)
	}
	g.mu.Lock()
	if _, ok := g.sticky[balID]; ok {
		g.mu.Unlock()
		t.Fatal("sticky table present after policy change")
	}
	g.mu.Unlock()
	if s := g.state(); s.Balancers[0].Policy != policyFastest {
		t.Fatalf("policy not changed: %+v", s.Balancers[0])
	}
}

func TestStickyRetrySocksAndCounters(t *testing.T) {
	g, _ := newIntegrationGatewayWithConfig(t, stickyTestSettings())
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Stable", "listen_port": balPort, "policy": policyStickyFastest}, 204)
	balID := g.state().Balancers[0].ID
	fin := localVPS(t, &testVPS{name: "FIN"})
	ger := localVPS(t, &testVPS{name: "GER"})
	for _, n := range []node{fin, ger} {
		in := nodeInput{fields: n.fields, UUID: &n.UUID, PublicKey: &n.PublicKey, ShortID: &n.ShortID}
		apiRequest(t, g, "POST", "/api/nodes", in, 204)
	}
	s := waitState(t, g, func(s snapshot) bool {
		return len(s.Nodes) == 2 && s.Nodes[0].Status == "DIRECT" && s.Nodes[1].Status == "DIRECT" &&
			len(s.Balancers) == 1 && s.Balancers[0].Status == "READY"
	})
	finID := nodeIDByName(s, "FIN")
	gerID := nodeIDByName(s, "GER")
	g.mu.Lock()
	now := time.Now()
	g.routes[path{exit: finID}].health = health{healthy: true, checked: now, latency: 10 * time.Millisecond}
	g.routes[path{exit: gerID}].health = health{healthy: true, checked: now, latency: 100 * time.Millisecond}
	g.mu.Unlock()

	// Keep routes healthy but make the preferred direct dial fail: the same
	// CONNECT must retry another DIRECT and succeed.
	g.mu.Lock()
	g.routes[path{exit: finID}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("forced FIN dial failure")
	}
	g.mu.Unlock()

	const ipA = "127.0.0.5"
	c, err := dialSOCKSFrom(t, ipA, balPort, "GER")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s = g.state()
	if b := s.Balancers[0]; b.RetriesTotal != 1 || b.FailedTotal != 0 {
		t.Fatalf("retry counters after successful retry: %+v", b)
	}
	g.mu.Lock()
	if g.sticky[balID].bindings[netip.MustParseAddr(ipA)].exit != gerID {
		g.mu.Unlock()
		t.Fatal("A not rebound to GER after FIN dial failure")
	}
	if g.routes[path{exit: finID}].deprioritizedUntil.IsZero() {
		g.mu.Unlock()
		t.Fatal("failed path did not get cooldown")
	}
	g.mu.Unlock()

	// Next request of A goes straight to GER.
	c, err = dialSOCKSFrom(t, ipA, balPort, "GER")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if b := g.state().Balancers[0]; b.RetriesTotal != 1 || b.FailedTotal != 0 {
		t.Fatalf("next request should not retry: %+v", b)
	}

	// A new IP with both direct dials failing gets 0x03 after two attempts;
	// only its own binding is removed.
	g.mu.Lock()
	g.routes[path{exit: gerID}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("forced GER dial failure")
	}
	g.mu.Unlock()
	const ipB = "127.0.0.6"
	if c, err := dialSOCKSFrom(t, ipB, balPort, ""); err != nil || c != nil {
		t.Fatalf("want 0x03 on double dial failure, err=%v conn=%v", err, c)
	}
	s = g.state()
	if b := s.Balancers[0]; b.RetriesTotal != 2 || b.FailedTotal != 1 {
		t.Fatalf("counters after double failure: %+v", b)
	}
	g.mu.Lock()
	if g.sticky[balID].bindings[netip.MustParseAddr(ipB)] != nil {
		g.mu.Unlock()
		t.Fatal("failed binding B was not removed")
	}
	if g.sticky[balID].bindings[netip.MustParseAddr(ipA)].exit != gerID {
		g.mu.Unlock()
		t.Fatal("A binding was affected by B failure")
	}
	g.mu.Unlock()
}
