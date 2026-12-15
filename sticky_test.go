package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func newStickyTestGateway() *gateway {
	g := newBalancerTestGateway(balancerTestSettings())
	g.sticky = map[string]*stickyTable{}
	return g
}

func setupStickyBalancer(g *gateway, id string, port uint16, policy string) {
	g.balancers = []balancer{{ID: id, Name: id, ListenPort: port, Policy: policy}}
	g.syncCounters(g.nodes, g.balancers)
	g.reconcileStickyTables(nil, g.nodes, nil, g.balancers)
}

func okPipe() (net.Conn, error) {
	left, right := net.Pipe()
	right.Close()
	return left, nil
}

func TestStickyOnlyDirectCandidatesAndRanking(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "USA", 29081)
	addTestNode(g, "FIN", 29082)
	addTestNode(g, "GER", 29083)
	addTestDirectRoute(g, "USA", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g, "GER", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g, "FIN", now, 1*time.Millisecond, 0, now)
	// FIN has a very fast relay path, but sticky only accepts DIRECT.
	viaGER := path{exit: "FIN", via: "GER"}
	g.routes[viaGER] = &route{path: viaGER, health: health{healthy: true, checked: now, latency: time.Millisecond}}
	g.active["FIN"] = path{exit: "FIN", via: "GER"}
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)

	cands := g.candidatesForPolicy(policyStickyFastest, now, "")
	if len(cands) != 2 || cands[0].exit != "GER" || cands[1].exit != "USA" || cands[0].path.via != "" || cands[1].path.via != "" {
		t.Fatalf("unexpected sticky candidates: %+v", cands)
	}
	// Unchecked, recovering and NO_ROUTE nodes are excluded.
	g.routes[path{exit: "GER"}].checked = time.Time{}
	g.routes[path{exit: "USA"}].health.recovering = true
	g.routes[path{exit: "USA"}].health.healthy = false
	addTestNode(g, "NL", 29084)
	g.active["NL"] = path{}
	g.routes[path{exit: "NL"}] = &route{path: path{exit: "NL"}, health: health{healthy: true, checked: now}}
	if cands = g.candidatesForPolicy(policyStickyFastest, now, ""); len(cands) != 0 {
		t.Fatalf("expected no eligible DIRECT candidates, got %+v", cands)
	}
}

func TestStickyBindingStabilityAndState(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "GER", 29081)
	addTestNode(g, "FIN", 29082)
	addTestDirectRoute(g, "GER", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g, "FIN", now, 30*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	g.sticky["b1"].bindings[netip.MustParseAddr("203.0.113.3")] = &stickyBinding{exit: "FIN"}

	ipA := netip.MustParseAddr("203.0.113.1")
	ipB := netip.MustParseAddr("203.0.113.2")
	p, bindingA, ok := g.selectStickyFirstLocked(g.balancers[0], ipA, now)
	if !ok || bindingA.exit != "FIN" || p.exit != "FIN" || p.via != "" {
		t.Fatalf("first A should bind FIN, got %v %+v", p, bindingA)
	}

	// Make GER much faster and FIN slightly degraded but still healthy.
	g.routes[path{exit: "GER"}].latency = 10 * time.Millisecond
	g.routes[path{exit: "FIN"}].latency = 60 * time.Millisecond
	g.routes[path{exit: "FIN"}].failures = 1
	g.routes[path{exit: "FIN"}].deprioritizedUntil = now.Add(clientErrorCooldown)
	g.routes[path{exit: "FIN"}].checked = now.Add(-time.Hour) // stale but valid binding

	p, againA, ok := g.selectStickyFirstLocked(g.balancers[0], ipA, now)
	if !ok || againA != bindingA || p.exit != "FIN" {
		t.Fatalf("existing A binding must stay on FIN, got %v %+v", p, againA)
	}

	// A different IP without a binding uses the current best DIRECT (GER).
	p, bindingB, ok := g.selectStickyFirstLocked(g.balancers[0], ipB, now)
	if !ok || bindingB == bindingA || bindingB.exit != "GER" || p.exit != "GER" {
		t.Fatalf("new IP should choose GER, got %v %+v", p, bindingB)
	}

	// Another balancer has independent bindings for the same IP.
	g.balancers = append(g.balancers, balancer{ID: "b2", Name: "b2", ListenPort: 29101, Policy: policyStickyFastest})
	g.syncCounters(g.nodes, g.balancers)
	g.reconcileStickyTables(nil, g.nodes, g.balancers[:1], g.balancers)
	table2 := g.sticky["b2"]
	if table2 == nil || len(table2.bindings) != 0 {
		t.Fatal("new sticky balancer should start with an empty table")
	}
	// State shows preferred for a new IP and never creates bindings.
	beforeA := table2.bindings[ipA]
	s := g.state()
	if len(s.Balancers) != 2 || s.Balancers[0].PreferredExit != "GER" || s.Balancers[0].PreferredVia != "" || s.Balancers[0].HealthyExits != 2 {
		t.Fatalf("unexpected sticky state: %+v", s.Balancers)
	}
	if table2.bindings[ipA] != beforeA || len(table2.bindings) != 0 {
		t.Fatal("state read modified sticky bindings")
	}
}

func TestStickyConnectRetryKeepsOtherIPs(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "GER", 29081)
	addTestNode(g, "FIN", 29082)
	addTestDirectRoute(g, "GER", now, 10*time.Millisecond, 0, now)
	addTestDirectRoute(g, "FIN", now, 30*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	key := listenerKey{kindBalancer, "b1"}
	l := &listener{key: key, port: 29100}
	g.listeners[key] = l

	ipA := netip.MustParseAddr("203.0.113.1")
	ipB := netip.MustParseAddr("203.0.113.2")
	table := g.sticky["b1"]
	// Pre-bind another IP to GER; another connection's failure must not move it.
	_, bindingB, ok := g.selectStickyFirstLocked(g.balancers[0], ipB, now)
	if !ok || bindingB.exit != "GER" {
		t.Fatal("expected B bound to GER")
	}

	var attempts []string
	gerFails := true
	g.routes[path{exit: "GER"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		attempts = append(attempts, "GER")
		if gerFails {
			return nil, errors.New("dial failed")
		}
		return okPipe()
	}
	g.routes[path{exit: "FIN"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		attempts = append(attempts, "FIN")
		return okPipe()
	}

	s := g.connect(key, l, ipA, M.ParseSocksaddr("example.test:80"))
	if s == nil || s.exit != "FIN" {
		t.Fatalf("expected successful retry on FIN, got %+v", s)
	}
	s.remote.Close()
	if len(attempts) != 2 || attempts[0] != "GER" || attempts[1] != "FIN" {
		t.Fatalf("attempts=%v, want [GER FIN]", attempts)
	}
	if table.bindings[ipA].exit != "FIN" {
		t.Fatalf("A binding should be replaced by FIN, got %+v", table.bindings[ipA])
	}
	if table.bindings[ipB] != bindingB || table.bindings[ipB].exit != "GER" {
		t.Fatal("B binding changed because of A failure")
	}
	if g.balancerRetries["b1"].n.Load() != 1 {
		t.Fatalf("retries=%d, want 1", g.balancerRetries["b1"].n.Load())
	}

	// Next request of A uses FIN directly, even though GER now works and is faster.
	attempts = nil
	gerFails = false
	g.routes[path{exit: "FIN"}].latency = 200 * time.Millisecond
	s = g.connect(key, l, ipA, M.ParseSocksaddr("example.test:80"))
	if s == nil || s.exit != "FIN" {
		t.Fatalf("next A request should keep FIN, got %+v", s)
	}
	s.remote.Close()
	if len(attempts) != 1 || attempts[0] != "FIN" {
		t.Fatalf("next A attempts=%v, want [FIN]", attempts)
	}
	// B still uses GER despite its cooldown from A's failed dial.
	attempts = nil
	s = g.connect(key, l, ipB, M.ParseSocksaddr("example.test:80"))
	if s == nil || s.exit != "GER" {
		t.Fatalf("B should use GER, got %+v", s)
	}
	s.remote.Close()
	if len(attempts) != 1 || attempts[0] != "GER" {
		t.Fatalf("B attempts=%v, want [GER]", attempts)
	}
}

func TestStickySingleNoCandidateAndDoubleFailure(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "GER", 29081)
	addTestDirectRoute(g, "GER", now, 10*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	key := listenerKey{kindBalancer, "b1"}
	l := &listener{key: key, port: 29100}
	g.listeners[key] = l
	ip := netip.MustParseAddr("203.0.113.10")
	var calls atomic.Int32
	g.routes[path{exit: "GER"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("dial failed")
	}
	if s := g.connect(key, l, ip, M.ParseSocksaddr("example.test:80")); s != nil {
		t.Fatal("expected failure")
	}
	if calls.Load() != 1 || g.balancerRetries["b1"].n.Load() != 0 || len(g.sticky["b1"].bindings) != 0 {
		t.Fatalf("single candidate failure: calls=%d retries=%d bindings=%d", calls.Load(), g.balancerRetries["b1"].n.Load(), len(g.sticky["b1"].bindings))
	}

	// Two candidates, both fail: two attempts, failed binding removed.
	addTestNode(g, "FIN", 29082)
	addTestDirectRoute(g, "FIN", now, 30*time.Millisecond, 0, now)
	// Rebuild sticky table state after adding a node.
	g.reconcileStickyTables(g.nodes[:1], g.nodes, g.balancers, g.balancers)
	g.routes[path{exit: "FIN"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("dial failed")
	}
	calls.Store(0)
	if s := g.connect(key, l, ip, M.ParseSocksaddr("example.test:80")); s != nil {
		t.Fatal("expected double failure")
	}
	if calls.Load() != 2 || g.balancerRetries["b1"].n.Load() != 1 || len(g.sticky["b1"].bindings) != 0 {
		t.Fatalf("double failure: calls=%d retries=%d bindings=%d", calls.Load(), g.balancerRetries["b1"].n.Load(), len(g.sticky["b1"].bindings))
	}

	// No DIRECT candidate: no dials and no empty binding.
	g.active["GER"] = path{exit: "GER", via: "FIN"}
	g.active["FIN"] = path{exit: "FIN", via: "GER"}
	calls.Store(0)
	if s := g.connect(key, l, ip, M.ParseSocksaddr("example.test:80")); s != nil {
		t.Fatal("expected no candidate failure")
	}
	if calls.Load() != 0 || len(g.sticky["b1"].bindings) != 0 {
		t.Fatalf("no-candidate failure performed calls=%d bindings=%d", calls.Load(), len(g.sticky["b1"].bindings))
	}
}

func TestStickyConcurrentSameIP(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "B", 29081)
	addTestNode(g, "C", 29082)
	addTestDirectRoute(g, "B", now, 10*time.Millisecond, 0, now)
	addTestDirectRoute(g, "C", now, 20*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	key := listenerKey{kindBalancer, "b1"}
	l := &listener{key: key, port: 29100}
	g.listeners[key] = l
	ip := netip.MustParseAddr("203.0.113.20")

	// Two parallel first requests share the same binding even if metrics change.
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var bCalls atomic.Int32
	g.routes[path{exit: "B"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		bCalls.Add(1)
		started <- struct{}{}
		<-release
		return okPipe()
	}
	g.routes[path{exit: "C"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("C must not be used")
	}
	type result struct {
		s *session
	}
	results := make(chan result, 2)
	go func() { results <- result{g.connect(key, l, ip, M.ParseSocksaddr("example.test:80"))} }()
	<-started
	g.routes[path{exit: "C"}].latency = time.Millisecond // C is now faster, binding must remain B
	go func() { results <- result{g.connect(key, l, ip, M.ParseSocksaddr("example.test:80"))} }()
	<-started
	close(release)
	for i := 0; i < 2; i++ {
		r := <-results
		if r.s == nil || r.s.exit != "B" {
			t.Fatalf("parallel first result=%+v, want B", r.s)
		}
		r.s.remote.Close()
	}
	if bCalls.Load() != 2 || g.sticky["b1"].bindings[ip].exit != "B" {
		t.Fatal("parallel first requests did not share B")
	}

	// Simultaneous failures of B select a single replacement C.
	startedFail := make(chan struct{}, 2)
	releaseFail := make(chan struct{})
	g.routes[path{exit: "B"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		startedFail <- struct{}{}
		<-releaseFail
		return nil, errors.New("B failed")
	}
	var cCalls atomic.Int32
	g.routes[path{exit: "C"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		cCalls.Add(1)
		return okPipe()
	}
	for i := 0; i < 2; i++ {
		go func() { results <- result{g.connect(key, l, ip, M.ParseSocksaddr("example.test:80"))} }()
	}
	<-startedFail
	<-startedFail
	close(releaseFail)
	for i := 0; i < 2; i++ {
		r := <-results
		if r.s == nil || r.s.exit != "C" {
			t.Fatalf("parallel retry result=%+v, want C", r.s)
		}
		r.s.remote.Close()
	}
	if cCalls.Load() != 2 || g.sticky["b1"].bindings[ip].exit != "C" || g.balancerRetries["b1"].n.Load() != 2 {
		t.Fatalf("concurrent failure result cCalls=%d binding=%+v retries=%d", cCalls.Load(), g.sticky["b1"].bindings[ip], g.balancerRetries["b1"].n.Load())
	}
}

func TestStickyConditionalReplacementAndReconcile(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "B", 29081)
	addTestNode(g, "C", 29082)
	addTestDirectRoute(g, "B", now, 10*time.Millisecond, 0, now)
	addTestDirectRoute(g, "C", now, 20*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	ip := netip.MustParseAddr("203.0.113.30")
	table := g.sticky["b1"]
	oldBinding := &stickyBinding{exit: "B"}
	table.bindings[ip] = oldBinding

	// Late error after B -> C -> B must not remove the new B binding.
	table.bindings[ip] = &stickyBinding{exit: "C"}
	newB := &stickyBinding{exit: "B"}
	table.bindings[ip] = newB
	g.handleStickyDialFailureLocked("b1", ip, table, oldBinding, "B", now, false)
	if table.bindings[ip] != newB {
		t.Fatal("late failure removed newer B binding")
	}
	// Retry must not redial a binding that equals the failed exit.
	if _, _, ok := g.selectStickyRetryLocked(g.balancers[0], ip, now, "B"); ok {
		t.Fatal("retry must not use failed exit B")
	}
	if table.bindings[ip] != newB {
		t.Fatal("retry changed newer B binding")
	}

	// Replacing the gateway table during dial makes late failure a no-op.
	fresh := newStickyTable()
	g.sticky["b1"] = fresh
	g.handleStickyDialFailureLocked("b1", ip, table, newB, "B", now, true)
	if len(fresh.bindings) != 0 {
		t.Fatal("stale handler modified replacement table")
	}

	// Reconcile lifecycle.
	nodeFIN := node{ID: "FIN", fields: fields{Name: "FIN", Server: "192.0.2.1", ServerPort: 443, ServerName: "example.org", Fingerprint: "chrome"}, credentials: credentials{UUID: "u", PublicKey: "k"}}
	nodeGER := node{ID: "GER", fields: fields{Name: "GER", Server: "192.0.2.2", ServerPort: 443, ServerName: "example.org", Fingerprint: "chrome"}, credentials: credentials{UUID: "u2", PublicKey: "k"}}
	bSticky := balancer{ID: "b1", Name: "Auto", ListenPort: 29100, Policy: policyStickyFastest}
	g.sticky = map[string]*stickyTable{"b1": {bindings: map[netip.Addr]*stickyBinding{
		netip.MustParseAddr("203.0.113.1"): {exit: "FIN"},
		netip.MustParseAddr("203.0.113.2"): {exit: "GER"},
	}}}
	preserved := g.sticky["b1"]
	renamedFIN := nodeFIN
	renamedFIN.Name = "FIN-renamed"
	renamedGER := nodeGER
	renamedGER.Name = "GER-renamed"
	renamedB := bSticky
	renamedB.Name = "Renamed"
	nodeUSA := node{ID: "USA", fields: fields{Name: "USA", Server: "192.0.2.3", ServerPort: 443, ServerName: "example.org", Fingerprint: "chrome"}}
	g.reconcileStickyTables([]node{nodeFIN, nodeGER}, []node{renamedFIN, renamedGER, nodeUSA}, []balancer{bSticky}, []balancer{renamedB})
	if g.sticky["b1"] != preserved || len(preserved.bindings) != 2 {
		t.Fatal("rename/add node should preserve sticky table and bindings")
	}

	// Delete FIN and change GER transport: both bindings go, table stays.
	changedGER := renamedGER
	changedGER.Fingerprint = "firefox"
	g.reconcileStickyTables([]node{renamedFIN, renamedGER}, []node{changedGER}, []balancer{renamedB}, []balancer{renamedB})
	if g.sticky["b1"] != preserved || len(preserved.bindings) != 0 {
		t.Fatal("deleted/changed-transport bindings were not removed")
	}

	preserved.bindings[netip.MustParseAddr("203.0.113.4")] = &stickyBinding{exit: "GER"}
	// Port change clears and replaces table.
	portChanged := bSticky
	portChanged.ListenPort = 29101
	g.reconcileStickyTables([]node{changedGER}, []node{changedGER}, []balancer{bSticky}, []balancer{portChanged})
	if g.sticky["b1"] == preserved || len(g.sticky["b1"].bindings) != 0 {
		t.Fatal("port change must replace sticky table with empty one")
	}
	// Policy off removes table; enabling creates a new empty table.
	fastest := portChanged
	fastest.Policy = policyFastest
	g.reconcileStickyTables([]node{changedGER}, []node{changedGER}, []balancer{portChanged}, []balancer{fastest})
	if _, ok := g.sticky["b1"]; ok {
		t.Fatal("fastest policy must remove sticky table")
	}
	g.reconcileStickyTables([]node{changedGER}, []node{changedGER}, []balancer{fastest}, []balancer{portChanged})
	if g.sticky["b1"] == nil || len(g.sticky["b1"].bindings) != 0 {
		t.Fatal("enabling sticky policy must create an empty table")
	}
}

func TestStickyTableReplacementDuringDialAbortsRetry(t *testing.T) {
	now := time.Now()
	g := newStickyTestGateway()
	addTestNode(g, "B", 29081)
	addTestNode(g, "C", 29082)
	addTestDirectRoute(g, "B", now, 10*time.Millisecond, 0, now)
	addTestDirectRoute(g, "C", now, 20*time.Millisecond, 0, now)
	setupStickyBalancer(g, "b1", 29100, policyStickyFastest)
	key := listenerKey{kindBalancer, "b1"}
	l := &listener{key: key, port: 29100}
	g.listeners[key] = l

	started := make(chan struct{})
	release := make(chan struct{})
	g.routes[path{exit: "B"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		close(started)
		<-release
		return nil, errors.New("B failed")
	}
	var cCalls atomic.Int32
	g.routes[path{exit: "C"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		cCalls.Add(1)
		return okPipe()
	}
	done := make(chan *session, 1)
	ip := netip.MustParseAddr("203.0.113.40")
	go func() { done <- g.connect(key, l, ip, M.ParseSocksaddr("example.test:80")) }()
	<-started
	// Simulate a port/policy change committing during dial: the old handler
	// must not retry or write into the new table.
	oldTable := g.sticky["b1"]
	g.mu.Lock()
	oldBinding := oldTable.bindings[ip]
	g.mu.Unlock()
	g.sticky["b1"] = newStickyTable()
	close(release)
	if s := <-done; s != nil {
		t.Fatal("stale handler must not retry after table replacement")
	}
	if cCalls.Load() != 0 {
		t.Fatalf("stale handler dialed C %d times", cCalls.Load())
	}
	if oldBinding == nil || oldTable.bindings[ip] != oldBinding {
		t.Fatal("stale handler modified old table")
	}
	if len(g.sticky["b1"].bindings) != 0 {
		t.Fatal("stale handler wrote bindings into new table")
	}
}

func TestStickyRemoteIPNormalization(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.ParseIP("127.0.0.2"), Port: 1234}, "127.0.0.2"},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.2"), Port: 1234}, "127.0.0.2"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}, "2001:db8::1"},
	}
	for _, tc := range cases {
		if got := remoteIP(tc.addr).String(); got != tc.want {
			t.Fatalf("remoteIP(%v)=%q, want %q", tc.addr, got, tc.want)
		}
	}
}
