package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func newBalancerTestGateway(cfg settings) *gateway {
	return &gateway{
		ctx: context.Background(), cfg: cfg,
		listeners:       map[listenerKey]*listener{},
		inputCounters:   map[listenerKey]*counter{},
		exitCounters:    map[string]*counter{},
		balancerRetries: map[string]*counter{},
		balancerFailed:  map[string]*counter{},
		balancerReady:   map[string]bool{},
		routes:          routes{},
		active:          map[string]path{},
	}
}

func balancerTestSettings() settings {
	return settings{listenHost: "127.0.0.1", interval: 5 * time.Second, standby: 30 * time.Second, retry: 5 * time.Second, timeout: 3 * time.Second, fall: 2, rise: 3, probeURLs: []string{"http://probe.test/"}}
}

func addTestDirectRoute(g *gateway, id string, now time.Time, latency time.Duration, failures int, checked time.Time) {
	p := path{exit: id}
	g.routes[p] = &route{path: p, health: health{healthy: true, checked: checked, latency: latency, failures: failures}}
}

func addTestNode(g *gateway, id string, port uint16) {
	g.nodes = append(g.nodes, node{ID: id, fields: fields{Name: id, ListenPort: port}})
	g.active[id] = path{exit: id}
}

func TestBalancerFastestOrdering(t *testing.T) {
	now := time.Now()
	g := newBalancerTestGateway(balancerTestSettings())
	addTestNode(g, "USA", 29081)
	addTestNode(g, "FIN", 29082)
	addTestNode(g, "GER", 29083)
	addTestDirectRoute(g, "USA", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g, "FIN", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g, "GER", now, 10*time.Millisecond, 1, now)

	first, exit := g.selectBalancerPath(now)
	if exit != "FIN" || first.exit != "FIN" || first.via != "" {
		t.Fatalf("tie-break should choose FIN, got %q via %q", exit, first.via)
	}

	// Stale metrics rank after fresh metrics with the same failure count.
	g.routes[path{exit: "FIN"}].checked = now.Add(-time.Minute)
	p, exit := g.selectBalancerPath(now)
	if exit != "USA" || p.exit != "USA" {
		t.Fatalf("fresh USA should beat stale FIN, got %q", exit)
	}

	// Cooldown ranks a path after paths without cooldown.
	g.routes[path{exit: "USA"}].deprioritizedUntil = now.Add(2 * time.Second)
	p, exit = g.selectBalancerPath(now)
	if exit != "FIN" || p.exit != "FIN" {
		t.Fatalf("non-cooled FIN should beat cooled USA, got %q", exit)
	}

	// Order of nodes must not affect tie-break.
	g2 := newBalancerTestGateway(balancerTestSettings())
	addTestNode(g2, "FIN", 29081)
	addTestNode(g2, "USA", 29082)
	addTestDirectRoute(g2, "FIN", now, 50*time.Millisecond, 0, now)
	addTestDirectRoute(g2, "USA", now, 50*time.Millisecond, 0, now)
	if _, exit := g2.selectBalancerPath(now); exit != "FIN" {
		t.Fatalf("map/order-dependent tie-break: %q", exit)
	}
}

func TestBalancerRetryIndependenceBeforeCooldown(t *testing.T) {
	now := time.Now()
	g := newBalancerTestGateway(balancerTestSettings())
	addTestNode(g, "GER", 29080)
	addTestNode(g, "USA", 29081)
	addTestNode(g, "FIN", 29082)
	addTestDirectRoute(g, "GER", now, 40*time.Millisecond, 0, now)
	addTestDirectRoute(g, "USA", now, 100*time.Millisecond, 0, now)
	g.routes[path{exit: "USA"}].deprioritizedUntil = now.Add(2 * time.Second)
	// FIN's direct route is unhealthy; it can only use GER as a relay.
	g.routes[path{exit: "FIN", via: ""}] = &route{path: path{exit: "FIN", via: ""}, health: health{healthy: false, checked: now}}
	viaGER := path{exit: "FIN", via: "GER"}
	g.routes[viaGER] = &route{path: viaGER, health: health{healthy: true, checked: now, latency: 60 * time.Millisecond}}

	p, exit := g.selectBalancerRetry(now, path{exit: "GER"})
	if exit != "USA" || p.via != "" {
		t.Fatalf("category 1 USA must win over category 2 FIN via GER even on cooldown, got %q via %q", exit, p.via)
	}

	// Without an independent exit, category 2 is used.
	g.routes[path{exit: "USA"}].health.healthy = false
	p, exit = g.selectBalancerRetry(now, path{exit: "GER"})
	if exit != "FIN" || p.via != "GER" {
		t.Fatalf("want FIN via GER in category 2, got %q via %q", exit, p.via)
	}

	// Category 3: another path for the failed exit itself.
	g3 := newBalancerTestGateway(balancerTestSettings())
	addTestNode(g3, "FIN", 29080)
	g3.routes[path{exit: "FIN", via: ""}] = &route{path: path{exit: "FIN", via: ""}, health: health{healthy: true, checked: now, latency: 50 * time.Millisecond}}
	g3.active["FIN"] = path{}
	p, exit = g3.selectBalancerRetry(now, viaGER)
	if exit != "FIN" || p.via != "" {
		t.Fatalf("want alternate direct path for FIN, got %q via %q", exit, p.via)
	}
}

func TestBalancerStateNoRouteDefaults(t *testing.T) {
	now := time.Now()
	g := newBalancerTestGateway(balancerTestSettings())
	g.balancers = []balancer{{ID: "b1", Name: "Auto", ListenPort: 29080, Policy: "fastest"}}
	g.syncCounters(nil, g.balancers)
	s := g.state()
	if len(s.Balancers) != 1 {
		t.Fatal("missing balancer")
	}
	b := s.Balancers[0]
	if b.Status != "NO_ROUTE" || b.HealthyExits != 0 || b.StaleExits != 0 || b.PreferredExit != "" || b.PreferredVia != "" || b.LatencyMS != 0 || b.PreferredCheckedAt != "" || b.PreferredStale {
		t.Fatalf("unexpected NO_ROUTE fields: %+v", b)
	}

	addTestNode(g, "FIN", 29081)
	addTestDirectRoute(g, "FIN", now, 42*time.Millisecond, 0, now)
	g.syncCounters(g.nodes, g.balancers)
	s = g.state()
	b = s.Balancers[0]
	if b.Status != "READY" || b.HealthyExits != 1 || b.PreferredExit != "FIN" || b.PreferredVia != "" || b.LatencyMS != 42 || b.PreferredStale {
		t.Fatalf("unexpected READY fields: %+v", b)
	}
}

func TestBalancerConnectRetriesIndependentExit(t *testing.T) {
	now := time.Now()
	g := newBalancerTestGateway(balancerTestSettings())
	addTestNode(g, "GER", 29080)
	addTestNode(g, "USA", 29081)
	addTestDirectRoute(g, "GER", now, 10*time.Millisecond, 0, now)
	addTestDirectRoute(g, "USA", now, 100*time.Millisecond, 0, now)
	g.balancers = []balancer{{ID: "b1", Name: "Auto", ListenPort: 29082, Policy: "fastest"}}
	g.syncCounters(g.nodes, g.balancers)
	key := listenerKey{kindBalancer, "b1"}
	l := &listener{key: key, port: 29082}
	g.listeners[key] = l

	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	var got []path
	g.routes[path{exit: "GER"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		got = append(got, path{exit: "GER"})
		return nil, net.ErrClosed
	}
	g.routes[path{exit: "USA"}].dial = func(context.Context, M.Socksaddr) (net.Conn, error) {
		got = append(got, path{exit: "USA"})
		return left, nil
	}
	s := g.connect(key, l, netip.MustParseAddr("127.0.0.1"), M.ParseSocksaddr("example.test:80"))
	if s == nil || s.remote != left || s.exit != "USA" {
		t.Fatalf("unexpected session %+v", s)
	}
	if len(got) != 2 || got[0] != (path{exit: "GER"}) || got[1] != (path{exit: "USA"}) {
		t.Fatalf("dialed %v", got)
	}
	if g.balancerRetries["b1"].n.Load() != 1 {
		t.Fatalf("retries=%d, want 1", g.balancerRetries["b1"].n.Load())
	}
	if g.routes[path{exit: "GER"}].deprioritizedUntil.IsZero() {
		t.Fatal("failed path did not get cooldown")
	}
}

func TestCooldownDelayedProbeDoesNotClear(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	var once sync.Once
	started := make(chan struct{})
	release := make(chan struct{})
	blockingDial := func(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	directDial := func(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}

	cfg := testSettings()
	g := newBalancerTestGateway(cfg)
	p := path{exit: "FIN"}
	r := &route{path: p, health: health{healthy: true}, dial: blockingDial}
	g.routes[p] = r
	g.active["FIN"] = p

	done := make(chan struct{})
	go func() {
		g.check(context.Background(), r)
		close(done)
	}()
	<-started
	g.mu.Lock()
	r.lastClientErrorAt = time.Now()
	r.deprioritizedUntil = time.Now().Add(clientErrorCooldown)
	g.mu.Unlock()
	close(release)
	<-done
	g.mu.Lock()
	kept := !r.deprioritizedUntil.IsZero()
	g.mu.Unlock()
	if !kept {
		t.Fatal("probe started before client error must not clear cooldown")
	}

	r.dial = directDial
	g.check(context.Background(), r)
	g.mu.Lock()
	cleared := r.deprioritizedUntil.IsZero()
	g.mu.Unlock()
	if !cleared {
		t.Fatal("probe started after client error should clear cooldown")
	}
}

func TestValidateBalancersLimitsAndConflicts(t *testing.T) {
	b := balancer{ID: "b", Name: "Auto", ListenPort: 29080, Policy: "fastest"}
	var many []balancer
	for i := 0; i < maxBalancers+1; i++ {
		many = append(many, balancer{ID: string(rune('a' + i)), Name: "B" + string(rune('a'+i)), ListenPort: uint16(29000 + i), Policy: "fastest"})
	}
	if validateBalancers(many) == nil {
		t.Fatal("expected max balancer limit error")
	}
	validNode := node{ID: "n", fields: fields{Name: "N", ListenPort: 29080, Server: "192.0.2.1", ServerPort: 443, ServerName: "example.org", Fingerprint: "chrome"}, credentials: credentials{UUID: "00000000-0000-0000-0000-000000000001", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	if err := validateConfig([]node{validNode}, []balancer{b}); err == nil {
		t.Fatal("expected port conflict")
	}
	if err := validateBalancers([]balancer{b, {ID: "b2", Name: "auto", ListenPort: 29081, Policy: "fastest"}}); err == nil {
		t.Fatal("expected duplicate name")
	}
}

func BenchmarkBalancerSelection32(b *testing.B) {
	now := time.Now()
	g := newBalancerTestGateway(balancerTestSettings())
	for i := 0; i < 32; i++ {
		id := string(rune('A' + i))
		addTestNode(g, id, uint16(29000+i))
		addTestDirectRoute(g, id, now, time.Duration(20+i)*time.Millisecond, 0, now)
		for j := 0; j < 31; j++ {
			via := string(rune('A' + j))
			if via == id {
				continue
			}
			p := path{exit: id, via: via}
			g.routes[p] = &route{path: p, health: health{healthy: true, checked: now, latency: time.Duration(30+i) * time.Millisecond}}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.balancerCandidates(now, "")
	}
}
