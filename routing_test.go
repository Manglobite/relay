package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func testSettings() settings {
	return settings{listenHost: "127.0.0.1", interval: 250 * time.Millisecond, standby: time.Second, retry: 250 * time.Millisecond, timeout: time.Second, fall: 2, rise: 3, probeURLs: []string{"http://probe.test/"}}
}

func TestStrictRouteSelection(t *testing.T) {
	cfg := testSettings()
	now := time.Now()
	direct := path{exit: "fin"}
	ger := path{exit: "ger"}
	viaGER := path{"fin", "ger"}
	usa := path{exit: "usa"}
	viaUSA := path{"fin", "usa"}
	gerViaUSA := path{"ger", "usa"}
	rs := routes{}
	for _, p := range []path{direct, ger, viaGER, usa, viaUSA, gerViaUSA} {
		rs[p] = &route{path: p}
		rs[p].record(now, 100*time.Millisecond, "", cfg)
	}
	rs[viaGER].latency = 10 * time.Millisecond
	want := func(current, expected path) {
		t.Helper()
		if got := rs.choose("fin", current, path{}); got != expected {
			t.Fatalf("got %v, want %v", got, expected)
		}
	}
	fail := func(p path) { rs[p].record(now, 0, "timeout", cfg) }
	want(viaGER, direct)
	fail(direct)
	want(direct, direct)
	fail(direct)
	want(direct, viaGER)
	if rs.choose("ger", path{}, path{}) != ger {
		t.Fatal("GER exit changed due to FIN failure")
	}
	fail(ger)
	fail(ger)
	if rs.choose("ger", ger, path{}) != gerViaUSA {
		t.Fatal("GER should be reachable via USA")
	}
	want(viaGER, viaUSA) // USA -> GER -> FIN must not be constructed.
	fail(viaUSA)
	fail(viaUSA)
	want(viaUSA, path{})
	for range 2 {
		rs[direct].record(now, time.Second, "", cfg)
	}
	want(path{}, path{})
	rs[direct].record(now, time.Second, "", cfg)
	want(viaUSA, direct)
}

func TestProbeDoesNotFollowRedirectOrUseHostDNS(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Redirect(w, r, "https://bypass.invalid/", 302)
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	calls := make(chan string, 3)
	dial := func(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
		calls <- dst.String()
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := probe(ctx, dial, []string{"http://first.invalid/bad", "http://second.invalid/ok"}); err != "" {
		t.Fatal(err)
	}
	for len(calls) > 0 {
		got = append(got, <-calls)
	}
	if !slices.Equal(got, []string{"first.invalid:80", "second.invalid:80"}) {
		t.Fatalf("unexpected probe: %v", got)
	}
}

func TestConnectRetriesOnlySameExit(t *testing.T) {
	key := listenerKey{kindNode, "fin"}
	l := &listener{key: key}
	direct := path{exit: "fin"}
	via := path{"fin", "ger"}
	ger := path{exit: "ger"}
	g := &gateway{ctx: t.Context(), cfg: testSettings(), listeners: map[listenerKey]*listener{key: l}, routes: routes{}, active: map[string]path{"fin": direct}}
	var got []path
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	for _, p := range []path{direct, via, ger} {
		g.routes[p] = &route{path: p, health: health{healthy: true, checked: time.Now()}, dial: func(context.Context, M.Socksaddr) (net.Conn, error) {
			got = append(got, p)
			if p == direct {
				return nil, net.ErrClosed
			}
			return left, nil
		}}
	}
	if c := g.connect(key, l, netip.MustParseAddr("127.0.0.1"), M.ParseSocksaddr("example.test:443")); c == nil || c.remote != left || c.exit != "fin" || !slices.Equal(got, []path{direct, via}) {
		t.Fatalf("dialed %v", got)
	}
}
