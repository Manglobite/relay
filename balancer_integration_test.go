//go:build with_utls

package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func newIntegrationGateway(t *testing.T) (*gateway, *sql.DB) {
	t.Helper()
	db, err := openDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := startGateway(t.Context(), db, testSettings())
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

func reservePorts(t *testing.T, count int) []uint16 {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]uint16, 0, count)
	seen := make(map[uint16]bool)
	for len(ports) < count {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	for _, ln := range listeners {
		ln.Close()
	}
	return ports
}

func waitState(t *testing.T, g *gateway, check func(snapshot) bool) snapshot {
	t.Helper()
	deadline := time.NewTimer(6 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		s := g.state()
		if check(s) {
			return s
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("condition not reached; state=%+v", s)
		}
	}
}

func TestBalancerLifecycleAndAPIRules(t *testing.T) {
	g, _ := newIntegrationGateway(t)
	port := testPort(t)

	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Auto", "listen_port": port}, 204)
	s := g.state()
	if len(s.Balancers) != 1 || s.Balancers[0].Name != "Auto" || s.Balancers[0].Policy != "fastest" || s.Balancers[0].Status != "NO_ROUTE" || s.Balancers[0].HealthyExits != 0 || s.Balancers[0].PreferredExit != "" || s.Balancers[0].LatencyMS != 0 {
		t.Fatalf("unexpected initial balancer state: %+v", s.Balancers)
	}
	id := s.Balancers[0].ID

	g.mu.Lock()
	listenerBefore := g.listeners[listenerKey{kindBalancer, id}]
	netwBefore := g.netw
	g.mu.Unlock()
	if listenerBefore == nil {
		t.Fatal("balancer listener missing")
	}

	apiRequest(t, g, "PUT", "/api/balancers/"+id, map[string]any{"name": "Renamed", "listen_port": port, "policy": "fastest"}, 204)
	g.mu.Lock()
	listenerAfter := g.listeners[listenerKey{kindBalancer, id}]
	netwAfter := g.netw
	g.mu.Unlock()
	if listenerAfter != listenerBefore || netwAfter != netwBefore {
		t.Fatal("rename must not recreate listener or VLESS network")
	}
	if s = g.state(); s.Balancers[0].Name != "Renamed" {
		t.Fatalf("rename not applied: %+v", s.Balancers)
	}

	// Policy and body validation.
	for _, body := range []map[string]any{
		{"name": "Bad", "listen_port": testPort(t), "policy": nil},
		{"name": "Bad", "listen_port": testPort(t), "policy": ""},
		{"name": "Bad", "listen_port": testPort(t), "policy": "round-robin"},
		{"id": "client-id", "name": "Bad", "listen_port": testPort(t), "policy": "fastest"},
	} {
		apiRequest(t, g, "POST", "/api/balancers", body, 400)
	}
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Other", "listen_port": port, "policy": "fastest"}, 400)
	apiRequest(t, g, "PUT", "/api/balancers/"+id, map[string]any{"name": "NoPolicy", "listen_port": port}, 400)
	apiRequest(t, g, "PUT", "/api/balancers/"+id, map[string]any{"name": "NullPolicy", "listen_port": port, "policy": nil}, 400)
	apiRequest(t, g, "DELETE", "/api/balancers/missing", nil, 404)
	// A node must not be able to take a balancer's port.
	conflictNode := map[string]any{
		"name": "Conflict", "listen_port": port, "relay_enabled": true, "server": "192.0.2.1", "server_port": 443,
		"server_name": "example.org", "fingerprint": "chrome", "flow": "",
		"uuid": "00000000-0000-0000-0000-000000000001", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "",
	}
	apiRequest(t, g, "POST", "/api/nodes", conflictNode, 400)
	if s = g.state(); len(s.Nodes) != 0 || len(s.Balancers) != 1 {
		t.Fatalf("port conflict changed state: %+v", s)
	}

	apiRequest(t, g, "DELETE", "/api/balancers/"+id, nil, 204)
	if s = g.state(); len(s.Balancers) != 0 {
		t.Fatalf("balancer not deleted: %+v", s.Balancers)
	}
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("deleted balancer listener still accepts connections")
	}
}

func TestBalancerLimitAndSQLiteRollback(t *testing.T) {
	g, db := newIntegrationGateway(t)
	ports := reservePorts(t, maxBalancers+1)
	for i := 0; i < maxBalancers; i++ {
		apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": fmt.Sprintf("B%d", i), "listen_port": ports[i]}, 204)
	}
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "TooMany", "listen_port": ports[maxBalancers]}, 400)

	// Free one slot, then close the database so the next mutation fails after opening the port.
	lastID := g.state().Balancers[len(g.state().Balancers)-1].ID
	apiRequest(t, g, "DELETE", "/api/balancers/"+lastID, nil, 204)
	before := len(g.state().Balancers)
	db.Close()
	extraPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Rollback", "listen_port": extraPort}, 500)
	if len(g.state().Balancers) != before {
		t.Fatal("failed SQLite save changed balancer list")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", extraPort))
	if err != nil {
		t.Fatalf("failed mutation did not release listener: %v", err)
	}
	ln.Close()
}

func TestBalancerNoRouteSocksCountersAndFixedPort(t *testing.T) {
	g, _ := newIntegrationGateway(t)
	balPort := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Auto", "listen_port": balPort, "policy": "fastest"}, 204)

	connectBalancer := func(want string, keep bool) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", balPort), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		resp, err := socks.ClientHandshake5(c, socks5.CommandConnect, M.ParseSocksaddr("exit.test:80"), "", "")
		if want == "" {
			if err == nil || resp.ReplyCode != socks5.ReplyCodeNetworkUnreachable {
				c.Close()
				t.Fatalf("want NO_ROUTE, got %v %v", resp, err)
			}
			c.Close()
			return nil
		}
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		checkExit(t, c, want)
		if !keep {
			c.Close()
			return nil
		}
		return c
	}

	// No nodes: port listens, CONNECT fails, failed_total increases.
	connectBalancer("", false)
	s := waitState(t, g, func(s snapshot) bool { return len(s.Balancers) == 1 && s.Balancers[0].FailedTotal == 1 })
	if s.Balancers[0].Connections != 0 || s.TotalConnections != 0 {
		t.Fatalf("unexpected active counters: %+v", s)
	}

	fin := localVPS(t, &testVPS{name: "FIN"})
	in := nodeInput{fields: fin.fields, UUID: &fin.UUID, PublicKey: &fin.PublicKey, ShortID: &fin.ShortID}
	apiRequest(t, g, "POST", "/api/nodes", in, 204)
	s = waitState(t, g, func(s snapshot) bool {
		return len(s.Balancers) == 1 && s.Balancers[0].Status == "READY" && len(s.Nodes) == 1 && s.Nodes[0].Status == "DIRECT"
	})
	nodeID := s.Nodes[0].ID
	if b := s.Balancers[0]; b.PreferredExit != nodeID || b.PreferredVia != "" || b.HealthyExits != 1 || b.RetriesTotal != 0 || b.FailedTotal != 1 {
		t.Fatalf("unexpected balancer state: %+v", b)
	}

	balConn := connectBalancer("FIN", true)
	fixedConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fin.ListenPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fixedConn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := socks.ClientHandshake5(fixedConn, socks5.CommandConnect, M.ParseSocksaddr("exit.test:80"), "", ""); err != nil {
		t.Fatal(err)
	}
	checkExit(t, fixedConn, "FIN")

	s = g.state()
	if s.TotalConnections != 2 {
		t.Fatalf("total_connections=%d, want 2", s.TotalConnections)
	}
	if b := s.Balancers[0]; b.Connections != 1 {
		t.Fatalf("balancer connections=%d, want 1", b.Connections)
	}
	if n := s.Nodes[0]; n.Connections != 1 || n.ExitConnections != 2 {
		t.Fatalf("node counters input=%d exit=%d, want 1/2", n.Connections, n.ExitConnections)
	}

	balConn.Close()
	fixedConn.Close()
	waitState(t, g, func(s snapshot) bool {
		return s.TotalConnections == 0 && len(s.Balancers) == 1 && s.Balancers[0].Connections == 0 && len(s.Nodes) == 1 && s.Nodes[0].ExitConnections == 0
	})
}

func TestBalancerPortChangeEventsAndLongConnections(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	g, _ := newIntegrationGateway(t)
	port1 := testPort(t)
	port2 := testPort(t)
	apiRequest(t, g, "POST", "/api/balancers", map[string]any{"name": "Auto", "listen_port": port1, "policy": "fastest"}, 204)
	fin := localVPS(t, &testVPS{name: "FIN", egress: echo.Addr().String()})
	in := nodeInput{fields: fin.fields, UUID: &fin.UUID, PublicKey: &fin.PublicKey, ShortID: &fin.ShortID}
	apiRequest(t, g, "POST", "/api/nodes", in, 204)
	s := waitState(t, g, func(s snapshot) bool {
		return len(s.Balancers) == 1 && s.Balancers[0].Status == "READY" && len(s.Nodes) == 1
	})
	foundReady := false
	for _, ev := range s.Events {
		if ev.Message == "Балансировщик Auto: READY" {
			foundReady = true
		}
	}
	if !foundReady {
		t.Fatalf("missing READY event: %+v", s.Events)
	}
	balID := s.Balancers[0].ID

	openEcho := func(port uint16) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := socks.ClientHandshake5(c, socks5.CommandConnect, M.ParseSocksaddr(echo.Addr().String()), "", ""); err != nil {
			c.Close()
			t.Fatal(err)
		}
		return c
	}
	echoRoundTrip := func(c net.Conn, msg string) {
		t.Helper()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo got %q err %v", buf, err)
		}
	}

	c1 := openEcho(port1)
	echoRoundTrip(c1, "one")

	// Move the balancer to another port without restart; existing tunnel and its
	// logical connection counter must survive.
	apiRequest(t, g, "PUT", "/api/balancers/"+balID, map[string]any{"name": "Auto", "listen_port": port2, "policy": "fastest"}, 204)
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port1), 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("old balancer port still accepts")
	}
	echoRoundTrip(c1, "still-alive")
	c2 := openEcho(port2)
	echoRoundTrip(c2, "two")
	s = g.state()
	if s.TotalConnections != 2 || s.Balancers[0].Connections != 2 {
		t.Fatalf("port change lost logical counters: total=%d balancer=%+v", s.TotalConnections, s.Balancers[0])
	}

	apiRequest(t, g, "DELETE", "/api/balancers/"+balID, nil, 204)
	if s = g.state(); len(s.Balancers) != 0 || s.TotalConnections != 2 {
		t.Fatalf("deleting balancer broke active totals: %+v", s)
	}
	echoRoundTrip(c1, "after-delete-1")
	echoRoundTrip(c2, "after-delete-2")
	c1.Close()
	c2.Close()
	waitState(t, g, func(s snapshot) bool { return s.TotalConnections == 0 })
}

func TestNodeAndBalancerSameID(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "same-id.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fin := localVPS(t, &testVPS{name: "SAME"})
	if err := saveNode(db, fin, false); err != nil {
		t.Fatal(err)
	}
	port := testPort(t)
	if err := saveBalancer(db, balancer{ID: "SAME", Name: "Auto", ListenPort: port, Policy: "fastest"}, false); err != nil {
		t.Fatal(err)
	}
	g, err := startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	s := g.state()
	if len(s.Nodes) != 1 || len(s.Balancers) != 1 || s.Nodes[0].ID != "SAME" || s.Balancers[0].ID != "SAME" {
		t.Fatalf("same IDs not separated: %+v", s)
	}
	g.mu.Lock()
	_, nodeOK := g.listeners[listenerKey{kindNode, "SAME"}]
	_, balOK := g.listeners[listenerKey{kindBalancer, "SAME"}]
	g.mu.Unlock()
	if !nodeOK || !balOK {
		t.Fatal("node and balancer listeners collided")
	}
}

func TestOpenDBMigrationAndCorruptBalancer(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE nodes (id TEXT PRIMARY KEY, config TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	n := node{ID: "FIN", fields: fields{Name: "FIN", ListenPort: 29080, Server: "192.0.2.1", ServerPort: 443, ServerName: "example.org", Fingerprint: "chrome"}, credentials: credentials{UUID: "00000000-0000-0000-0000-000000000001", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	data, _ := json.Marshal(n)
	if _, err := raw.Exec(`INSERT INTO nodes(id, config) VALUES(?, ?)`, n.ID, string(data)); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	db, err := openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := loadNodes(db)
	if err != nil || len(nodes) != 1 || nodes[0].ID != "FIN" {
		t.Fatalf("nodes lost on migration: %v %+v", err, nodes)
	}
	if balancers, err := loadBalancers(db); err != nil || len(balancers) != 0 {
		t.Fatalf("unexpected balancers after migration: %v %+v", err, balancers)
	}
	if _, err := db.Exec(`INSERT INTO balancers(id, config) VALUES('bad', '{broken')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	info, err := os.Stat(filename)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("database permissions changed")
	}
	db, err = openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := startGateway(t.Context(), db, testSettings()); err == nil {
		t.Fatal("corrupt balancer row did not fail startup")
	}
}
