//go:build with_utls

package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestEditRollbackRestartAndRemove(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "data", "relay.db")
	db, err := openDB(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if info, err := os.Stat(filename); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("database not private")
	}
	g, err := startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if g != nil {
			g.close()
		}
	}()
	fin := localVPS(t, &testVPS{name: "FIN"})
	in := nodeInput{fields: fin.fields, UUID: &fin.UUID, PublicKey: &fin.PublicKey, ShortID: &fin.ShortID}
	apiRequest(t, g, "POST", "/api/nodes", in, 204)
	id := g.state().Nodes[0].ID
	endpoint := "/api/nodes/" + id
	state := apiRequest(t, g, "GET", "/api/state", nil, 200)
	for _, key := range []string{fin.UUID, fin.PublicKey, `"uuid"`, `"short_id"`, `"public_key"`} {
		if bytes.Contains(state, []byte(key)) {
			t.Fatal("credential leaked into state")
		}
	}
	in.Name = "other"
	apiRequest(t, g, "POST", "/api/nodes", in, 400) // same port
	edit := nodeInput{fields: fin.fields}
	edit.Name = "New name"
	edit.ListenPort = testPort(t)
	apiRequest(t, g, "PUT", endpoint, edit, 204)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	bad := edit
	bad.ListenPort = uint16(busy.Addr().(*net.TCPAddr).Port)
	apiRequest(t, g, "PUT", endpoint, bad, 400)
	bad = edit
	longID := "0123456789abcdef01"
	bad.ShortID = &longID
	apiRequest(t, g, "PUT", endpoint, bad, 400)
	if got := g.state().Nodes[0]; got.fields != edit.fields {
		t.Fatal("rejected edit changed listener")
	}
	g.close()
	g, err = startGateway(t.Context(), db, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	if got := findNode(g.nodes, id); got.fields != edit.fields || got.credentials != fin.credentials {
		t.Fatal("restart lost node or credentials")
	}
	apiRequest(t, g, "DELETE", endpoint, nil, 204)
	if nodes, err := loadNodes(db); err != nil || len(nodes) > 0 || len(g.state().Nodes) > 0 {
		t.Fatal("node not removed")
	}
}
