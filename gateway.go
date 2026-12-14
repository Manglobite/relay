package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type event struct {
	Time    time.Time `json:"time"`
	Message string    `json:"message"`
}

type listener struct {
	net.Listener
	port        uint16
	connections atomic.Int64
}

type gateway struct {
	ctx    context.Context
	cancel context.CancelFunc
	cfg    settings
	db     *sql.DB
	tasks  sync.WaitGroup
	wake   chan struct{}

	// Serializes config transactions and selection. Never held during probes,
	// client handshakes or forwarding.
	mu        sync.Mutex
	nodes     []node
	listeners map[string]*listener
	netw      *network
	routes    routes
	active    map[string]path
	events    []event
	running   int
}

func startGateway(parent context.Context, db *sql.DB, cfg settings) (*gateway, error) {
	nodes, err := loadNodes(db)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	g := &gateway{ctx: ctx, cancel: cancel, cfg: cfg, db: db, wake: make(chan struct{}, 1)}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.apply(nodes, nil); err != nil {
		cancel()
		return nil, err
	}
	g.tasks.Go(g.monitor)
	return g, nil
}

func (g *gateway) close() {
	g.cancel()
	g.mu.Lock()
	for _, l := range g.listeners {
		l.Close()
	}
	g.netw.scope.Close()
	g.mu.Unlock()
	g.tasks.Wait()
}

func (g *gateway) event(message string) {
	log.Print(message)
	g.events = append([]event{{time.Now(), message}}, g.events[:min(49, len(g.events))]...)
}

type nodeInput struct {
	fields
	UUID      *string `json:"uuid"`
	PublicKey *string `json:"public_key"`
	ShortID   *string `json:"short_id"`
}

var errUnknownNode = errors.New("узел не найден")

// Blank ID creates a node. A nil input deletes an existing node.
func (g *gateway) change(id string, input *nodeInput) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return errors.New("gateway остановлен")
	}
	nodes := slices.Clone(g.nodes)
	i := slices.IndexFunc(nodes, func(n node) bool { return n.ID == id })
	verb := "Обновлён"
	if id == "" && input != nil {
		i = len(nodes)
		nodes = append(nodes, node{ID: rand.Text()})
		verb = "Добавлен"
	} else if i < 0 {
		return errUnknownNode
	}
	n := nodes[i]
	if input == nil {
		nodes = slices.Delete(nodes, i, i+1)
		verb = "Удалён"
	} else {
		n.fields = input.fields
		if input.UUID != nil {
			n.UUID = *input.UUID
		}
		if input.PublicKey != nil {
			n.PublicKey = *input.PublicKey
		}
		if input.ShortID != nil {
			n.ShortID = *input.ShortID
		}
		nodes[i] = n
	}
	if err := g.apply(nodes, func() error { return saveNode(g.db, n, input == nil) }); err != nil {
		return err
	}
	g.event(fmt.Sprintf("%s узел %s (:%d)", verb, n.Name, n.ListenPort))
	return nil
}

func sameTransport(a, b node) bool {
	return a.ID == b.ID && a.Server == b.Server && a.ServerPort == b.ServerPort && a.ServerName == b.ServerName && a.Fingerprint == b.Fingerprint && a.Flow == b.Flow && a.credentials == b.credentials
}

// Prepare every outbound and reserve new ports before committing SQLite. A
// rejected update leaves both the previous generation and its sockets intact.
func (g *gateway) apply(nodes []node, persist func() error) error {
	if err := validate(nodes); err != nil {
		return err
	}
	netw, err := buildNetwork(g.ctx, nodes)
	if err != nil {
		return err
	}
	listeners := make(map[string]*listener)
	committed := false
	defer func() {
		if !committed {
			for id, l := range listeners {
				if l != g.listeners[id] {
					l.Close()
				}
			}
			netw.scope.Close()
		}
	}()
	unchanged := map[string]bool{"": true}
	for _, n := range nodes {
		unchanged[n.ID] = sameTransport(n, findNode(g.nodes, n.ID))
		l := g.listeners[n.ID]
		if l == nil || l.port != n.ListenPort {
			ln, err := net.Listen("tcp", net.JoinHostPort(g.cfg.listenHost, strconv.Itoa(int(n.ListenPort))))
			if err != nil {
				return fmt.Errorf("не удалось открыть SOCKS-порт %d: %w", n.ListenPort, err)
			}
			l = &listener{Listener: ln, port: n.ListenPort}
		}
		listeners[n.ID] = l
	}
	if persist != nil {
		if err := persist(); err != nil {
			return errors.New("ошибка сохранения в SQLite")
		}
	}
	committed = true
	previous := g.listeners
	for id, l := range previous {
		if l != listeners[id] {
			l.Close()
		}
	}
	if g.netw != nil {
		g.netw.scope.Close()
	}
	rs := make(routes)
	for p, dial := range netw.dials {
		r := &route{path: p, dial: dial}
		if old := g.routes[p]; old != nil && unchanged[p.exit] && unchanged[p.via] {
			r.health = old.health
			r.lastStart = old.checked
		}
		rs[p] = r
	}
	active := make(map[string]path)
	for _, n := range nodes {
		active[n.ID] = g.active[n.ID]
	}
	g.nodes, g.routes, g.netw, g.active, g.listeners = nodes, rs, netw, active, listeners
	g.selectRoutes()
	for id, l := range listeners {
		if previous[id] != l {
			g.tasks.Go(func() { g.accept(id, l) })
		}
	}
	g.notify()
	return nil
}

func (g *gateway) notify() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}
