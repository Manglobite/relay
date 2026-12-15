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

type entityKind uint8

const (
	kindNode entityKind = iota + 1
	kindBalancer
)

type listenerKey struct {
	kind entityKind
	id   string
}

type listener struct {
	net.Listener
	key  listenerKey
	port uint16
}

type counter struct {
	n atomic.Int64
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
	mu               sync.Mutex
	nodes            []node
	balancers        []balancer
	listeners        map[listenerKey]*listener
	inputCounters    map[listenerKey]*counter
	exitCounters     map[string]*counter
	balancerRetries  map[string]*counter
	balancerFailed   map[string]*counter
	balancerReady    map[string]bool
	sticky           map[string]*stickyTable
	totalConnections atomic.Int64
	netw             *network
	routes           routes
	active           map[string]path
	events           []event
	running          int
}

type storageError struct {
	err error
}

func (e *storageError) Error() string {
	return "ошибка сохранения в базе данных"
}
func (e *storageError) Unwrap() error { return e.err }

func startGateway(parent context.Context, db *sql.DB, cfg settings) (*gateway, error) {
	nodes, err := loadNodes(db)
	if err != nil {
		return nil, err
	}
	balancers, err := loadBalancers(db)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	g := &gateway{
		ctx: ctx, cancel: cancel, cfg: cfg, db: db, wake: make(chan struct{}, 1),
		listeners: map[listenerKey]*listener{}, inputCounters: map[listenerKey]*counter{},
		exitCounters: map[string]*counter{}, balancerRetries: map[string]*counter{},
		balancerFailed: map[string]*counter{}, balancerReady: map[string]bool{},
		sticky: map[string]*stickyTable{}, routes: routes{}, active: map[string]path{},
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.apply(nodes, balancers, true, nil); err != nil {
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
	if g.netw != nil {
		g.netw.scope.Close()
	}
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
var errUnknownBalancer = errors.New("балансировщик не найден")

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
	if err := g.apply(nodes, slices.Clone(g.balancers), true, func() error { return saveNode(g.db, n, input == nil) }); err != nil {
		return err
	}
	g.event(fmt.Sprintf("%s узел %s (:%d)", verb, n.Name, n.ListenPort))
	return nil
}

// Blank ID creates a balancer when remove is false. remove deletes an existing balancer.
func (g *gateway) changeBalancer(id, name string, port uint16, policy string, remove bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return errors.New("gateway остановлен")
	}
	balancers := slices.Clone(g.balancers)
	i := slices.IndexFunc(balancers, func(b balancer) bool { return b.ID == id })
	verb := "Обновлён"
	var b balancer
	if id == "" && !remove {
		i = len(balancers)
		b = balancer{ID: rand.Text(), Name: name, ListenPort: port, Policy: policy}
		balancers = append(balancers, b)
		verb = "Добавлен"
	} else if i < 0 {
		return errUnknownBalancer
	} else {
		b = balancers[i]
		if remove {
			balancers = slices.Delete(balancers, i, i+1)
			verb = "Удалён"
		} else {
			b.Name, b.ListenPort, b.Policy = name, port, policy
			balancers[i] = b
		}
	}
	if err := g.apply(slices.Clone(g.nodes), balancers, false, func() error { return saveBalancer(g.db, b, remove) }); err != nil {
		return err
	}
	g.event(fmt.Sprintf("%s балансировщик %s (:%d)", verb, b.Name, b.ListenPort))
	return nil
}

func sameTransport(a, b node) bool {
	return a.ID == b.ID && a.Server == b.Server && a.ServerPort == b.ServerPort && a.ServerName == b.ServerName && a.Fingerprint == b.Fingerprint && a.Flow == b.Flow && a.credentials == b.credentials
}

func (g *gateway) syncCounters(nodes []node, balancers []balancer) {
	desiredInput := make(map[listenerKey]bool, len(nodes)+len(balancers))
	nodeIDs := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		key := listenerKey{kindNode, n.ID}
		desiredInput[key] = true
		nodeIDs[n.ID] = true
		if g.inputCounters[key] == nil {
			g.inputCounters[key] = &counter{}
		}
		if g.exitCounters[n.ID] == nil {
			g.exitCounters[n.ID] = &counter{}
		}
	}
	balancerIDs := make(map[string]bool, len(balancers))
	for _, b := range balancers {
		key := listenerKey{kindBalancer, b.ID}
		desiredInput[key] = true
		balancerIDs[b.ID] = true
		if g.inputCounters[key] == nil {
			g.inputCounters[key] = &counter{}
		}
		if g.balancerRetries[b.ID] == nil {
			g.balancerRetries[b.ID] = &counter{}
		}
		if g.balancerFailed[b.ID] == nil {
			g.balancerFailed[b.ID] = &counter{}
		}
	}
	for key := range g.inputCounters {
		if !desiredInput[key] {
			delete(g.inputCounters, key)
		}
	}
	for id := range g.exitCounters {
		if !nodeIDs[id] {
			delete(g.exitCounters, id)
		}
	}
	for id := range g.balancerRetries {
		if !balancerIDs[id] {
			delete(g.balancerRetries, id)
		}
	}
	for id := range g.balancerFailed {
		if !balancerIDs[id] {
			delete(g.balancerFailed, id)
		}
	}
}

// Prepare every outbound and reserve new ports before committing SQLite. A
// rejected update leaves both the previous generation and its sockets intact.
func (g *gateway) apply(nodes []node, balancers []balancer, rebuild bool, persist func() error) error {
	if err := validateConfig(nodes, balancers); err != nil {
		return err
	}
	var netw *network
	var err error
	netwOwned := false
	if rebuild {
		netw, err = buildNetwork(g.ctx, nodes)
		if err != nil {
			return err
		}
		netwOwned = true
	} else {
		netw = g.netw
	}
	cleanupNew := func(listeners map[listenerKey]*listener) {
		for key, l := range listeners {
			if g.listeners[key] != l {
				l.Close()
			}
		}
		if netwOwned && netw != nil {
			netw.scope.Close()
		}
	}
	listeners := make(map[listenerKey]*listener, len(nodes)+len(balancers))
	open := func(key listenerKey, port uint16, owner string) error {
		if old := g.listeners[key]; old != nil && old.port == port {
			listeners[key] = old
			return nil
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(g.cfg.listenHost, strconv.Itoa(int(port))))
		if err != nil {
			return fmt.Errorf("не удалось открыть SOCKS-порт %d (%s): %w", port, owner, err)
		}
		listeners[key] = &listener{Listener: ln, key: key, port: port}
		return nil
	}
	for _, n := range nodes {
		if err := open(listenerKey{kindNode, n.ID}, n.ListenPort, n.Name); err != nil {
			cleanupNew(listeners)
			return err
		}
	}
	for _, b := range balancers {
		if err := open(listenerKey{kindBalancer, b.ID}, b.ListenPort, b.Name); err != nil {
			cleanupNew(listeners)
			return err
		}
	}
	if persist != nil {
		if err := persist(); err != nil {
			cleanupNew(listeners)
			log.Printf("SQLite: %v", err)
			return &storageError{err: err}
		}
	}
	oldNodes := g.nodes
	oldBalancers := g.balancers
	previous := g.listeners
	oldNetw := g.netw
	for key, l := range previous {
		if listeners[key] != l {
			l.Close()
		}
	}
	if rebuild && oldNetw != nil && oldNetw != netw {
		oldNetw.scope.Close()
	}
	rs := g.routes
	active := g.active
	if rebuild {
		unchanged := map[string]bool{"": true}
		for _, n := range nodes {
			unchanged[n.ID] = sameTransport(n, findNode(g.nodes, n.ID))
		}
		rs = make(routes)
		for p, dial := range netw.dials {
			r := &route{path: p, dial: dial}
			if old := g.routes[p]; old != nil && unchanged[p.exit] && unchanged[p.via] {
				r.health = old.health
				r.lastStart = old.checked
			}
			rs[p] = r
		}
		active = make(map[string]path, len(nodes))
		for _, n := range nodes {
			active[n.ID] = g.active[n.ID]
		}
	}
	g.nodes, g.balancers, g.netw, g.listeners = nodes, balancers, netw, listeners
	g.routes, g.active = rs, active
	g.syncCounters(nodes, balancers)
	g.reconcileStickyTables(oldNodes, nodes, oldBalancers, balancers)
	if rebuild {
		g.selectRoutes()
	}
	g.updateBalancerStatuses(time.Now(), persist == nil)
	for key, l := range listeners {
		if previous[key] != l {
			g.tasks.Go(func() { g.accept(key, l) })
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
