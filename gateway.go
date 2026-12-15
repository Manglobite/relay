package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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
	ConfigVersion *uint64 `json:"config_version,omitempty"`
	UUID          *string `json:"uuid,omitempty"`
	PublicKey     *string `json:"public_key,omitempty"`
	ShortID       *string `json:"short_id,omitempty"`
	SocksUsername *string `json:"socks_username,omitempty"`
	SocksPassword *string `json:"socks_password,omitempty"`
	present       map[string]bool
}

var nodeInputKeys = map[string]bool{
	"type": true, "name": true, "listen_port": true, "relay_enabled": true,
	"server": true, "server_port": true, "server_name": true, "fingerprint": true, "flow": true,
	"uuid": true, "public_key": true, "short_id": true,
	"socks_auth": true, "socks_username": true, "socks_password": true,
	"config_version": true,
}

func (in *nodeInput) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return errors.New("неверный формат полей")
	}
	for key, value := range raw {
		if !nodeInputKeys[key] {
			return errors.New("неизвестное поле")
		}
		if string(value) == "null" {
			return errors.New("недопустимое значение поля")
		}
	}
	*in = nodeInput{present: make(map[string]bool, len(raw))}
	for key, value := range raw {
		if !utf8.Valid(value) {
			return errors.New("неверный формат полей")
		}
		in.present[key] = true
		var err error
		switch key {
		case "type":
			err = json.Unmarshal(value, &in.Type)
		case "name":
			err = json.Unmarshal(value, &in.Name)
		case "listen_port":
			err = json.Unmarshal(value, &in.ListenPort)
		case "relay_enabled":
			err = json.Unmarshal(value, &in.RelayEnabled)
		case "server":
			err = json.Unmarshal(value, &in.Server)
		case "server_port":
			err = json.Unmarshal(value, &in.ServerPort)
		case "server_name":
			err = json.Unmarshal(value, &in.ServerName)
		case "fingerprint":
			err = json.Unmarshal(value, &in.Fingerprint)
		case "flow":
			err = json.Unmarshal(value, &in.Flow)
		case "socks_auth":
			err = json.Unmarshal(value, &in.SocksAuth)
		case "config_version":
			var v uint64
			err = json.Unmarshal(value, &v)
			in.ConfigVersion = &v
		case "uuid":
			var v string
			err = json.Unmarshal(value, &v)
			in.UUID = &v
		case "public_key":
			var v string
			err = json.Unmarshal(value, &v)
			in.PublicKey = &v
		case "short_id":
			var v string
			err = json.Unmarshal(value, &v)
			in.ShortID = &v
		case "socks_username":
			var v string
			err = json.Unmarshal(value, &v)
			in.SocksUsername = &v
		case "socks_password":
			var v string
			err = json.Unmarshal(value, &v)
			in.SocksPassword = &v
		}
		if err != nil {
			return errors.New("неверный формат полей")
		}
	}
	return nil
}

// has reports whether a field was present in the request. For inputs built
// directly in Go (without JSON) it falls back to the effective values.
func (in nodeInput) has(key string) bool {
	if in.present != nil {
		return in.present[key]
	}
	switch key {
	case "type":
		return in.Type != ""
	case "name", "listen_port", "relay_enabled", "server", "server_port":
		return true
	case "server_name", "fingerprint", "flow":
		return in.ServerName != "" || in.Fingerprint != "" || in.Flow != "" || (in.Type == nodeTypeVLESS || in.Type == "")
	case "uuid":
		return in.UUID != nil
	case "public_key":
		return in.PublicKey != nil
	case "short_id":
		return in.ShortID != nil
	case "socks_auth":
		return in.Type == nodeTypeSOCKS5
	case "config_version":
		return in.ConfigVersion != nil
	case "socks_username":
		return in.SocksUsername != nil
	case "socks_password":
		return in.SocksPassword != nil
	}
	return false
}

func (in nodeInput) hasAny(keys ...string) bool {
	for _, key := range keys {
		if in.has(key) {
			return true
		}
	}
	return false
}

var errUnknownNode = errors.New("узел не найден")
var errUnknownBalancer = errors.New("балансировщик не найден")
var errConfigConflict = errors.New("конфигурация узла изменена в другой вкладке или запросе; обновите форму")

func buildNode(n node, existing node, input nodeInput, isNew bool) (node, error) {
	explicitType := input.has("type")
	nodeKind := input.Type
	if nodeKind == "" {
		if explicitType {
			return node{}, errors.New("неизвестный тип узла")
		}
		if isNew || nodeType(existing) == nodeTypeVLESS {
			nodeKind = nodeTypeVLESS
		} else {
			return node{}, errors.New("укажите тип узла")
		}
	}
	if nodeKind != nodeTypeVLESS && nodeKind != nodeTypeSOCKS5 {
		return node{}, errors.New("неизвестный тип узла")
	}
	if !isNew && nodeType(existing) != nodeKind {
		return node{}, errors.New("тип существующего узла изменить нельзя; создайте новый узел")
	}
	if nodeKind == nodeTypeVLESS {
		if input.hasAny("socks_auth", "socks_username", "socks_password") {
			return node{}, errors.New("поля SOCKS5 недопустимы для VLESS")
		}
	} else {
		if input.hasAny("server_name", "fingerprint", "flow", "uuid", "public_key", "short_id") {
			return node{}, errors.New("поля VLESS недопустимы для SOCKS5")
		}
	}
	n.fields = fields{
		Type: nodeKind, Name: input.Name, ListenPort: input.ListenPort,
		RelayEnabled: input.RelayEnabled, Server: input.Server, ServerPort: input.ServerPort,
	}
	if nodeKind == nodeTypeVLESS {
		n.ServerName, n.Fingerprint, n.Flow = input.ServerName, input.Fingerprint, input.Flow
		creds := credentials{}
		if !isNew {
			creds.UUID, creds.PublicKey, creds.ShortID = existing.UUID, existing.PublicKey, existing.ShortID
		}
		if input.has("uuid") {
			if input.UUID == nil {
				return node{}, errors.New("неверный UUID VLESS")
			}
			creds.UUID = *input.UUID
		}
		if input.has("public_key") {
			if input.PublicKey == nil {
				return node{}, errors.New("нужен публичный ключ Reality")
			}
			creds.PublicKey = *input.PublicKey
		}
		if input.has("short_id") {
			if input.ShortID == nil {
				return node{}, errors.New("некорректный short_id")
			}
			creds.ShortID = *input.ShortID
		}
		n.credentials = creds
		return n, nil
	}
	n.SocksAuth = input.SocksAuth
	switch input.SocksAuth {
	case socksAuthNone:
		if input.hasAny("socks_username", "socks_password") {
			return node{}, errors.New("логин и пароль недопустимы без авторизации SOCKS5")
		}
		n.credentials = credentials{}
	case socksAuthPass:
		hasUser, hasPassword := input.has("socks_username"), input.has("socks_password")
		if hasUser != hasPassword {
			return node{}, errors.New("укажите и логин, и пароль SOCKS5")
		}
		if hasUser {
			if input.SocksUsername == nil || input.SocksPassword == nil {
				return node{}, errors.New("укажите и логин, и пароль SOCKS5")
			}
			n.credentials = credentials{SocksUsername: *input.SocksUsername, SocksPassword: *input.SocksPassword}
		} else {
			if isNew || existing.SocksAuth != socksAuthPass {
				return node{}, errors.New("укажите логин и пароль SOCKS5")
			}
			if !sameNodeAddress(existing, n) {
				return node{}, errors.New("адрес SOCKS5-прокси изменён: укажите логин и пароль")
			}
			n.credentials = credentials{SocksUsername: existing.SocksUsername, SocksPassword: existing.SocksPassword}
		}
	default:
		return node{}, errors.New("укажите socks_auth: none или password")
	}
	return n, nil
}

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
	isNew := false
	var existing node
	if id == "" && input != nil {
		i = len(nodes)
		nodes = append(nodes, node{ID: rand.Text()})
		verb = "Добавлен"
		isNew = true
	} else if i < 0 {
		return errUnknownNode
	} else {
		existing = nodes[i]
	}
	if input != nil && !isNew && input.has("config_version") {
		if input.ConfigVersion == nil || *input.ConfigVersion != nodeConfigVersion(existing) {
			return errConfigConflict
		}
	}
	n := existing
	if input == nil {
		nodes = slices.Delete(nodes, i, i+1)
		verb = "Удалён"
	} else {
		var err error
		n, err = buildNode(node{ID: nodes[i].ID}, existing, *input, isNew)
		if err != nil {
			return err
		}
		if isNew {
			n.ConfigVersion = 1
		} else {
			n.ConfigVersion = nodeConfigVersion(existing) + 1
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

func sameNodeAddress(a, b node) bool {
	ap, aerr := netip.ParseAddr(a.Server)
	bp, berr := netip.ParseAddr(b.Server)
	if aerr != nil || berr != nil {
		return a.Server == b.Server && a.ServerPort == b.ServerPort
	}
	return ap.Unmap() == bp.Unmap() && a.ServerPort == b.ServerPort
}

func sameTransport(a, b node) bool {
	if a.ID != b.ID || nodeType(a) != nodeType(b) || !sameNodeAddress(a, b) {
		return false
	}
	if nodeType(a) == nodeTypeSOCKS5 {
		return a.SocksAuth == b.SocksAuth && a.SocksUsername == b.SocksUsername && a.SocksPassword == b.SocksPassword
	}
	return a.ServerName == b.ServerName && a.Fingerprint == b.Fingerprint && a.Flow == b.Flow &&
		a.UUID == b.UUID && a.PublicKey == b.PublicKey && a.ShortID == b.ShortID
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
	if err := validateProxyEndpoints(nodes, balancers, g.cfg.listenHost); err != nil {
		return err
	}
	var netw *network
	var err error
	netwOwned := false
	if rebuild {
		netw, err = buildNetworkWith(g.ctx, nodes, g.cfg.socksDialer)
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
