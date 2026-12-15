package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

//go:embed web
var web embed.FS

type routeView struct {
	Via       string `json:"via"`
	Healthy   bool   `json:"healthy"`
	LatencyMS int64  `json:"latency_ms"`
	CheckedAt string `json:"checked_at"`
	Error     string `json:"error"`
}

type nodeView struct {
	fields
	ID              string      `json:"id"`
	ConfigVersion   uint64      `json:"config_version"`
	Status          string      `json:"status"`
	Via             string      `json:"via"`
	Connections     int64       `json:"connections"`
	ExitConnections int64       `json:"exit_connections"`
	Routes          []routeView `json:"routes"`
}

type nodeViewBase struct {
	ID              string      `json:"id"`
	ConfigVersion   uint64      `json:"config_version"`
	Type            string      `json:"type"`
	Name            string      `json:"name"`
	ListenPort      uint16      `json:"listen_port"`
	RelayEnabled    bool        `json:"relay_enabled"`
	Server          string      `json:"server"`
	ServerPort      uint16      `json:"server_port"`
	Status          string      `json:"status"`
	Via             string      `json:"via"`
	Connections     int64       `json:"connections"`
	ExitConnections int64       `json:"exit_connections"`
	Routes          []routeView `json:"routes"`
}

func (v nodeView) MarshalJSON() ([]byte, error) {
	base := nodeViewBase{
		ID: v.ID, ConfigVersion: v.ConfigVersion, Type: nodeType(node{fields: v.fields}), Name: v.Name, ListenPort: v.ListenPort,
		RelayEnabled: v.RelayEnabled, Server: v.Server, ServerPort: v.ServerPort,
		Status: v.Status, Via: v.Via, Connections: v.Connections,
		ExitConnections: v.ExitConnections, Routes: v.Routes,
	}
	if nodeType(node{fields: v.fields}) == nodeTypeSOCKS5 {
		return json.Marshal(struct {
			nodeViewBase
			SocksAuth string `json:"socks_auth"`
		}{base, v.SocksAuth})
	}
	return json.Marshal(struct {
		nodeViewBase
		ServerName  string `json:"server_name"`
		Fingerprint string `json:"fingerprint"`
		Flow        string `json:"flow"`
	}{base, v.ServerName, v.Fingerprint, v.Flow})
}

type balancerView struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	ListenPort         uint16 `json:"listen_port"`
	Policy             string `json:"policy"`
	Status             string `json:"status"`
	HealthyExits       int    `json:"healthy_exits"`
	StaleExits         int    `json:"stale_exits"`
	PreferredExit      string `json:"preferred_exit"`
	PreferredVia       string `json:"preferred_via"`
	LatencyMS          int64  `json:"latency_ms"`
	PreferredCheckedAt string `json:"preferred_checked_at"`
	PreferredStale     bool   `json:"preferred_stale"`
	Connections        int64  `json:"connections"`
	RetriesTotal       int64  `json:"retries_total"`
	FailedTotal        int64  `json:"failed_total"`
}

type snapshot struct {
	ListenHost       string         `json:"listen_host"`
	TotalConnections int64          `json:"total_connections"`
	Nodes            []nodeView     `json:"nodes"`
	Balancers        []balancerView `json:"balancers"`
	Events           []event        `json:"events"`
}

func (g *gateway) state() snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	s := snapshot{
		ListenHost: g.cfg.listenHost, TotalConnections: g.totalConnections.Load(),
		Nodes: []nodeView{}, Balancers: make([]balancerView, 0, len(g.balancers)),
		Events: append([]event{}, g.events...),
	}
	for _, n := range g.nodes {
		p := g.active[n.ID]
		f := n.fields
		f.Type = nodeType(n)
		v := nodeView{fields: f, ID: n.ID, ConfigVersion: nodeConfigVersion(n), Status: p.status(), Via: p.via}
		if c := g.inputCounters[listenerKey{kindNode, n.ID}]; c != nil {
			v.Connections = c.n.Load()
		}
		if c := g.exitCounters[n.ID]; c != nil {
			v.ExitConnections = c.n.Load()
		}
		for i := -1; i < len(g.nodes); i++ {
			via := ""
			if i >= 0 {
				via = g.nodes[i].ID
			}
			r := g.routes[path{n.ID, via}]
			if r == nil {
				continue
			}
			rv := routeView{Via: via, Healthy: g.routes.usable(r), LatencyMS: r.latency.Milliseconds(), Error: r.problem}
			if !r.checked.IsZero() {
				rv.CheckedAt = r.checked.UTC().Format(time.RFC3339)
				if !rv.Healthy && rv.Error == "" {
					rv.Error = "Ожидается подтверждение восстановления"
					if r.healthy {
						rv.Error = "Нет прямого пути до релея"
					}
				}
			}
			v.Routes = append(v.Routes, rv)
		}
		s.Nodes = append(s.Nodes, v)
	}
	slices.SortFunc(s.Nodes, func(a, b nodeView) int { return int(a.ListenPort) - int(b.ListenPort) })

	for _, b := range g.balancers {
		candidates := g.candidatesForPolicy(b.Policy, now, "")
		v := balancerView{ID: b.ID, Name: b.Name, ListenPort: b.ListenPort, Policy: b.Policy, Status: "NO_ROUTE", HealthyExits: len(candidates)}
		for _, c := range candidates {
			if c.stale {
				v.StaleExits++
			}
		}
		if len(candidates) > 0 {
			preferred := candidates[0]
			v.Status = "READY"
			v.PreferredExit = preferred.exit
			v.PreferredVia = preferred.path.via
			v.LatencyMS = preferred.route.latency.Milliseconds()
			v.PreferredStale = preferred.stale
			if !preferred.route.checked.IsZero() {
				v.PreferredCheckedAt = preferred.route.checked.UTC().Format(time.RFC3339)
			}
		}
		if c := g.inputCounters[listenerKey{kindBalancer, b.ID}]; c != nil {
			v.Connections = c.n.Load()
		}
		if c := g.balancerRetries[b.ID]; c != nil {
			v.RetriesTotal = c.n.Load()
		}
		if c := g.balancerFailed[b.ID]; c != nil {
			v.FailedTotal = c.n.Load()
		}
		s.Balancers = append(s.Balancers, v)
	}
	slices.SortFunc(s.Balancers, func(a, b balancerView) int {
		if a.ListenPort != b.ListenPort {
			return int(a.ListenPort) - int(b.ListenPort)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return s
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeChangeError(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	if errors.Is(err, errUnknownNode) || errors.Is(err, errUnknownBalancer) {
		code = http.StatusNotFound
	}
	if errors.Is(err, errConfigConflict) {
		code = http.StatusConflict
	}
	var storage *storageError
	if errors.As(err, &storage) {
		code = http.StatusInternalServerError
	}
	jsonError(w, code, err.Error())
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(dst) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonError(w, http.StatusBadRequest, "Неверный формат полей")
		return false
	}
	return true
}

func (g *gateway) mutate(w http.ResponseWriter, r *http.Request) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Header.Get("X-Relay") != "1" || media != "application/json" {
		jsonError(w, http.StatusForbidden, "Требуются X-Relay: 1 и application/json")
		return
	}
	var input *nodeInput
	if r.Method != http.MethodDelete {
		var v nodeInput
		if !decodeBody(w, r, &v) {
			return
		}
		input = &v
		input.Name = strings.TrimSpace(input.Name)
	}
	if err := g.change(r.PathValue("id"), input); err != nil {
		writeChangeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type balancerInput struct {
	Name       string          `json:"name"`
	ListenPort uint16          `json:"listen_port"`
	Policy     json.RawMessage `json:"policy"`
}

func parseBalancerPolicy(raw json.RawMessage, allowDefault bool) (string, error) {
	if len(raw) == 0 {
		if allowDefault {
			return policyFastest, nil
		}
		return "", errors.New("укажите политику балансировщика")
	}
	var policy string
	if json.Unmarshal(raw, &policy) != nil || !validBalancerPolicy(policy) {
		return "", errors.New("неизвестная политика балансировщика: допустимы fastest и sticky-fastest")
	}
	return policy, nil
}

func (g *gateway) mutateBalancer(w http.ResponseWriter, r *http.Request) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Header.Get("X-Relay") != "1" || media != "application/json" {
		jsonError(w, http.StatusForbidden, "Требуются X-Relay: 1 и application/json")
		return
	}
	if r.Method == http.MethodDelete {
		if err := g.changeBalancer(r.PathValue("id"), "", 0, "", true); err != nil {
			writeChangeError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var input balancerInput
	if !decodeBody(w, r, &input) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	policy, err := parseBalancerPolicy(input.Policy, r.Method == http.MethodPost)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := g.changeBalancer(r.PathValue("id"), input.Name, input.ListenPort, policy, false); err != nil {
		writeChangeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *gateway) stream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		data, _ := json.Marshal(g.state())
		rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil || rc.Flush() != nil {
			return
		}
		select {
		case <-g.ctx.Done():
			return
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}

// Trust the actual local socket and peer, not forwarded headers. Binding the
// UI to one LAN address must not make unrelated Host values acceptable.
func allowedWebRequest(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		return false
	}
	local, _ := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if local != nil && !local.IP.IsLoopback() {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !local.IP.IsPrivate() || !localIP(peer.Addr()) {
			return false
		}
		return r.Host == local.String() || (local.Port == 80 && r.Host == strings.TrimSuffix(local.String(), ":80"))
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	ip, _ := netip.ParseAddr(host)
	return ip.IsLoopback() || host == "localhost"
}

func (g *gateway) handler() http.Handler {
	mux := http.NewServeMux()
	files, _ := fs.Sub(web, "web")
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(g.state())
	})
	mux.HandleFunc("GET /api/events", g.stream)
	mux.HandleFunc("POST /api/nodes", g.mutate)
	mux.HandleFunc("PUT /api/nodes/{id}", g.mutate)
	mux.HandleFunc("DELETE /api/nodes/{id}", g.mutate)
	mux.HandleFunc("POST /api/balancers", g.mutateBalancer)
	mux.HandleFunc("PUT /api/balancers/{id}", g.mutateBalancer)
	mux.HandleFunc("DELETE /api/balancers/{id}", g.mutateBalancer)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
		if !allowedWebRequest(r) {
			jsonError(w, http.StatusForbidden, "Недопустимый адрес клиента, Host или Origin")
			return
		}
		mux.ServeHTTP(w, r)
	})
}
