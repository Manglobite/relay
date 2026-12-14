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
	ID          string      `json:"id"`
	Status      string      `json:"status"`
	Via         string      `json:"via"`
	Connections int64       `json:"connections"`
	Routes      []routeView `json:"routes"`
}

type snapshot struct {
	ListenHost string     `json:"listen_host"`
	Nodes      []nodeView `json:"nodes"`
	Events     []event    `json:"events"`
}

func (g *gateway) state() snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := snapshot{ListenHost: g.cfg.listenHost, Nodes: []nodeView{}, Events: append([]event{}, g.events...)}
	for _, n := range g.nodes {
		p := g.active[n.ID]
		v := nodeView{fields: n.fields, ID: n.ID, Status: p.status(), Via: p.via, Connections: g.listeners[n.ID].connections.Load()}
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
	return s
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (g *gateway) mutate(w http.ResponseWriter, r *http.Request) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Header.Get("X-Relay") != "1" || media != "application/json" {
		jsonError(w, http.StatusForbidden, "Требуются X-Relay: 1 и application/json")
		return
	}
	var input *nodeInput
	if r.Method != http.MethodDelete {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || input == nil || decoder.Decode(new(any)) != io.EOF {
			jsonError(w, http.StatusBadRequest, "Неверный формат полей узла")
			return
		}
		input.Name = strings.TrimSpace(input.Name)
	}
	if err := g.change(r.PathValue("id"), input); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errUnknownNode) {
			code = http.StatusNotFound
		}
		jsonError(w, code, err.Error())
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
