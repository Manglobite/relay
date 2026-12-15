package main

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type settings struct {
	listenHost                        string
	interval, standby, retry, timeout time.Duration
	fall, rise                        int
	probeURLs                         []string
	socksDialer                       lowerDialerFactory
}

type health struct {
	healthy, recovering bool
	failures, successes int
	latency             time.Duration
	checked             time.Time
	problem             string
}

func (h *health) record(now time.Time, latency time.Duration, problem string, cfg settings) {
	h.checked, h.problem = now, problem
	if problem != "" {
		h.successes = 0
		h.failures++
		if h.failures >= cfg.fall {
			h.healthy = false
			h.recovering = true
		}
		return
	}
	if h.latency == 0 {
		h.latency = latency
	} else {
		h.latency = (3*h.latency + latency) / 4
	}
	h.failures = 0
	h.successes++
	if !h.recovering || h.successes >= cfg.rise {
		h.healthy, h.recovering = true, false
	}
}

type route struct {
	path
	health
	dial               dialFunc
	busy               bool
	lastStart          time.Time
	urgent             bool
	deprioritizedUntil time.Time
	lastClientErrorAt  time.Time
}

type routes map[path]*route

func (rs routes) usable(r *route) bool {
	if r == nil || !r.healthy {
		return false
	}
	if r.via == "" {
		return true
	}
	first := rs[path{exit: r.via}]
	return first != nil && first.healthy
}

// A working relay stays selected to avoid oscillation on minor RTT changes.
// A recovered direct path always wins. On startup wait for its first result.
func (rs routes) choose(exit string, current path, exclude path) path {
	direct := rs[path{exit: exit}]
	if direct == nil || direct.checked.IsZero() {
		return path{}
	}
	if direct.path != exclude && direct.healthy {
		return direct.path
	}
	if current.exit == exit && current != exclude && rs.usable(rs[current]) {
		return current
	}
	var best *route
	for p, r := range rs {
		if p.exit != exit || p == exclude || !rs.usable(r) {
			continue
		}
		if best == nil || compareRoutes(r, best) < 0 {
			best = r
		}
	}
	if best == nil {
		return path{}
	}
	return best.path
}

func compareRoutes(a, b *route) int {
	return cmp.Or(cmp.Compare(a.failures, b.failures), cmp.Compare(a.latency, b.latency), cmp.Compare(a.via, b.via))
}

func (p path) status() string {
	switch {
	case p.exit == "":
		return "NO_ROUTE"
	case p.via == "":
		return "DIRECT"
	default:
		return "RELAY"
	}
}

// Called under g.mu. A failed first hop may invalidate multiple exit groups.
func (g *gateway) selectRoutes() {
	for _, n := range g.nodes {
		old := g.active[n.ID]
		next := g.routes.choose(n.ID, old, path{})
		if old == next {
			continue
		}
		g.active[n.ID] = next
		if old.exit != "" && old.via == "" && (next.exit == "" || next.via != "") {
			g.clearStickyExit(n.ID)
		}
		detail := next.status()
		if next.via != "" {
			detail += " через " + findNode(g.nodes, next.via).Name
		}
		g.event(n.Name + ": " + detail)
		if old.exit != "" && next.via != "" || next.exit == "" {
			g.expedite(n.ID)
		}
	}
}

func (g *gateway) expedite(exit string) {
	for p, r := range g.routes {
		if p.exit == exit && !r.busy {
			r.urgent = true
		}
	}
}

// A single request must traverse the chosen path including TLS and remote DNS.
// Do not use the environment proxy, reuse an old socket, or follow redirects.
func probe(ctx context.Context, dial dialFunc, urls []string) string {
	var problems []string
	for i, target := range urls {
		deadline, _ := ctx.Deadline()
		attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(urls)-i))
		req, err := http.NewRequestWithContext(attempt, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			return "Некорректный адрес проверки"
		}
		transport := &http.Transport{
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dial(attempt, M.ParseSocksaddr(addr))
			},
		}
		resp, err := transport.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				cancel()
				return ""
			}
			problems = append(problems, fmt.Sprintf("HTTP %d", resp.StatusCode))
		} else if attempt.Err() != nil {
			problems = append(problems, "таймаут")
		} else {
			problems = append(problems, "ошибка соединения или TLS")
		}
		cancel()
	}
	return strings.Join(problems, "; ")
}

const parallelChecks = 16

func (g *gateway) monitor() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-ticker.C:
		case <-g.wake:
		}
		g.mu.Lock()
		g.schedule(time.Now())
		g.mu.Unlock()
	}
}

func (g *gateway) probeInterval(p path, r *route) time.Duration {
	active := g.active[p.exit]
	interval := g.cfg.standby
	if active.exit == "" {
		interval = g.cfg.retry
	} else if p.via == "" || active == p || r.recovering || r.failures > 0 {
		interval = g.cfg.interval
	}
	return interval
}

func (g *gateway) routeStale(r *route, now time.Time) bool {
	if r == nil || r.checked.IsZero() {
		return true
	}
	interval := g.probeInterval(r.path, r)
	threshold := max(3*interval, 3*g.cfg.timeout)
	return now.Sub(r.checked) > threshold
}

// Use a single bounded scheduler rather than a goroutine per possible route.
func (g *gateway) schedule(now time.Time) {
	if g.running >= parallelChecks || g.ctx.Err() != nil {
		return
	}
	var due []*route
	for _, r := range g.routes {
		if r.busy {
			continue
		}
		interval := g.probeInterval(r.path, r)
		if r.urgent {
			interval = min(interval, time.Second)
		}
		if now.Sub(r.lastStart) >= interval {
			due = append(due, r)
		}
	}
	priority := func(r *route) int {
		if r.via == "" || g.active[r.exit] == r.path {
			return 0
		}
		if r.urgent {
			return 1
		}
		return 2
	}
	slices.SortFunc(due, func(a, b *route) int {
		return cmp.Or(cmp.Compare(priority(a), priority(b)), a.lastStart.Compare(b.lastStart))
	})
	for _, r := range due[:min(len(due), parallelChecks-g.running)] {
		r.busy, r.urgent, r.lastStart = true, false, now
		g.running++
		parent := g.netw.scope.Context()
		g.tasks.Go(func() { g.check(parent, r) })
	}
}

func (g *gateway) check(parent context.Context, r *route) {
	ctx, cancel := context.WithTimeout(parent, g.cfg.timeout)
	defer cancel()
	start := time.Now()
	problem := probe(ctx, r.dial, g.cfg.probeURLs)
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.running--
	if g.routes[r.path] != r || parent.Err() != nil {
		return
	}
	r.busy = false
	if problem == "" && start.After(r.lastClientErrorAt) {
		r.deprioritizedUntil = time.Time{}
	}
	r.record(now, now.Sub(start), problem, g.cfg)
	if problem != "" && g.active[r.exit] == r.path && r.failures == 1 {
		g.expedite(r.exit)
	}
	g.selectRoutes()
	g.updateBalancerStatuses(now, false)
}
