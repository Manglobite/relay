package main

import (
	"net"
	"net/netip"
	"time"
)

type stickyTable struct {
	bindings map[netip.Addr]*stickyBinding
}

type stickyBinding struct {
	exit string
}

func newStickyTable() *stickyTable {
	return &stickyTable{bindings: make(map[netip.Addr]*stickyBinding)}
}

func findBalancer(balancers []balancer, id string) balancer {
	for _, b := range balancers {
		if b.ID == id {
			return b
		}
	}
	return balancer{}
}

func remoteIP(addr net.Addr) netip.Addr {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		ip, ok := netip.AddrFromSlice(tcp.IP)
		if ok {
			return ip.Unmap().WithZone("")
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap().WithZone("")
}

// directCandidate returns a DIRECT route only. Sticky policies never use a
// relay path for either the first selection or a retry.
func (g *gateway) directCandidate(exitID string, now time.Time) (balancerCandidate, bool) {
	if findNode(g.nodes, exitID).ID == "" {
		return balancerCandidate{}, false
	}
	p := path{exit: exitID}
	if g.active[exitID] != p {
		return balancerCandidate{}, false
	}
	r := g.routes[p]
	if r == nil || r.checked.IsZero() || !g.routes.usable(r) {
		return balancerCandidate{}, false
	}
	return balancerCandidate{
		exit:   exitID,
		path:   p,
		route:  r,
		stale:  g.routeStale(r, now),
		cooled: now.Before(r.deprioritizedUntil),
	}, true
}

func (g *gateway) stickyCandidates(now time.Time, excludeExit string) []balancerCandidate {
	candidates := make([]balancerCandidate, 0, len(g.nodes))
	for _, n := range g.nodes {
		if n.ID == excludeExit {
			continue
		}
		if c, ok := g.directCandidate(n.ID, now); ok {
			candidates = append(candidates, c)
		}
	}
	sortBalancerCandidates(candidates)
	return candidates
}

func (g *gateway) candidatesForPolicy(policy string, now time.Time, excludeExit string) []balancerCandidate {
	if policy == policyStickyFastest {
		return g.stickyCandidates(now, excludeExit)
	}
	return g.balancerCandidates(now, excludeExit)
}

func (g *gateway) ensureStickyTableLocked(id string) *stickyTable {
	if g.sticky == nil {
		g.sticky = make(map[string]*stickyTable)
	}
	table := g.sticky[id]
	if table == nil {
		table = newStickyTable()
		g.sticky[id] = table
	}
	return table
}

func (g *gateway) selectStickyFirstLocked(b balancer, ip netip.Addr, now time.Time) (path, *stickyBinding, bool) {
	table := g.ensureStickyTableLocked(b.ID)
	if binding := table.bindings[ip]; binding != nil {
		if c, ok := g.directCandidate(binding.exit, now); ok {
			return c.path, binding, true
		}
		delete(table.bindings, ip)
	}
	candidates := g.stickyCandidates(now, "")
	if len(candidates) == 0 {
		return path{}, nil, false
	}
	c := candidates[0]
	binding := &stickyBinding{exit: c.exit}
	table.bindings[ip] = binding
	return c.path, binding, true
}

func (g *gateway) selectStickyRetryLocked(b balancer, ip netip.Addr, now time.Time, failedExit string) (path, *stickyBinding, bool) {
	table := g.ensureStickyTableLocked(b.ID)
	if current := table.bindings[ip]; current != nil {
		if current.exit == failedExit {
			// Another connection may have assigned the failed exit again
			// (for example B -> C -> B). Never redial it in this attempt.
			return path{}, nil, false
		}
		if c, ok := g.directCandidate(current.exit, now); ok {
			return c.path, current, true
		}
		delete(table.bindings, ip)
	}
	candidates := g.stickyCandidates(now, failedExit)
	if len(candidates) == 0 {
		return path{}, nil, false
	}
	c := candidates[0]
	binding := &stickyBinding{exit: c.exit}
	table.bindings[ip] = binding
	return c.path, binding, true
}

// handleStickyDialFailureLocked performs a conditional update only if this
// connection still owns the exact binding object it attempted. On the final
// attempt the failed binding is removed; earlier it is replaced by the best
// alternate DIRECT so parallel connections can share the new choice.
func (g *gateway) handleStickyDialFailureLocked(bID string, ip netip.Addr, table *stickyTable, binding *stickyBinding, failedExit string, now time.Time, final bool) {
	if table == nil || binding == nil || g.sticky[bID] != table {
		return
	}
	current := table.bindings[ip]
	if current != binding || binding.exit != failedExit {
		return
	}
	if final {
		delete(table.bindings, ip)
		return
	}
	candidates := g.stickyCandidates(now, failedExit)
	if len(candidates) == 0 {
		delete(table.bindings, ip)
		return
	}
	table.bindings[ip] = &stickyBinding{exit: candidates[0].exit}
}

func (g *gateway) clearStickyExit(exitID string) {
	for _, table := range g.sticky {
		for ip, binding := range table.bindings {
			if binding.exit == exitID {
				delete(table.bindings, ip)
			}
		}
	}
}

// reconcileStickyTables runs only after a configuration commit. It preserves a
// table on rename, clears the whole table on balancer port/policy/delete
// changes, and removes bindings to deleted nodes or changed transports.
func (g *gateway) reconcileStickyTables(oldNodes, newNodes []node, oldBalancers, newBalancers []balancer) {
	oldByID := make(map[string]balancer, len(oldBalancers))
	for _, b := range oldBalancers {
		oldByID[b.ID] = b
	}
	invalidExits := make(map[string]bool)
	for _, oldNode := range oldNodes {
		newNode := findNode(newNodes, oldNode.ID)
		if newNode.ID == "" || !sameTransport(oldNode, newNode) {
			invalidExits[oldNode.ID] = true
		}
	}
	next := make(map[string]*stickyTable)
	for _, nb := range newBalancers {
		if nb.Policy != policyStickyFastest {
			continue
		}
		old, existed := oldByID[nb.ID]
		var table *stickyTable
		if existed && old.Policy == policyStickyFastest && old.ListenPort == nb.ListenPort {
			table = g.sticky[nb.ID]
		}
		if table == nil {
			table = newStickyTable()
		}
		next[nb.ID] = table
	}
	if len(invalidExits) > 0 {
		for _, table := range next {
			for ip, binding := range table.bindings {
				if invalidExits[binding.exit] {
					delete(table.bindings, ip)
				}
			}
		}
	}
	g.sticky = next
}
