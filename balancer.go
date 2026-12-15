package main

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

const clientErrorCooldown = 2 * time.Second

type balancerCandidate struct {
	exit   string
	path   path
	route  *route
	stale  bool
	cooled bool
}

func firstHop(p path) string {
	if p.via != "" {
		return p.via
	}
	return p.exit
}

func boolOrder(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

func compareBalancerCandidates(a, b balancerCandidate) int {
	return cmp.Or(
		boolOrder(a.cooled, b.cooled),
		cmp.Compare(a.route.failures, b.route.failures),
		boolOrder(a.stale, b.stale),
		cmp.Compare(a.route.latency, b.route.latency),
		cmp.Compare(a.exit, b.exit),
	)
}

func sortBalancerCandidates(candidates []balancerCandidate) {
	slices.SortFunc(candidates, compareBalancerCandidates)
}

func (g *gateway) candidateForExit(exitID string, now time.Time, exclude path) (balancerCandidate, bool) {
	p := g.routes.choose(exitID, g.active[exitID], exclude)
	if p.exit == "" || p == exclude {
		return balancerCandidate{}, false
	}
	r := g.routes[p]
	if r == nil || !g.routes.usable(r) {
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

func (g *gateway) balancerCandidates(now time.Time, excludeExit string) []balancerCandidate {
	candidates := make([]balancerCandidate, 0, len(g.nodes))
	for _, n := range g.nodes {
		if n.ID == excludeExit {
			continue
		}
		if c, ok := g.candidateForExit(n.ID, now, path{}); ok {
			candidates = append(candidates, c)
		}
	}
	sortBalancerCandidates(candidates)
	return candidates
}

func (g *gateway) selectBalancerPath(now time.Time) (path, string) {
	candidates := g.balancerCandidates(now, "")
	if len(candidates) == 0 {
		return path{}, ""
	}
	return candidates[0].path, candidates[0].exit
}

// selectBalancerRetry implements independence categories before cooldown:
// 1. another exit with another first hop; 2. another exit with the same first
// hop; 3. another path for the same exit; 4. none.
func (g *gateway) selectBalancerRetry(now time.Time, failed path) (path, string) {
	failedHop := firstHop(failed)
	others := g.balancerCandidates(now, failed.exit)
	for _, c := range others {
		if c.path != failed && firstHop(c.path) != failedHop {
			return c.path, c.exit
		}
	}
	for _, c := range others {
		if c.path != failed {
			return c.path, c.exit
		}
	}
	if c, ok := g.candidateForExit(failed.exit, now, failed); ok && c.path != failed {
		return c.path, c.exit
	}
	return path{}, ""
}

func (g *gateway) updateBalancerStatuses(now time.Time, silent bool) {
	present := make(map[string]bool, len(g.balancers))
	for _, b := range g.balancers {
		present[b.ID] = true
		ready := len(g.candidatesForPolicy(b.Policy, now, "")) > 0
		previous, seen := g.balancerReady[b.ID]
		if silent || !seen {
			g.balancerReady[b.ID] = ready
			continue
		}
		if previous == ready {
			continue
		}
		g.balancerReady[b.ID] = ready
		status := "NO_ROUTE"
		if ready {
			status = "READY"
		}
		g.event(fmt.Sprintf("Балансировщик %s: %s", b.Name, status))
	}
	for id := range g.balancerReady {
		if !present[id] {
			delete(g.balancerReady, id)
		}
	}
}

func (g *gateway) markPathClientError(p path, now time.Time) {
	if r := g.routes[p]; r != nil {
		r.lastClientErrorAt = now
		r.deprioritizedUntil = now.Add(clientErrorCooldown)
	}
}
