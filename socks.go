package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func (g *gateway) accept(key listenerKey, l *listener) {
	for {
		client, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || g.ctx.Err() != nil {
				return
			}
			log.Printf("SOCKS :%d: %v", l.port, err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		g.tasks.Go(func() { g.serveSOCKS(key, l, client) })
	}
}

type session struct {
	remote net.Conn
	exit   string
}

func (g *gateway) serveSOCKS(key listenerKey, l *listener, c net.Conn) {
	defer c.Close()
	stop := context.AfterFunc(g.ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	rd := varbin.StubReader(c)
	auth, err := socks5.ReadAuthRequest(rd)
	if err != nil {
		return
	}
	if !slices.Contains(auth.Methods, socks5.AuthTypeNotRequired) {
		socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeNoAcceptedMethods})
		return
	}
	if socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeNotRequired}) != nil {
		return
	}
	req, err := socks5.ReadRequest(rd)
	if err != nil || !req.Destination.IsValid() {
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeAddressTypeUnsupported})
		return
	}
	if req.Command != socks5.CommandConnect || req.Destination.Port == 0 {
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeUnsupported})
		return
	}
	c.SetDeadline(time.Now().Add(2*g.cfg.timeout + time.Second))
	remote := g.connect(key, l, remoteIP(c.RemoteAddr()), req.Destination)
	if remote == nil {
		if key.kind == kindBalancer {
			g.mu.Lock()
			if failed := g.balancerFailed[key.id]; failed != nil {
				failed.n.Add(1)
			}
			g.mu.Unlock()
		}
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeNetworkUnreachable})
		return
	}
	defer remote.remote.Close()
	if socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}) != nil {
		return
	}
	inCounter, exitCounter := g.trackConnection(key, remote.exit)
	defer g.untrackConnection(inCounter, exitCounter)
	c.SetDeadline(time.Time{})
	bufio.CopyConn(g.ctx, c, remote.remote)
}

func (g *gateway) trackConnection(key listenerKey, exit string) (*counter, *counter) {
	g.mu.Lock()
	defer g.mu.Unlock()
	in := g.inputCounters[key]
	if in != nil {
		in.n.Add(1)
	}
	exitC := g.exitCounters[exit]
	if exitC != nil {
		exitC.n.Add(1)
	}
	g.totalConnections.Add(1)
	return in, exitC
}

func (g *gateway) untrackConnection(in, exit *counter) {
	if in != nil {
		in.n.Add(-1)
	}
	if exit != nil {
		exit.n.Add(-1)
	}
	g.totalConnections.Add(-1)
}

type stickyAttempt struct {
	balancerID string
	table      *stickyTable
	ip         netip.Addr
}

// Retry one alternate route only before SOCKS success. Never re-send user
// bytes, change the fixed exit, or call the host resolver for a domain.
func (g *gateway) connect(key listenerKey, l *listener, clientIP netip.Addr, dst M.Socksaddr) *session {
	var failed path
	var initialPolicy string
	var sticky *stickyAttempt
	for attempt := 0; attempt < 2; attempt++ {
		g.mu.Lock()
		if g.listeners[key] != l || g.ctx.Err() != nil {
			g.mu.Unlock()
			return nil
		}
		now := time.Now()
		var p path
		var selectedBinding *stickyBinding
		if key.kind == kindNode {
			exclude := path{}
			if attempt > 0 {
				exclude = failed
			}
			p = g.routes.choose(key.id, g.active[key.id], exclude)
		} else {
			b := findBalancer(g.balancers, key.id)
			if b.ID == "" {
				g.mu.Unlock()
				return nil
			}
			if attempt == 0 {
				initialPolicy = b.Policy
				if b.Policy == policyStickyFastest {
					if !clientIP.IsValid() {
						g.mu.Unlock()
						return nil
					}
					table := g.ensureStickyTableLocked(b.ID)
					sticky = &stickyAttempt{balancerID: b.ID, table: table, ip: clientIP}
					var ok bool
					p, selectedBinding, ok = g.selectStickyFirstLocked(b, clientIP, now)
					if !ok {
						g.mu.Unlock()
						return nil
					}
				} else {
					p, _ = g.selectBalancerPath(now)
				}
			} else {
				if b.Policy != initialPolicy {
					g.mu.Unlock()
					return nil
				}
				if initialPolicy == policyStickyFastest {
					if sticky == nil || g.sticky[b.ID] != sticky.table {
						g.mu.Unlock()
						return nil
					}
					var ok bool
					p, selectedBinding, ok = g.selectStickyRetryLocked(b, clientIP, now, failed.exit)
					if !ok {
						g.mu.Unlock()
						return nil
					}
				} else {
					p, _ = g.selectBalancerRetry(now, failed)
				}
				if p.exit != "" {
					if c := g.balancerRetries[key.id]; c != nil {
						c.n.Add(1)
					}
				}
			}
		}
		if p.exit == "" {
			g.mu.Unlock()
			return nil
		}
		r := g.routes[p]
		if r == nil || !g.routes.usable(r) {
			g.mu.Unlock()
			return nil
		}
		dial := r.dial
		g.mu.Unlock()
		ctx, cancel := context.WithTimeout(g.ctx, g.cfg.timeout)
		remote, err := dial(ctx, dst)
		cancel()
		if err == nil {
			return &session{remote: remote, exit: p.exit}
		}
		failed = p
		g.mu.Lock()
		now = time.Now()
		routeCurrent := g.routes[p] == r
		if routeCurrent {
			g.markPathClientError(p, now)
			g.expedite(p.exit)
			g.notify()
		}
		// A dial error from an old route generation must not change a sticky
		// binding that belongs to the current generation. If the exit node was
		// removed, reconcile already cleared its binding and retry may select
		// another DIRECT below.
		if routeCurrent && sticky != nil && selectedBinding != nil {
			g.handleStickyDialFailureLocked(sticky.balancerID, sticky.ip, sticky.table, selectedBinding, p.exit, now, attempt == 1)
		}
		g.mu.Unlock()
	}
	return nil
}
