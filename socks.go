package main

import (
	"context"
	"errors"
	"log"
	"net"
	"slices"
	"time"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func (g *gateway) accept(id string, l *listener) {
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
		g.tasks.Go(func() { g.serveSOCKS(id, l, client) })
	}
}

func (g *gateway) serveSOCKS(id string, l *listener, c net.Conn) {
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
	remote := g.connect(id, l, req.Destination)
	if remote == nil {
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeNetworkUnreachable})
		return
	}
	defer remote.Close()
	if socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	l.connections.Add(1)
	defer l.connections.Add(-1)
	bufio.CopyConn(g.ctx, c, remote)
}

// Retry one already verified alternate path only before SOCKS success. Never
// re-send user bytes, change the exit, or call the host resolver for a domain.
func (g *gateway) connect(id string, l *listener, dst M.Socksaddr) net.Conn {
	var exclude path
	for range 2 {
		g.mu.Lock()
		if g.listeners[id] != l || g.ctx.Err() != nil {
			g.mu.Unlock()
			return nil
		}
		r := g.routes[g.routes.choose(id, g.active[id], exclude)]
		g.mu.Unlock()
		if r == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(g.ctx, g.cfg.timeout)
		remote, err := r.dial(ctx, dst)
		cancel()
		if err == nil {
			return remote
		}
		exclude = r.path
		g.mu.Lock()
		if g.routes[r.path] == r {
			g.expedite(id)
			g.notify()
		}
		g.mu.Unlock()
	}
	return nil
}
