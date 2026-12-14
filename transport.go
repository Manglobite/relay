package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// A path has no recursive next hop. The detour always references a *direct*
// VLESS client for the relay, never the relay's selected route or SOCKS port.
type path struct{ exit, via string }

func (p path) tag() string { return p.exit + "/" + p.via }

type dialFunc func(context.Context, M.Socksaddr) (net.Conn, error)

type network struct {
	dials map[path]dialFunc
	scope *adapter.Scope
}

func vlessOptions(n node, via string) *option.VLESSOutboundOptions {
	opts := &option.VLESSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: n.Server, ServerPort: n.ServerPort},
		Network:       "tcp", UUID: n.UUID, Flow: n.Flow,
	}
	if via != "" {
		opts.Detour = path{exit: via}.tag()
	}
	opts.TLS = &option.OutboundTLSOptions{
		Enabled: true, ServerName: n.ServerName,
		UTLS:    &option.OutboundUTLSOptions{Enabled: true, Fingerprint: n.Fingerprint},
		Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID},
	}
	return opts
}

// Use just sing-box's outbound core. Registering only VLESS means there is no
// direct-to-Internet fallback, even when the configuration is empty.
func buildNetwork(ctx context.Context, nodes []node) (*network, error) {
	registry := outbound.NewRegistry()
	vless.RegisterOutbound(registry)
	manager := outbound.NewManager(registry, endpoint.NewManager(endpoint.NewRegistry()), "")
	ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
	logger := boxlog.NewNOPFactory().Logger()
	netw := &network{dials: make(map[path]dialFunc), scope: adapter.NewScope(ctx, logger)}
	if len(nodes) == 0 {
		return netw, nil
	}
	var paths []path
	for _, n := range nodes {
		paths = append(paths, path{exit: n.ID})
		for _, relay := range nodes {
			if relay.RelayEnabled && relay.ID != n.ID {
				paths = append(paths, path{n.ID, relay.ID})
			}
		}
	}
	for _, p := range paths {
		n := findNode(nodes, p.exit)
		if err := manager.Create(ctx, nil, logger, p.tag(), "vless", vlessOptions(n, p.via)); err != nil {
			netw.scope.Close()
			return nil, fmt.Errorf("%s: не удалось создать VLESS Reality, проверьте настройки uTLS и ключи", n.Name)
		}
	}
	if err := manager.Initialize(func() (adapter.Outbound, error) {
		return nil, errors.New("отсутствует VLESS-выход")
	}); err != nil {
		netw.scope.Close()
		return nil, err
	}
	for _, stage := range adapter.ListStartStages {
		if err := manager.Start(stage, netw.scope); err != nil {
			netw.scope.Close()
			return nil, err
		}
	}
	for _, p := range paths {
		ob, ok := manager.Outbound(p.tag())
		if !ok {
			netw.scope.Close()
			return nil, errors.New("не найден выход маршрута")
		}
		netw.dials[p] = func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
			c, err := ob.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			// sing-box returns an early connection. Send the VLESS header even
			// for applications which wait for the remote server to speak first.
			if deadline, ok := ctx.Deadline(); ok {
				c.SetWriteDeadline(deadline)
			}
			_, err = c.Write(nil)
			c.SetWriteDeadline(time.Time{})
			if err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}
	}
	return netw, nil
}
