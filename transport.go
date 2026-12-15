package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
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

func socksOptions(n node, via string) *option.SOCKSOutboundOptions {
	opts := &option.SOCKSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: n.Server, ServerPort: n.ServerPort},
		Version:       "5",
		Network:       option.NetworkList(N.NetworkTCP),
	}
	if via != "" {
		opts.Detour = path{exit: via}.tag()
	}
	if n.SocksAuth == socksAuthPass {
		opts.Username = n.SocksUsername
		opts.Password = n.SocksPassword
	}
	return opts
}

// A local SOCKS5 proxy or one on a link-local segment cannot be reached
// through a remote relay: that address would denote another host/interface.
func socksExitNeedsDirectOnly(n node) bool {
	if nodeType(n) != nodeTypeSOCKS5 {
		return false
	}
	ip, err := netip.ParseAddr(n.Server)
	if err != nil {
		return true
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func pathList(nodes []node) []path {
	var paths []path
	for _, exit := range nodes {
		paths = append(paths, path{exit: exit.ID})
		if socksExitNeedsDirectOnly(exit) {
			continue
		}
		for _, relay := range nodes {
			if relay.RelayEnabled && relay.ID != exit.ID {
				paths = append(paths, path{exit: exit.ID, via: relay.ID})
			}
		}
	}
	return paths
}

// Use just sing-box's outbound core. Only VLESS and the local strict SOCKS5
// outbound are registered, so there is no direct-to-Internet fallback.
func buildNetwork(ctx context.Context, nodes []node) (*network, error) {
	return buildNetworkWith(ctx, nodes, nil)
}

func buildNetworkWith(ctx context.Context, nodes []node, factory lowerDialerFactory) (*network, error) {
	registry := outbound.NewRegistry()
	vless.RegisterOutbound(registry)
	registerSocksOutbound(registry, factory)
	manager := outbound.NewManager(registry, endpoint.NewManager(endpoint.NewRegistry()), "")
	ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
	logger := boxlog.NewNOPFactory().Logger()
	netw := &network{dials: make(map[path]dialFunc), scope: adapter.NewScope(ctx, logger)}
	if len(nodes) == 0 {
		return netw, nil
	}
	paths := pathList(nodes)
	for _, p := range paths {
		n := findNode(nodes, p.exit)
		var outboundType string
		var options any
		switch nodeType(n) {
		case nodeTypeVLESS:
			outboundType, options = "vless", vlessOptions(n, p.via)
		case nodeTypeSOCKS5:
			outboundType, options = "socks", socksOptions(n, p.via)
		default:
			netw.scope.Close()
			return nil, fmt.Errorf("узел %s: неизвестный тип", n.Name)
		}
		if err := manager.Create(ctx, nil, logger, p.tag(), outboundType, options); err != nil {
			netw.scope.Close()
			return nil, fmt.Errorf("узел %s: не удалось создать выход", n.Name)
		}
	}
	if err := manager.Initialize(func() (adapter.Outbound, error) {
		return nil, errors.New("отсутствует выход")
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
		vlessExit := nodeType(findNode(nodes, p.exit)) == nodeTypeVLESS
		netw.dials[p] = func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
			c, err := ob.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			if vlessExit {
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
			}
			return c, nil
		}
	}
	return netw, nil
}
