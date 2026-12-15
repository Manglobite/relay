package main

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

var (
	errSocksConnect    = errors.New("SOCKS5: ошибка подключения к прокси")
	errSocksProtocol   = errors.New("SOCKS5: некорректный ответ прокси")
	errSocksMethod     = errors.New("SOCKS5: метод авторизации отклонён")
	errSocksAuth       = errors.New("SOCKS5: ошибка авторизации на прокси")
	errSocksReply      = errors.New("SOCKS5: CONNECT отклонён прокси")
	errSocksNetwork    = errors.New("SOCKS5: поддерживается только TCP")
	errSocksCanceled   = errors.New("SOCKS5: попытка отменена или превышен таймаут")
	errSocksNoVersion  = errors.New("SOCKS5: поддерживается только версия 5")
	errSocksNoServer   = errors.New("SOCKS5: не указан адрес прокси")
	errSocksNoAuthMode = errors.New("SOCKS5: некорректный режим авторизации")
)

var _ adapter.Outbound = (*socksOutbound)(nil)

// socksOutbound is a strict SOCKS5 TCP client. It uses only the one auth
// method configured for the node and never falls back to another method.
type socksOutbound struct {
	outbound.Adapter
	dialer   N.Dialer
	server   M.Socksaddr
	password bool
	username string
	pass     string
}

type lowerDialerFactory func(context.Context, option.DialerOptions) (N.Dialer, error)

func newSocketLowerDialer(ctx context.Context, options option.DialerOptions) (N.Dialer, error) {
	return dialer.New(ctx, options, false)
}

func registerSocksOutbound(registry *outbound.Registry, factory lowerDialerFactory) {
	outbound.Register[option.SOCKSOutboundOptions](registry, C.TypeSOCKS,
		func(ctx context.Context, router adapter.Router, logger boxlog.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
			return newSOCKSOutbound(ctx, router, logger, tag, options, factory)
		})
}

func newSOCKSOutbound(ctx context.Context, _ adapter.Router, _ boxlog.ContextLogger, tag string, options option.SOCKSOutboundOptions, factory lowerDialerFactory) (adapter.Outbound, error) {
	if options.Version != "" && options.Version != "5" {
		return nil, errSocksNoVersion
	}
	server := options.ServerOptions.Build()
	if !server.IsValid() || server.Port == 0 {
		return nil, errSocksNoServer
	}
	password := options.Username != "" || options.Password != ""
	if password && (options.Username == "" || options.Password == "") {
		return nil, errSocksNoAuthMode
	}
	if factory == nil {
		factory = newSocketLowerDialer
	}
	lower, err := factory(ctx, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	return &socksOutbound{
		Adapter:  outbound.NewAdapterWithDialerOptions(C.TypeSOCKS, tag, []string{N.NetworkTCP}, options.DialerOptions),
		dialer:   lower,
		server:   server,
		password: password,
		username: options.Username,
		pass:     options.Password,
	}, nil
}

func (o *socksOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, errSocksNetwork
	}
	if !destination.IsValid() || destination.Port == 0 {
		return nil, errSocksProtocol
	}
	c, err := o.dialer.DialContext(ctx, N.NetworkTCP, o.server)
	if err != nil {
		return nil, errSocksConnect
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	fail := func(reason error) (net.Conn, error) {
		stop()
		c.Close()
		return nil, reason
	}
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	if err := o.handshake(ctx, c, destination); err != nil {
		return fail(err)
	}
	if !stop() || ctx.Err() != nil {
		c.Close()
		return nil, errSocksCanceled
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func socksHandshakeReadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errSocksCanceled
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errSocksCanceled
	}
	return errSocksProtocol
}

func socksHandshakeWriteError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errSocksCanceled
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errSocksCanceled
	}
	return errSocksConnect
}

func (o *socksOutbound) handshake(ctx context.Context, c net.Conn, destination M.Socksaddr) error {
	reader := varbin.StubReader(c)
	method := socks5.AuthTypeNotRequired
	if o.password {
		method = socks5.AuthTypeUsernamePassword
	}
	if err := socks5.WriteAuthRequest(c, socks5.AuthRequest{Methods: []byte{method}}); err != nil {
		return socksHandshakeWriteError(ctx, err)
	}
	authResponse, err := socks5.ReadAuthResponse(reader)
	if err != nil {
		return socksHandshakeReadError(ctx, err)
	}
	if authResponse.Method != method {
		return errSocksMethod
	}
	if o.password {
		if err := socks5.WriteUsernamePasswordAuthRequest(c, socks5.UsernamePasswordAuthRequest{
			Username: o.username, Password: o.pass,
		}); err != nil {
			return socksHandshakeWriteError(ctx, err)
		}
		authResult, err := socks5.ReadUsernamePasswordAuthResponse(reader)
		if err != nil {
			return socksHandshakeReadError(ctx, err)
		}
		if authResult.Status != socks5.UsernamePasswordStatusSuccess {
			return errSocksAuth
		}
	}
	if err := socks5.WriteRequest(c, socks5.Request{
		Command: socks5.CommandConnect, Destination: destination,
	}); err != nil {
		return socksHandshakeWriteError(ctx, err)
	}
	response, err := socks5.ReadResponse(reader)
	if err != nil {
		return socksHandshakeReadError(ctx, err)
	}
	if response.ReplyCode != socks5.ReplyCodeSuccess {
		return errSocksReply
	}
	return nil
}

func (o *socksOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errSocksNetwork
}
