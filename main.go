package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var builtWithUTLS bool

func main() {
	if !builtWithUTLS {
		log.Fatal("Reality требует uTLS. Пересоберите: make build")
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func localIP(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsPrivate()
}

func envDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func run() error {
	var cfg settings
	bindIP := envDefault("RELAY_BIND_IP", "127.0.0.1")
	webDefault := net.JoinHostPort(bindIP, envDefault("RELAY_WEB_PORT", "29000"))
	dbDefault := envDefault("RELAY_DB", "data/relay.db")
	webAddr := flag.String("web", webDefault, "Web UI без авторизации: loopback или частный IP:порт (env RELAY_BIND_IP, RELAY_WEB_PORT)")
	dbName := flag.String("db", dbDefault, "файл SQLite (env RELAY_DB)")
	probeURLs := flag.String("probe-urls", "https://www.gstatic.com/generate_204,https://cp.cloudflare.com/generate_204", "HTTPS-адреса проверок (204) через запятую")
	flag.StringVar(&cfg.listenHost, "socks-host", bindIP, "IP для SOCKS5, без авторизации (env RELAY_BIND_IP)")
	flag.DurationVar(&cfg.interval, "interval", 5*time.Second, "интервал прямых и активных проверок")
	flag.DurationVar(&cfg.standby, "standby", 30*time.Second, "интервал проверки резервов")
	flag.DurationVar(&cfg.retry, "retry", 5*time.Second, "интервал поиска при NO_ROUTE")
	flag.DurationVar(&cfg.timeout, "timeout", 3*time.Second, "таймаут проверки или подключения")
	flag.IntVar(&cfg.fall, "fall", 2, "число ошибок до отключения пути")
	flag.IntVar(&cfg.rise, "rise", 3, "число успехов до восстановления пути")
	flag.Parse()
	addr, err := netip.ParseAddrPort(*webAddr)
	if err != nil || !localIP(addr.Addr()) {
		return errors.New("-web (RELAY_BIND_IP/RELAY_WEB_PORT): укажите loopback или частный IP:порт")
	}
	if addr.Addr().IsPrivate() {
		log.Print("Внимание: Web UI и API доступны по HTTP без пароля. Ограничьте доступ к порту доверенными устройствами.")
	}
	host, err := netip.ParseAddr(cfg.listenHost)
	if err != nil || !localIP(host) {
		return errors.New("-socks-host (RELAY_BIND_IP) должен быть loopback или частным IP")
	}
	if cfg.fall < 1 || cfg.rise < 1 || min(cfg.interval, cfg.standby, cfg.retry, cfg.timeout) < 250*time.Millisecond {
		return errors.New("пороги должны быть положительными, интервалы не менее 250ms")
	}
	for _, raw := range strings.Split(*probeURLs, ",") {
		target, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
			return errors.New("-probe-urls: ожидаются HTTPS URL без авторизации")
		}
		cfg.probeURLs = append(cfg.probeURLs, target.String())
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ln, err := net.Listen("tcp", *webAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	db, err := openDB(*dbName)
	if err != nil {
		return err
	}
	defer db.Close()
	g, err := startGateway(ctx, db, cfg)
	if err != nil {
		return err
	}
	defer g.close()
	srv := &http.Server{Handler: g.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Relay: http://%s, SOCKS5: %s", ln.Addr(), cfg.listenHost)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		return srv.Shutdown(shutdown)
	}
}
