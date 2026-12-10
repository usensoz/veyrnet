package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/relay"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(os.Args[1:]); err != nil {
		slog.Error("relay command failed", "reason", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: veyrnet-relay keygen|serve|stun|version")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return api.ErrInput
		}
		fmt.Println("Veyrnet relay " + api.Version)
		return nil
	case "keygen":
		dir := flags.String("state", config.State("relay"), "protected directory for the controller authorization seed")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return api.ErrInput
		}
		return generate(*dir)
	case "serve":
		return serve(flags, args[1:])
	case "stun":
		listen := flags.String("listen", ":3478", "UDP listen address")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return api.ErrInput
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return relay.ServeSTUN(ctx, *listen)
	default:
		return api.ErrInput
	}
}

func generate(dir string) error {
	if err := config.ProtectStateParent(dir); err != nil {
		return err
	}
	if err := config.PrivateDir(dir); err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "controller-relay.seed")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(file, relay.EncodePublic(private.Seed()))
	if err = errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	fmt.Println(relay.EncodePublic(public))
	return nil
}

func serve(flags *flag.FlagSet, args []string) error {
	listen := flags.String("listen", config.Env("RELAY_LISTEN", ":443"), "TLS listen address")
	health := flags.String("health-listen", config.Env("RELAY_HEALTH_LISTEN", "127.0.0.1:8081"), "HTTP health listen address")
	cert := flags.String("tls-cert", config.Env("TLS_CERT", ""), "PEM certificate chain")
	key := flags.String("tls-key", config.Env("TLS_KEY", ""), "PEM private key")
	verify := flags.String("verify-key", config.Env("RELAY_VERIFY_KEY", ""), "controller verification key printed by keygen")
	connections := flags.Int("connections", 256, "maximum concurrent connections, including pending authentication")
	queue := flags.Int("queue", 64, "maximum queued packets per connection")
	packetRate := flags.Int("packets-per-second", 5000, "maximum inbound frames per connection per second")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return api.ErrInput
	}
	pub, ok := relay.PublicKey(*verify)
	if !ok || *connections < 1 || *connections > 4096 || *queue < 1 || *queue > 256 || *packetRate < 1 || *packetRate > 25000 {
		return errors.New("provide a controller verification key and valid relay resource limits")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer l.Close()
	healthListener, err := net.Listen("tcp", *health)
	if err != nil {
		return err
	}
	defer healthListener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	done := make(chan error, 2)
	go func() { done <- server.Serve(healthListener) }()
	engine := &relay.Server{Key: pub, Connections: *connections, Queue: *queue, PacketsPerSecond: *packetRate}
	go func() {
		done <- engine.Serve(ctx, l, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{relay.ALPN}, Certificates: []tls.Certificate{pair}})
	}()
	slog.Info("relay listening", "transport", l.Addr().String(), "health", healthListener.Addr().String())
	err = <-done
	cancel()
	stop, release := context.WithTimeout(context.Background(), 4*time.Second)
	defer release()
	_ = server.Shutdown(stop)
	other := <-done
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if errors.Is(other, http.ErrServerClosed) {
		other = nil
	}
	return errors.Join(err, other)
}
