package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/usensoz/veyrnet/internal/agent"
	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/ipc"
	"github.com/usensoz/veyrnet/internal/wireguard"
)

func main() {
	if e := mainRun(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func mainRun() error {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("Veyrnet agent " + api.Version)
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) == 4 && os.Args[1] == "tunnel-worker" {
		if !config.Privileged() || !api.ValidSecret(os.Args[3]) {
			return errors.New("invalid worker identity")
		}
		if e := config.CheckPrivate(os.Args[2], true); e != nil {
			return e
		}
		return agent.ServeWorker(ctx, wireguard.New(os.Args[2], os.Args[3]), os.Stdin, os.Stdout)
	}
	f := flag.NewFlagSet("veyrnet-agent", flag.ExitOnError)
	dir := f.String("state", config.State("agent"), "protected state directory")
	ca := f.String("ca", config.Env("CA", ""), "optional PEM controller CA")
	portDefault, e := strconv.Atoi(config.Env("PORT", "51820"))
	if e != nil {
		return errors.New("invalid VEYRNET_PORT")
	}
	keepDefault, e := strconv.Atoi(config.Env("KEEPALIVE", "25"))
	if e != nil {
		return errors.New("invalid VEYRNET_KEEPALIVE")
	}
	port := f.Int("port", portDefault, "WireGuard UDP listen port")
	keep := f.Int("keepalive", keepDefault, "WireGuard keepalive in seconds")
	relayEnabled := f.Bool("relay", config.Env("RELAY", "") == "true", "use the controller's relay for all authorized peers")
	iceEnabled := f.Bool("ice", config.Env("ICE", "") == "true", "prefer direct ICE paths and fall back through the relay")
	stunServer := f.String("stun", config.Env("STUN", ""), "optional STUN endpoint for ICE, for example stun:stun.example.org:3478")
	intervalDefault, e := time.ParseDuration(config.Env("SYNC_INTERVAL", "2s"))
	if e != nil {
		return errors.New("invalid VEYRNET_SYNC_INTERVAL")
	}
	interval := f.Duration("sync-interval", intervalDefault, "maximum controller synchronization interval (1s to 20s)")
	if e = f.Parse(os.Args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 || *port < 1 || *port > 65535 || *keep < 0 || *keep > 65535 ||
		(*stunServer != "" && !*iceEnabled) || *interval < time.Second || *interval > 20*time.Second {
		return api.ErrInput
	}
	if !config.Privileged() {
		return errors.New("run veyrnet-agent as root or an elevated Windows administrator")
	}
	return service(ctx, func(ctx context.Context, ready func()) (err error) {
		root, e := filepath.Abs(*dir)
		if e != nil {
			return e
		}
		if e = config.ProtectStateParent(root); e != nil {
			return e
		}
		if e = config.PrivateDir(root); e != nil {
			return e
		}
		l, release, e := ipc.Listen(root)
		if e != nil {
			return e
		}
		defer release()
		defer l.Close()
		ownerFile := filepath.Join(root, "tunnel-owner")
		if _, e = os.Lstat(ownerFile); errors.Is(e, os.ErrNotExist) {
			token, e := api.Secret()
			if e != nil {
				return e
			}
			if e = config.Atomic(ownerFile, []byte(token)); e != nil {
				return e
			}
		} else if e != nil {
			return e
		}
		data, e := config.SecretFile(ownerFile)
		if e != nil {
			return e
		}
		owner := strings.TrimSpace(string(data))
		if !api.ValidSecret(owner) {
			return errors.New("invalid tunnel ownership marker")
		}
		worker, e := agent.StartWorker(root, owner)
		if e != nil {
			return e
		}
		defer func() {
			if workerErr := worker.Close(); workerErr != nil {
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				err = errors.Join(err, workerErr, wireguard.New(root, owner).Down(cleanup))
			}
		}()
		if e = worker.Down(); e != nil {
			return e
		}
		client, e := agent.Client(*ca)
		if e != nil {
			return e
		}
		a, e := agent.New(root, client, worker, *port, *keep)
		if e != nil {
			return e
		}
		a.SetInterval(*interval)
		if *relayEnabled || *iceEnabled {
			if e = a.EnableRelay(*iceEnabled, *stunServer); e != nil {
				return e
			}
			defer a.CloseRelay()
		}
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			select {
			case <-worker.Done():
				stop()
			case <-runCtx.Done():
			}
		}()
		go func() { defer close(done); a.Run(runCtx) }()
		defer func() {
			stop()
			<-done
			<-exited
			select {
			case <-worker.Done():
				if ctx.Err() == nil && err == nil {
					err = errors.New("tunnel worker exited unexpectedly")
				}
			default:
			}
		}()
		ready()
		return ipc.Serve(l, runCtx, a.Handle)
	})
}
