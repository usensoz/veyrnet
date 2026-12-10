package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/controller"
	"github.com/usensoz/veyrnet/internal/database"
	"github.com/usensoz/veyrnet/internal/ipam"
	"github.com/usensoz/veyrnet/internal/policy"
	"github.com/usensoz/veyrnet/internal/relay"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println("veyrnetd init|serve|status|nodes list|inspect|revoke|remove|relays list|audit list|auth-key create|list|revoke|policy validate|apply|version")
		return nil
	}
	if args[0] == "version" {
		fmt.Println("Veyrnet " + api.Version)
		return nil
	}
	command := args[0]
	rest := args[1:]
	switch command {
	case "nodes", "auth-key", "policy", "relays", "audit":
		if len(rest) == 0 {
			return errors.New("missing subcommand")
		}
		command += " " + rest[0]
		rest = rest[1:]
	}
	f := flag.NewFlagSet(command, flag.ExitOnError)
	dir := f.String("state", config.State("controller"), "protected controller state directory")
	var cidr, cert, key, listen, file *string
	var relayAddress, relayKey *string
	var lease *int
	var ttl *time.Duration
	var auditLimit *int
	var auditBefore *int64
	switch command {
	case "init":
		cidr = f.String("cidr", config.Env("CIDR", "10.77.0.0/24"), "mesh network")
	case "serve":
		listen = f.String("listen", config.Env("LISTEN", ":8443"), "HTTPS listen address")
		cert = f.String("tls-cert", config.Env("TLS_CERT", ""), "PEM certificate chain")
		key = f.String("tls-key", config.Env("TLS_KEY", ""), "PEM private key")
		relayAddress = f.String("relay-address", config.Env("RELAY_ADDRESS", ""), "optional relay DNS host and TCP port")
		relayKey = f.String("relay-key", config.Env("RELAY_KEY", ""), "protected file containing the relay authorization seed")
		def, e := strconv.Atoi(config.Env("LEASE_SECONDS", "60"))
		if e != nil {
			return errors.New("invalid VEYRNET_LEASE_SECONDS")
		}
		lease = f.Int("lease", def, "authorization validity in seconds (5â€“60)")
	case "auth-key create":
		ttl = f.Duration("ttl", time.Hour, "single-use key validity")
	case "policy validate", "policy apply":
		file = f.String("file", "-", "policy file or stdin")
	case "audit list":
		auditLimit = f.Int("limit", 100, "maximum number of audit events (1 to 1000)")
		auditBefore = f.Int64("before", 0, "return events before this ID")
	case "status", "nodes list", "nodes inspect", "nodes revoke", "nodes remove", "auth-key list", "auth-key revoke", "relays list":
	default:
		return errors.New("unknown controller command")
	}
	if e := f.Parse(rest); e != nil {
		return e
	}
	needsID := command == "nodes inspect" || command == "nodes revoke" || command == "nodes remove" || command == "auth-key revoke"
	if (needsID && (f.NArg() != 1 || !api.ID(f.Arg(0)))) || (!needsID && f.NArg() != 0) {
		return errors.New("unexpected arguments or invalid device/key ID")
	}
	var p policy.Policy
	if file != nil {
		var r io.Reader = os.Stdin
		if *file != "-" {
			src, e := os.Open(*file)
			if e != nil {
				return e
			}
			defer src.Close()
			r = src
		}
		data, e := io.ReadAll(io.LimitReader(r, (1<<20)+1))
		if e != nil || len(data) > 1<<20 {
			return errors.New("unable to read policy or policy exceeds 1 MiB")
		}
		if e = api.Decode(bytes.NewReader(data), &p); e != nil {
			return e
		}
		if _, e = p.Compile(); e != nil {
			return e
		}
		if command == "policy validate" {
			fmt.Println("Policy is valid")
			return nil
		}
	}
	if e := config.ProtectStateParent(*dir); e != nil {
		return e
	}
	if command == "init" {
		if _, e := ipam.Pool(*cidr); e != nil {
			return e
		}
		if e := config.PrivateDir(*dir); e != nil {
			return e
		}
	} else if e := config.CheckPrivate(*dir, true); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dbPath := filepath.Join(*dir, "controller.db")
	if fi, e := os.Lstat(dbPath); e == nil && (!fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0) {
		return errors.New("unexpected database file type")
	}
	db, e := database.Open(ctx, dbPath, command == "init")
	if e != nil {
		return e
	}
	defer db.Close()
	result := func(data any, e error) error {
		if e != nil {
			return e
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(data)
	}
	switch command {
	case "init":
		if e = db.Init(ctx, *cidr); e != nil {
			return e
		}
		return result(map[string]string{"state": *dir, "cidr": *cidr}, nil)
	case "serve":
		if *cert == "" || *key == "" || *lease < 5 || *lease > api.MaxLease {
			return errors.New("provide a TLS certificate, private key and a lease between 5 and 60 seconds")
		}
		if _, e = db.CIDR(ctx); e != nil {
			return e
		}
		var signer ed25519.PrivateKey
		if *relayAddress != "" || *relayKey != "" {
			if !relay.Address(*relayAddress) {
				return errors.New("provide a valid relay host:port")
			}
			seed, err := config.SecretFile(*relayKey)
			if err != nil {
				return errors.New("could not load the protected relay signing key")
			}
			var ok bool
			signer, ok = relay.SigningKey(string(bytes.TrimSpace(seed)))
			if !ok {
				return errors.New("invalid relay signing seed")
			}
		}
		srv := &http.Server{Addr: *listen, Handler: controller.HandlerWithRelay(db, *lease, *relayAddress, signer), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		if e = db.SetRelay(ctx, *relayAddress); e != nil {
			return e
		}
		done := make(chan error, 1)
		go func() { done <- srv.ListenAndServeTLS(*cert, *key) }()
		select {
		case e := <-done:
			return e
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			return srv.Shutdown(shutdown)
		}
	case "status":
		net, e := db.CIDR(ctx)
		return result(map[string]string{"database": "ready", "cidr": net}, e)
	case "nodes list":
		return result(db.Inventory(ctx))
	case "relays list":
		return result(db.Relays(ctx))
	case "audit list":
		return result(db.Audit(ctx, *auditLimit, *auditBefore))
	case "nodes inspect":
		return result(db.InventoryDevice(ctx, f.Arg(0)))
	case "nodes revoke":
		return db.Change(ctx, "revoke_device", f.Arg(0))
	case "nodes remove":
		return db.Change(ctx, "remove_device", f.Arg(0))
	case "auth-key create":
		k, token, e := db.CreateKey(ctx, *ttl)
		return result(struct {
			database.Key
			Token string `json:"token"`
		}{k, token}, e)
	case "auth-key list":
		return result(db.Keys(ctx))
	case "auth-key revoke":
		return db.Change(ctx, "revoke_key", f.Arg(0))
	case "policy apply":
		return db.Apply(ctx, p)
	}
	return errors.New("unknown command")
}
