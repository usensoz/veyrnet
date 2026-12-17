package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/usensoz/veyrnet/internal/agent"
	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/ipc"
	"golang.org/x/term"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println("veyrnet up|down|status|peers|ip|resolve|dashboard|ping|netcheck|doctor|routes|logout|relay status|version")
		fmt.Println("Use veyrnet <command> --help for options. Put options before positional arguments.")
		return nil
	}
	action := args[0]
	if action == "relay" && len(args) > 1 && args[1] == "status" {
		action = "relay status"
		args = args[1:]
	}
	f := flag.NewFlagSet(action, flag.ExitOnError)
	dir := f.String("state", config.State("agent"), "agent state directory (Linux IPC)")
	jsonOutput := f.Bool("json", false, "emit JSON")
	req := ipc.Request{Action: action}
	var secretFile *string
	switch action {
	case "up":
		host, _ := os.Hostname()
		if !api.Label(host) {
			host = "node"
		}
		f.StringVar(&req.Server, "server", config.Env("SERVER", ""), "HTTPS controller origin")
		f.StringVar(&req.Name, "name", config.Env("NAME", host), "device display name")
		f.StringVar(&req.Endpoint, "endpoint", config.Env("ENDPOINT", ""), "advertised numeric IP:port")
		secretFile = f.String("key-file", "", "owner-only enrollment key file")
	case "dashboard", "resolve", "down", "status", "peers", "ip", "ping", "doctor", "netcheck", "routes", "logout", "version", "relay status":
	default:
		return errors.New("unknown client command; see veyrnet help")
	}
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	f.Visit(func(option *flag.Flag) {
		if option.Name == "endpoint" {
			req.SetEndpoint = true
		}
	})
	if action == "ping" || action == "resolve" {
		if f.NArg() != 1 {
			return fmt.Errorf("usage: veyrnet %s [--json] <peer>", action)
		}
		req.Peer = f.Arg(0)
	} else if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if action == "dashboard" {
		if *jsonOutput {
			return errors.New("dashboard is interactive, omit --json")
		}
		return dashboard(*dir)
	}
	if action == "version" {
		if *jsonOutput {
			fmt.Printf("{\"version\":%q}\n", api.Version)
		} else {
			fmt.Println("VeyrNet " + api.Version)
		}
		return nil
	}
	if secretFile != nil && *secretFile != "" {
		data, e := config.SecretFile(*secretFile)
		if e != nil {
			return e
		}
		req.Token = strings.TrimSpace(string(data))
		if !api.ValidSecret(req.Token) {
			return errors.New("invalid enrollment key file")
		}
	}
	out, e := ipc.Call(context.Background(), *dir, req)
	if e != nil {
		return e
	}
	if action == "up" && out.Error == "enrollment key required" && req.Token == "" {
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			return errors.New("use --key-file when a terminal is unavailable")
		}
		fmt.Fprint(os.Stderr, "Enrollment key: ")
		b, e := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if e != nil {
			return e
		}
		req.Token = strings.TrimSpace(string(b))
		out, e = ipc.Call(context.Background(), *dir, req)
		if e != nil {
			return e
		}
	}
	if *jsonOutput {
		if out.Error != "" {
			_ = json.NewEncoder(os.Stdout).Encode(out)
			os.Exit(1)
		}
		fmt.Println(string(out.Data))
		return nil
	}
	if out.Error != "" {
		return errors.New(out.Error)
	}
	switch action {
	case "doctor", "netcheck":
		var data map[string]any
		if e = json.Unmarshal(out.Data, &data); e != nil {
			return e
		}
		for _, k := range []string{"platform", "privileged", "permission_check", "dns", "https", "udp_port", "routing", "connectivity_hint", "probed_peers"} {
			if v, ok := data[k]; ok {
				fmt.Printf("%-20s %v\n", k, v)
			}
		}
		if net, ok := data["network"].(map[string]any); ok {
			for _, k := range []string{"wireguard", "interface", "worker"} {
				if v, ok := net[k]; ok {
					fmt.Printf("%-20s %v\n", k, v)
				}
			}
		}
		raw, _ := json.Marshal(data["status"])
		var s agent.Status
		if e = json.Unmarshal(raw, &s); e != nil {
			return e
		}
		showStatus(s, false)
	case "routes":
		var data struct {
			Interface  string   `json:"interface"`
			Configured []string `json:"configured_routes"`
		}
		if e := json.Unmarshal(out.Data, &data); e != nil {
			return e
		}
		for _, prefix := range data.Configured {
			fmt.Printf("%s\t%s\n", prefix, data.Interface)
		}
	case "resolve":
		var peer api.Device
		if e = json.Unmarshal(out.Data, &peer); e != nil {
			return e
		}
		fmt.Println(peer.IP)
	case "ping":
		var m map[string]any
		if e = json.Unmarshal(out.Data, &m); e != nil {
			return e
		}
		fmt.Printf("ICMP reply from %s\n", m["ip"])
	default:
		var s agent.Status
		if e = json.Unmarshal(out.Data, &s); e != nil {
			return e
		}
		if action == "relay status" {
			fmt.Println(s.Relay)
		} else if action == "ip" {
			if s.IP == "" {
				return errors.New("no active mesh IP")
			}
			fmt.Println(s.IP)
		} else {
			showStatus(s, action == "peers")
		}
	}
	return nil
}
func showStatus(s agent.Status, peersOnly bool) {
	if !peersOnly {
		value := func(v string) string {
			if v == "" {
				return "—"
			}
			return v
		}
		fmt.Printf("VeyrNet %s\n\nController: %s\nAuthentication: %s\nNode: %s\nMesh IP: %s\nInterface: %s\n", api.Version, s.Controller, s.Authentication, value(s.Node), value(s.IP), value(s.Interface))
		if s.Issue != "" {
			fmt.Println("Issue:", s.Issue)
		}
		fmt.Println()
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PEER\tIP\tPATH\tICE RTT\tAUTHORIZATION\tHEARTBEAT\tHANDSHAKE\tREACHABILITY\tRX / TX")
	ago := func(v int64) string {
		if v <= 0 {
			return "never"
		}
		return time.Since(time.Unix(v, 0)).Round(time.Second).String() + " ago"
	}
	for _, p := range s.Peers {
		latency := "-"
		if p.LatencyMS > 0 {
			latency = fmt.Sprintf("%.1fms", p.LatencyMS)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\tallowed\t%s\t%s\t%s\t%d / %d\n", p.Name, p.IP, p.Path, latency, ago(p.Heartbeat), ago(p.Handshake), p.Reachability, p.Received, p.Sent)
	}
	_ = w.Flush()
}
