package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/ipam"
)

const Name = "veyrnet0"

type Settings struct {
	IP        string
	CIDR      string
	Private   string
	Port      int
	Keepalive int
	MTU       int
	Peers     []api.Device
}
type Stats struct {
	Handshake int64  `json:"handshake,omitempty"`
	Received  uint64 `json:"received_bytes"`
	Sent      uint64 `json:"sent_bytes"`
}
type Backend interface {
	Apply(context.Context, Settings) error
	Down(context.Context) error
	Stats(context.Context) (map[string]Stats, error)
	Check(context.Context) map[string]string
}

func Validate(n api.Network, id api.Identity, pub string) error {
	p, e := ipam.Pool(n.CIDR)
	if e != nil || n.Self.ID != id.ID || !api.ID(id.ID) || n.Self.PublicKey != pub || n.Self.Revoked || n.LeaseSeconds < 1 || n.LeaseSeconds > api.MaxLease {
		return errors.New("invalid controller network identity or authorization")
	}
	ips, ids, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, d := range append([]api.Device{n.Self}, n.Peers...) {
		a, e := netip.ParseAddr(d.IP)
		if e != nil || !ipam.Usable(p, a) || !api.ID(d.ID) || !api.Label(d.Name) || !api.ValidKey(d.PublicKey) ||
			!api.Endpoint(d.Endpoint) || d.Revoked || ips[d.IP] || ids[d.ID] || keys[d.PublicKey] {
			return errors.New("invalid or duplicate controller peer configuration")
		}
		ips[d.IP], ids[d.ID], keys[d.PublicKey] = true, true, true
	}
	for _, d := range append([]api.Device{n.Self}, n.Peers...) {
		if d.Endpoint != "" && p.Contains(netip.MustParseAddrPort(d.Endpoint).Addr()) {
			return errors.New("peer endpoint overlaps mesh network")
		}
	}
	return nil
}
func render(c Settings, addresses bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", c.Private, c.Port)
	if addresses {
		fmt.Fprintf(&b, "Address = %s/32\n", c.IP)
		if c.MTU > 0 {
			fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
		}
	}
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.PublicKey, p.IP)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\nPersistentKeepalive = %d\n", p.Endpoint, c.Keepalive)
		}
	}
	return b.String()
}
func run(ctx context.Context, path, input string, args ...string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("required networking executable is missing")
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	data, e := cmd.Output()
	if e != nil {
		return nil, fmt.Errorf("%s operation %s failed: %w", filepath.Base(path), args[0], e)
	}
	return data, nil
}
func stats(ctx context.Context, wg string) (map[string]Stats, error) {
	// Read individual properties so private keys are never emitted by wg.
	hs, e := run(ctx, wg, "", "show", Name, "latest-handshakes")
	if e != nil {
		return nil, e
	}
	tr, e := run(ctx, wg, "", "show", Name, "transfer")
	if e != nil {
		return nil, e
	}
	out := make(map[string]Stats)
	for _, line := range strings.Split(string(hs), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			t, _ := strconv.ParseInt(f[1], 10, 64)
			out[f[0]] = Stats{Handshake: t}
		}
	}
	for _, line := range strings.Split(string(tr), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			s := out[f[0]]
			s.Received, _ = strconv.ParseUint(f[1], 10, 64)
			s.Sent, _ = strconv.ParseUint(f[2], 10, 64)
			out[f[0]] = s
		}
	}
	return out, nil
}
func portCheck(port int) error {
	l, e := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if e != nil {
		return errors.New("UDP listen port is unavailable; check for another process using the configured port")
	}
	return l.Close()
}
func executable(paths ...string) string {
	for _, p := range paths {
		if fi, e := os.Stat(p); e == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}
func CheckPort(port int) string {
	if e := portCheck(port); e != nil {
		return e.Error()
	}
	return "available"
}
