package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/usensoz/veyrnet/internal/api"
)

type native struct {
	ip, wg, owner string
	previous      Settings
}

func New(_ string, owner string) Backend {
	return &native{
		ip:    executable("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"),
		wg:    executable("/usr/bin/wg", "/usr/sbin/wg", "/bin/wg"),
		owner: "veyrnet:" + owner,
	}
}
func (b *native) Check(ctx context.Context) map[string]string {
	r := map[string]string{"wireguard": "iproute2 and wireguard-tools found; kernel support is tested on activation"}
	if b.ip == "" || b.wg == "" {
		r["wireguard"] = "install iproute2 and wireguard-tools"
	}
	if _, e := os.Stat("/sys/module/wireguard"); e == nil && b.wg != "" && b.ip != "" {
		r["wireguard"] = "WireGuard kernel module and tools found"
	}
	if i, e := net.InterfaceByName(Name); e == nil {
		r["interface"] = i.Flags.String()
	} else {
		r["interface"] = "absent"
	}
	return r
}
func (b *native) link(ctx context.Context) (bool, error) {
	interfaces, e := net.Interfaces()
	if e != nil {
		return false, e
	}
	var found bool
	for _, i := range interfaces {
		if i.Name == Name {
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	data, e := run(ctx, b.ip, "", "-j", "-d", "link", "show", "dev", Name)
	if e != nil {
		return false, e
	}
	var l []struct {
		Alias string `json:"ifalias"`
		Info  struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal(data, &l) != nil || len(l) != 1 || l[0].Alias != b.owner || l[0].Info.Kind != "wireguard" {
		return false, errors.New("veyrnet0 exists and is not owned by this Veyrnet state directory")
	}
	return true, nil
}
func (b *native) Down(ctx context.Context) error {
	exists, e := b.link(ctx)
	if e != nil {
		return e
	}
	if exists {
		if _, e = run(ctx, b.ip, "", "link", "delete", "dev", Name); e != nil {
			return e
		}
	}
	b.previous = Settings{}
	return nil
}
func peersConfig(p []api.Device) []api.Device {
	out := make([]api.Device, len(p))
	for i, peer := range p {
		out[i] = api.Device{ID: peer.ID, IP: peer.IP, PublicKey: peer.PublicKey, Endpoint: peer.Endpoint}
	}
	return out
}
func (b *native) routes(ctx context.Context, c Settings) (map[string]bool, error) {
	data, e := run(ctx, b.ip, "", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return nil, e
	}
	var routes []struct {
		Dst string `json:"dst"`
		Dev string `json:"dev"`
	}
	if e = json.Unmarshal(data, &routes); e != nil {
		return nil, e
	}
	pool := netip.MustParsePrefix(c.CIDR)
	owned := make(map[string]bool)
	for _, route := range routes {
		if route.Dst == "" || route.Dst == "default" {
			continue
		}
		dst := route.Dst
		if !strings.Contains(dst, "/") {
			dst += "/32"
		}
		p, e := netip.ParsePrefix(dst)
		if e != nil {
			return nil, errors.New("cannot verify existing IPv4 route")
		}
		if route.Dev == Name {
			if p.Bits() == 32 {
				owned[p.Addr().String()] = true
			}
			continue
		}
		if p.Bits() != 0 && pool.Overlaps(p) {
			return nil, fmt.Errorf("mesh network overlaps existing route %s", p)
		}
	}
	return owned, nil
}
func (b *native) Apply(ctx context.Context, c Settings) error {
	c.Peers = peersConfig(c.Peers)
	exists, e := b.link(ctx)
	if e != nil {
		return e
	}
	owned, e := b.routes(ctx, c)
	if e != nil {
		return e
	}
	if exists && (b.previous.IP != c.IP || b.previous.Port != c.Port || b.previous.MTU != c.MTU || !owned[c.IP]) {
		if e = b.Down(ctx); e != nil {
			return e
		}
		exists = false
		clear(owned)
	}
	if !exists {
		if e = portCheck(c.Port); e != nil {
			return e
		}
		if _, e = run(ctx, b.ip, "", "link", "add", "dev", Name, "type", "wireguard"); e != nil {
			return fmt.Errorf("cannot create WireGuard interface; check root/CAP_NET_ADMIN and kernel WireGuard support: %w", e)
		}
		if _, e = run(ctx, b.ip, "", "link", "set", "dev", Name, "alias", b.owner); e != nil {
			cleanup, cancel := cleanupContext()
			defer cancel()
			_, removeErr := run(cleanup, b.ip, "", "link", "delete", "dev", Name)
			return errors.Join(e, removeErr)
		}
		if _, e = run(ctx, b.ip, "", "address", "add", c.IP+"/32", "dev", Name); e != nil {
			return e
		}
		if c.MTU > 0 {
			if _, e = run(ctx, b.ip, "", "link", "set", "dev", Name, "mtu", strconv.Itoa(c.MTU)); e != nil {
				return e
			}
		}
	}
	// Drop old WireGuard authorization before installing new routes.
	if !exists || !reflect.DeepEqual(b.previous, c) {
		if _, e = run(ctx, b.wg, render(c, false), "syncconf", Name, "/dev/stdin"); e != nil {
			return e
		}
	}
	if !exists {
		if _, e = run(ctx, b.ip, "", "link", "set", "dev", Name, "up"); e != nil {
			return e
		}
	}
	current, previous := map[string]bool{}, map[string]bool{}
	for _, p := range c.Peers {
		current[p.IP] = true
	}
	for _, p := range b.previous.Peers {
		previous[p.IP] = true
	}
	for ip := range previous {
		if !current[ip] && owned[ip] {
			if _, e = run(ctx, b.ip, "", "route", "delete", ip+"/32", "dev", Name); e != nil {
				return e
			}
		}
	}
	for ip := range current {
		if !owned[ip] {
			if _, e = run(ctx, b.ip, "", "route", "add", ip+"/32", "dev", Name); e != nil {
				return e
			}
		}
	}
	b.previous = c
	return nil
}
func (b *native) Stats(ctx context.Context) (map[string]Stats, error) { return stats(ctx, b.wg) }
