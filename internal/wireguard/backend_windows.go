package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type native struct {
	wireguard, wg, path string
	previous            Settings
}

func New(dir, owner string) Backend {
	base := filepath.Join(os.Getenv("ProgramFiles"), "WireGuard")
	return &native{
		wireguard: executable(filepath.Join(base, "wireguard.exe")),
		wg:        executable(filepath.Join(base, "wg.exe")),
		path:      filepath.Join(dir, owner, Name+".conf"),
	}
}
func (b *native) Check(ctx context.Context) map[string]string {
	out := map[string]string{"wireguard": "official WireGuard tools found; tunnel service is tested on activation"}
	if b.wireguard == "" || b.wg == "" {
		out["wireguard"] = "install official WireGuard for Windows in Program Files"
	}
	if i, e := net.InterfaceByName(Name); e == nil {
		out["interface"] = i.Flags.String()
	} else {
		out["interface"] = "absent"
	}
	return out
}

const serviceName = "WireGuardTunnel$" + Name

func (b *native) own(s *mgr.Service) error {
	c, e := s.Config()
	if e != nil {
		return e
	}
	args, e := windows.DecomposeCommandLine(c.BinaryPathName)
	if e != nil || len(args) != 3 || !strings.EqualFold(args[0], b.wireguard) || args[1] != "/tunnelservice" || !strings.EqualFold(args[2], b.path) {
		return errors.New("existing WireGuard tunnel service does not belong to this Veyrnet state directory")
	}
	return nil
}
func wait(ctx context.Context, s *mgr.Service, target svc.State) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		v, e := s.Query()
		if e != nil {
			return e
		}
		if v.State == target {
			return nil
		}
		if target == svc.Running && v.State == svc.Stopped {
			return errors.New("WireGuard service stopped during activation")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
func (b *native) Down(ctx context.Context) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(serviceName)
	if e == nil {
		defer s.Close()
		if e = b.own(s); e != nil {
			return e
		}
		if _, e = s.Control(svc.Stop); e != nil && !errors.Is(e, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return e
		}
		if e = wait(ctx, s, svc.Stopped); e != nil {
			return e
		}
		if e = s.Delete(); e != nil && !errors.Is(e, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return e
		}
	} else if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return e
	}
	if e = os.Remove(b.path); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	b.previous = Settings{}
	return nil
}
func (b *native) Apply(ctx context.Context, c Settings) error {
	if b.wireguard == "" || b.wg == "" {
		return errors.New("official WireGuard installation is missing")
	}
	if e := checkRoutes(ctx, c.CIDR); e != nil {
		return e
	}
	peers := make([]api.Device, len(c.Peers))
	for i, p := range c.Peers {
		peers[i] = api.Device{ID: p.ID, IP: p.IP, Endpoint: p.Endpoint, PublicKey: p.PublicKey}
	}
	c.Peers = peers
	if i, e := net.InterfaceByName(Name); e == nil && i.Flags&net.FlagUp != 0 && reflect.DeepEqual(b.previous, c) {
		return nil
	}
	if e := b.Down(ctx); e != nil {
		return e
	}
	if _, e := net.InterfaceByName(Name); e == nil {
		return errors.New("interface name conflicts with an existing adapter")
	}
	if e := portCheck(c.Port); e != nil {
		return e
	}
	if e := config.PrivateDir(filepath.Dir(b.path)); e != nil {
		return e
	}
	if e := config.Atomic(b.path, []byte(render(c, true))); e != nil {
		return e
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(serviceName)
	if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, e = m.CreateService(serviceName, b.wireguard, mgr.Config{StartType: mgr.StartManual, Dependencies: []string{"Nsi", "TcpIp"}, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}, "/tunnelservice", b.path)
	}
	if e != nil {
		return e
	}
	defer s.Close()
	if e = b.own(s); e != nil {
		return e
	}
	if e = s.Start(); e != nil {
		return e
	}
	if e = wait(ctx, s, svc.Running); e != nil {
		return e
	}
	b.previous = c
	return nil
}
func (b *native) Stats(ctx context.Context) (map[string]Stats, error) { return stats(ctx, b.wg) }
func checkRoutes(ctx context.Context, cidr string) error {
	pool := netip.MustParsePrefix(cidr)
	// route.exe is a fixed system executable. Parse its IPv4 route table, ignoring
	// defaults and routes sourced from the current Veyrnet interface.
	root, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	own := map[string]bool{}
	if i, e := net.InterfaceByName(Name); e == nil {
		if addrs, e := i.Addrs(); e == nil {
			for _, a := range addrs {
				own[strings.Split(a.String(), "/")[0]] = true
			}
		}
	}
	data, e := run(ctx, filepath.Join(root, "route.exe"), "", "print", "-4")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || own[f[len(f)-2]] {
			continue
		}
		dst, e := netip.ParseAddr(f[0])
		if e != nil || !dst.Is4() {
			continue
		}
		mask, e := netip.ParseAddr(f[1])
		if e != nil || !mask.Is4() {
			continue
		}
		b := mask.As4()
		ones, bits := net.IPMask(b[:]).Size()
		if bits == 32 && ones > 0 && pool.Overlaps(netip.PrefixFrom(dst, ones).Masked()) {
			return fmt.Errorf("mesh network overlaps existing route %s/%d", dst, ones)
		}
	}
	return nil
}
