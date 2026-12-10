package ipam

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

func Pool(s string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 || p.Bits() > 30 {
		return netip.Prefix{}, errors.New("expected a canonical RFC1918 IPv4 prefix between /8 and /30")
	}
	for _, v := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		parent := netip.MustParsePrefix(v)
		if p.Bits() >= parent.Bits() && parent.Contains(p.Addr()) {
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("prefix must be within RFC1918")
}
func Usable(p netip.Prefix, ip netip.Addr) bool {
	return ip.Is4() && p.Contains(ip) && ip != p.Addr() && p.Contains(ip.Next())
}
func At(p netip.Prefix, offset uint32) netip.Addr {
	b := p.Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])+offset)
	return netip.AddrFrom4(b)
}
func Size(p netip.Prefix) uint32 { return 1 << uint(32-p.Bits()) }
