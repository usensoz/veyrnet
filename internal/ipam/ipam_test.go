package ipam

import (
	"net/netip"
	"testing"
)

func TestPool(t *testing.T) {
	for _, v := range []string{"0.0.0.0/0", "10.77.0.1/24", "fe80::/64", "192.0.2.0/24", "10.77.0.0/31"} {
		if _, e := Pool(v); e == nil {
			t.Errorf("accepted %s", v)
		}
	}
	p, e := Pool("10.77.0.0/30")
	if e != nil {
		t.Fatal(e)
	}
	if Size(p) != 4 || At(p, 2).String() != "10.77.0.2" {
		t.Fatal(p)
	}
	for _, a := range []string{"10.77.0.0", "10.77.0.3", "10.77.0.4", "::1"} {
		if Usable(p, netip.MustParseAddr(a)) {
			t.Errorf("accepted %s", a)
		}
	}
	if !Usable(p, At(p, 1)) || !Usable(p, At(p, 2)) {
		t.Fatal("usable addresses rejected")
	}
}
