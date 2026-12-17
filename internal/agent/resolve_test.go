package agent

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/ipc"
)

func TestResolveAuthorization(t *testing.T) {
	a := &Agent{deadline: time.Now().Add(time.Minute)}
	a.s.Enabled = true
	p := api.Device{ID: "a", Name: "nas", IP: "10.1.1.2", PublicKey: "private-metadata"}
	a.n.Peers = []api.Device{p}
	resolve := func(target string, allowed bool) {
		t.Helper()
		v, err := a.Handle(t.Context(), ipc.Request{Action: "resolve", Peer: target})
		if (err == nil) != allowed {
			t.Fatalf("resolve %q: %v, %v", target, v, err)
		}
		if allowed {
			raw, _ := json.Marshal(v)
			if string(raw) != `{"id":"a","ip":"10.1.1.2","name":"nas"}` {
				t.Fatal(string(raw))
			}
		}
	}
	resolve("nas", true)
	resolve(p.ID, true)
	resolve(p.IP, true)
	resolve("missing", false)
	a.n.Peers = append(a.n.Peers, api.Device{ID: "b", Name: "nas"})
	resolve("nas", false)
	resolve(p.ID, true)
	a.s.Enabled = false
	resolve(p.ID, false)
	a.s.Enabled = true
	a.deadline = time.Now().Add(-time.Second)
	resolve(p.ID, false)
}

func TestRetainProbes(t *testing.T) {
	a := &Agent{probes: make(map[string]probeResult)}
	for _, id := range []string{"keep", "removed", "expired", "moved", "rotated"} {
		a.n.Peers = append(a.n.Peers, api.Device{ID: id})
		a.probes[id] = probeResult{At: time.Now()}
	}
	a.probes["expired"] = probeResult{At: time.Now().Add(-time.Minute)}
	a.retainProbes([]api.Device{{ID: "keep"}, {ID: "expired"}, {ID: "moved", IP: "10.0.1.1"}, {ID: "rotated", PublicKey: "new"}})
	if len(a.probes) != 1 || a.probes["keep"].At.IsZero() {
		t.Fatal(a.probes)
	}
}
