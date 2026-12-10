package policy

import (
	"strings"
	"testing"
)

func TestImmutableBidirectionalGroups(t *testing.T) {
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	p := Policy{Groups: map[string][]string{"a": {a}, "b": {b}, "c": {c}}, Rules: []Rule{{Action: "allow", Source: "a", Destination: "b"}}}
	m, e := p.Compile()
	if e != nil || !m[a][b] || !m[b][a] || m[a][c] || m[a][a] {
		t.Fatal(m, e)
	}
	p.Groups["a"] = []string{"workstation"}
	if _, e = p.Compile(); e == nil {
		t.Fatal("accepted mutable name")
	}
	p.Groups["a"] = []string{a}
	p.Rules[0].Destination = "unknown"
	if _, e = p.Compile(); e == nil {
		t.Fatal("accepted unknown group")
	}
}
