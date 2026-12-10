package policy

import (
	"errors"
	"github.com/usensoz/veyrnet/internal/api"
)

type Rule struct {
	Action      string `json:"action"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}
type Policy struct {
	Groups map[string][]string `json:"groups"`
	Rules  []Rule              `json:"rules"`
}

func (p Policy) Compile() (map[string]map[string]bool, error) {
	return p.compile("")
}

func (p Policy) Peers(subject string) (map[string]bool, error) {
	if !api.ID(subject) {
		return nil, api.ErrInput
	}
	compiled, err := p.compile(subject)
	return compiled[subject], err
}

func (p Policy) compile(subject string) (map[string]map[string]bool, error) {
	groups := make(map[string]map[string]bool)
	if len(p.Groups) > 256 || len(p.Rules) > 1024 {
		return nil, errors.New("policy exceeds group or rule limit")
	}
	for name, ids := range p.Groups {
		if !api.Label(name) {
			return nil, errors.New("invalid group name")
		}
		members := make(map[string]bool)
		for _, id := range ids {
			if !api.ID(id) || members[id] {
				return nil, errors.New("group members must be unique immutable device IDs")
			}
			members[id] = true
		}
		groups[name] = members
	}
	result := make(map[string]map[string]bool)
	allow := func(from, to string) {
		if from != to {
			if result[from] == nil {
				result[from] = make(map[string]bool)
			}
			result[from][to] = true
		}
	}
	pairs := 0
	for _, r := range p.Rules {
		a, b := groups[r.Source], groups[r.Destination]
		if r.Action != "allow" || a == nil || b == nil {
			return nil, errors.New("expected an allow rule referencing existing groups")
		}
		if len(a) > 0 && len(b) > (1000000-pairs)/len(a) {
			return nil, errors.New("policy exceeds rule expansion limit")
		}
		pairs += len(a) * len(b)
		if subject != "" {
			if a[subject] {
				for peer := range b {
					allow(subject, peer)
				}
			}
			if b[subject] {
				for peer := range a {
					allow(subject, peer)
				}
			}
			continue
		}
		for x := range a {
			for y := range b {
				allow(x, y)
				allow(y, x)
			}
		}
	}
	return result, nil
}
