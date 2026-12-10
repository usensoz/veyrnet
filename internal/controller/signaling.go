package controller

import (
	"sync"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

type signaling struct {
	mu    sync.Mutex
	nodes map[string]signalEntry
	sweep time.Time
}

type signalEntry struct {
	offers  []api.ICEOffer
	expires time.Time
}

func (s *signaling) exchange(network api.Network, offers []api.ICEOffer, now time.Time) []api.ICEOffer {
	allowed := make(map[string]bool, len(network.Peers))
	for _, peer := range network.Peers {
		allowed[peer.ID] = true
	}
	var accepted []api.ICEOffer
	for _, offer := range offers {
		if allowed[offer.Peer] {
			accepted = append(accepted, offer)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.sweep) {
		for id, entry := range s.nodes {
			if !now.Before(entry.expires) {
				delete(s.nodes, id)
			}
		}
		s.sweep = now.Add(5 * time.Second)
	}
	id := network.Self.ID
	_, exists := s.nodes[id]
	if len(accepted) == 0 {
		delete(s.nodes, id)
	} else if exists || len(s.nodes) < 256 {
		s.nodes[id] = signalEntry{offers: accepted, expires: now.Add(15 * time.Second)}
	}
	var incoming []api.ICEOffer
	for _, peer := range network.Peers {
		if len(incoming) == api.MaxICEPeers {
			break
		}
		entry := s.nodes[peer.ID]
		if !now.Before(entry.expires) {
			continue
		}
		for _, offer := range entry.offers {
			if offer.Peer == id {
				offer.Peer = peer.ID
				incoming = append(incoming, offer)
				break
			}
		}
	}
	return incoming
}
