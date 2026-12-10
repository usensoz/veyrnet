package relay

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/usensoz/veyrnet/internal/api"
)

func ParseSTUN(value string) (*stun.URI, error) {
	if value == "" {
		return nil, nil
	}
	uri, err := stun.ParseURI(value)
	if err != nil || uri.Scheme != stun.SchemeTypeSTUN || uri.Proto != stun.ProtoTypeUDP {
		return nil, errors.New("STUN endpoint must be a stun:HOST:PORT URI")
	}
	return uri, nil
}

type icePath struct {
	mu     sync.Mutex
	agent  *ice.Agent
	conn   *ice.Conn
	cancel context.CancelFunc
	done   chan struct{}
	remote chan api.ICEOffer
	kind   string
	mesh   netip.Prefix
}

func newICE(parent context.Context, socket *net.UDPConn, stunServer *stun.URI, local, peer string, mesh netip.Prefix) *icePath {
	ctx, cancel := context.WithCancel(parent)
	p := &icePath{cancel: cancel, done: make(chan struct{}), remote: make(chan api.ICEOffer, 1), mesh: mesh}
	go func() {
		defer close(p.done)
		var credentials [42]byte
		if _, err := crand.Read(credentials[:]); err != nil {
			return
		}
		ufrag := base64.RawStdEncoding.EncodeToString(credentials[:12])
		password := base64.RawStdEncoding.EncodeToString(credentials[12:])
		delay := time.Second
		for ctx.Err() == nil {
			if p.connect(ctx, socket, stunServer, local, peer, mesh, ufrag, password) {
				delay = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay + time.Duration(rand.Int64N(int64(delay)/2))):
			}
			delay = min(delay*2, 8*time.Second)
		}
	}()
	return p
}

func (p *icePath) offer(peer string) api.ICEOffer {
	p.mu.Lock()
	a := p.agent
	p.mu.Unlock()
	if a == nil {
		return api.ICEOffer{}
	}
	ufrag, password, err := a.GetLocalUserCredentials()
	if err != nil {
		return api.ICEOffer{}
	}
	candidates, err := a.GetLocalCandidates()
	if err != nil {
		return api.ICEOffer{}
	}
	// Preserve reflexive candidates when several local adapters are available.
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Type() != candidates[j].Type() {
			return candidates[i].Type() == ice.CandidateTypeServerReflexive
		}
		return candidates[i].Priority() > candidates[j].Priority()
	})
	out := api.ICEOffer{Peer: peer, Ufrag: ufrag, Password: password}
	for _, candidate := range candidates {
		if len(out.Candidates) == api.MaxICECandidates {
			break
		}
		if ip, err := netip.ParseAddr(candidate.Address()); err == nil && ip.IsGlobalUnicast() && !p.mesh.Contains(ip.Unmap()) {
			out.Candidates = append(out.Candidates, candidate.Marshal())
		}
	}
	return out
}

func (p *icePath) update(offer api.ICEOffer) {
	select {
	case <-p.remote:
	default:
	}
	p.remote <- offer
}

func (p *icePath) selected() (*ice.Conn, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn, p.kind
}

func (p *icePath) latency() float64 {
	p.mu.Lock()
	a := p.agent
	p.mu.Unlock()
	if a != nil {
		if stats, ok := a.GetSelectedCandidatePairStats(); ok && stats.ResponsesReceived > 0 {
			return stats.CurrentRoundTripTime * 1000
		}
	}
	return 0
}

func (p *icePath) connect(ctx context.Context, socket *net.UDPConn, stunServer *stun.URI, local, peer string, mesh netip.Prefix, ufrag, password string) bool {
	types := []ice.CandidateType{ice.CandidateTypeHost}
	networks := []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}
	logger := &logging.DefaultLoggerFactory{Writer: os.Stderr, DefaultLogLevel: logging.LogLevelError}
	var options []ice.AgentOption
	if stunServer != nil {
		types = append(types, ice.CandidateTypeServerReflexive)
		// STUN, host connectivity checks and WireGuard payloads must share the same bound port.
		transport, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			return false
		}
		defer transport.Close()
		mux := ice.NewUniversalUDPMuxDefault(ice.UniversalUDPMuxParams{UDPConn: transport, Logger: logger.NewLogger("ice")})
		defer mux.Close()
		options = append(options, ice.WithUrls([]*stun.URI{stunServer}), ice.WithUDPMux(mux), ice.WithUDPMuxSrflx(mux))
	}
	options = append(options,
		ice.WithCandidateTypes(types), ice.WithLoggerFactory(logger),
		ice.WithLocalCredentials(ufrag, password),
		ice.WithNetworkTypes(networks),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
		ice.WithContinualGatheringPolicy(ice.GatherContinually),
		ice.WithInterfaceFilter(func(name string) bool { return name != "veyrnet0" }),
		ice.WithIPFilter(func(ip net.IP) bool {
			addr, ok := netip.AddrFromSlice(ip)
			return ok && addr.Unmap().IsGlobalUnicast() && !mesh.Contains(addr.Unmap())
		}),
		ice.WithKeepaliveInterval(2*time.Second), ice.WithDisconnectedTimeout(6*time.Second),
		ice.WithFailedTimeout(8*time.Second),
	)
	a, err := ice.NewAgentWithOptions(options...)
	if err != nil {
		return false
	}
	defer a.Close()
	if a.OnCandidate(func(ice.Candidate) {}) != nil || a.GatherCandidates() != nil {
		return false
	}
	p.mu.Lock()
	p.agent = a
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.agent, p.conn, p.kind = nil, nil, ""
		p.mu.Unlock()
	}()
	failed := make(chan struct{}, 1)
	if a.OnConnectionStateChange(func(state ice.ConnectionState) {
		if state == ice.ConnectionStateFailed {
			select {
			case failed <- struct{}{}:
			default:
			}
		}
		if state == ice.ConnectionStateDisconnected {
			p.mu.Lock()
			p.kind = ""
			p.mu.Unlock()
		}
		if state == ice.ConnectionStateConnected {
			p.setKind(a)
		}
	}) != nil {
		return false
	}
	var remote api.ICEOffer
	select {
	case <-ctx.Done():
		return false
	case remote = <-p.remote:
	}
	seen := make(map[string]bool)
	add := func(offer api.ICEOffer) {
		for _, value := range offer.Candidates {
			if len(seen) >= 32 || seen[value] {
				continue
			}
			if candidate := allowedCandidate(value, mesh); candidate != nil {
				_ = a.AddRemoteCandidate(candidate)
				seen[value] = true
			}
		}
	}
	add(remote)
	dialCtx, release := context.WithTimeout(ctx, 18*time.Second)
	defer release()
	type result struct {
		conn *ice.Conn
		err  error
	}
	dialed := make(chan result, 1)
	go func() {
		var connection *ice.Conn
		var err error
		if local < peer {
			connection, err = a.Dial(dialCtx, remote.Ufrag, remote.Password)
		} else {
			connection, err = a.Accept(dialCtx, remote.Ufrag, remote.Password)
		}
		dialed <- result{connection, err}
	}()
	var conn *ice.Conn
	for conn == nil {
		select {
		case <-ctx.Done():
			return false
		case r := <-dialed:
			if r.err != nil {
				return false
			}
			conn = r.conn
		case offer := <-p.remote:
			if offer.Ufrag == remote.Ufrag && offer.Password == remote.Password {
				add(offer)
			}
		}
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		var payload [MaxDatagram + 1]byte
		for {
			n, err := conn.Read(payload[:])
			if err != nil {
				return
			}
			if n > 0 && n <= MaxDatagram {
				_ = socket.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
				_, _ = socket.Write(payload[:n])
			}
		}
	}()
	defer func() { _ = a.Close(); <-readDone }()
	p.mu.Lock()
	p.conn = conn
	p.mu.Unlock()
	p.setKind(a)
	_ = a.OnSelectedCandidatePairChange(func(_, _ ice.Candidate) { p.setKind(a) })
	for {
		select {
		case <-ctx.Done():
			return true
		case <-failed:
			return true
		case <-readDone:
			return true
		case offer := <-p.remote:
			if offer.Ufrag == remote.Ufrag && offer.Password == remote.Password {
				add(offer)
			}
		}
	}
}

func (p *icePath) setKind(a *ice.Agent) {
	pair, err := a.GetSelectedCandidatePair()
	if err != nil || pair == nil {
		return
	}
	kind := "direct"
	if pair.Local.Type() != ice.CandidateTypeHost || pair.Remote.Type() != ice.CandidateTypeHost {
		kind = "nat-direct"
	}
	p.mu.Lock()
	if p.agent == a {
		p.kind = kind
	}
	p.mu.Unlock()
}

func allowedCandidate(value string, mesh netip.Prefix) ice.Candidate {
	candidate, err := ice.UnmarshalCandidate(value)
	if err != nil || !candidate.NetworkType().IsUDP() || candidate.Port() < 1024 || candidate.Port() > 65535 ||
		(candidate.Type() != ice.CandidateTypeHost && candidate.Type() != ice.CandidateTypeServerReflexive) {
		return nil
	}
	ip, err := netip.ParseAddr(candidate.Address())
	if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || mesh.Contains(ip) {
		return nil
	}
	if ip.IsPrivate() {
		// Private host candidates must correspond to a directly connected subnet.
		addresses, _ := net.InterfaceAddrs()
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Contains(ip) {
				return candidate
			}
		}
		return nil
	}
	return candidate
}
