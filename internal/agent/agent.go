package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/ipc"
	"github.com/usensoz/veyrnet/internal/relay"
	"github.com/usensoz/veyrnet/internal/wireguard"
)

type Tunnel interface {
	Apply(wireguard.Settings, time.Time) error
	Down() error
	Stats() (map[string]wireguard.Stats, error)
	Check() map[string]string
}
type state struct {
	Server   string
	Name     string
	Endpoint string
	Private  string
	Public   string
	Identity api.Identity
	Enabled  bool
}
type Agent struct {
	mu                      sync.Mutex
	path                    string
	client                  *http.Client
	tunnel                  Tunnel
	port, keepalive         int
	s                       state
	n                       api.Network
	deadline, timeNext      time.Time
	controller, auth, issue string
	probes                  map[string]probeResult
	relayProof              ed25519.PrivateKey
	relayTLS                *tls.Config
	relay                   *relay.Client
	legacyController        bool
	interval                time.Duration
	wake                    chan struct{}
	iceEnabled              bool
	stun                    *stun.URI
}
type probeResult struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
}
type Peer struct {
	api.Device
	wireguard.Stats
	Authorized   bool       `json:"authorized"`
	Reachability string     `json:"reachability"`
	ProbeAt      *time.Time `json:"probe_at,omitempty"`
	Path         string     `json:"path"`
	LatencyMS    float64    `json:"ice_rtt_ms,omitempty"`
}
type Status struct {
	Controller     string     `json:"controller"`
	Server         string     `json:"server,omitempty"`
	Authentication string     `json:"authentication"`
	Node           string     `json:"node,omitempty"`
	IP             string     `json:"ip,omitempty"`
	Interface      string     `json:"interface,omitempty"`
	Issue          string     `json:"issue,omitempty"`
	LeaseUntil     *time.Time `json:"lease_until,omitempty"`
	Peers          []Peer     `json:"peers"`
	Relay          string     `json:"relay"`
}

func New(dir string, c *http.Client, t Tunnel, port, keepalive int) (*Agent, error) {
	a := &Agent{path: filepath.Join(dir, "identity.json"), client: c, tunnel: t, port: port, keepalive: keepalive, controller: "unchecked", auth: "unenrolled", probes: make(map[string]probeResult), interval: 2 * time.Second, wake: make(chan struct{}, 1)}
	if _, e := os.Lstat(a.path); errors.Is(e, os.ErrNotExist) {
		return a, nil
	} else if e != nil {
		return nil, e
	}
	if e := config.CheckPrivate(a.path, false); e != nil {
		return nil, e
	}
	data, e := os.ReadFile(a.path)
	if e != nil {
		return nil, e
	}
	if e = api.Decode(bytes.NewReader(data), &a.s); e != nil {
		return nil, e
	}
	if _, e = serverURL(a.s.Server); e != nil {
		return nil, e
	}
	if !api.ValidSecret(a.s.Identity.Credential) || !api.ID(a.s.Identity.ID) || !api.ValidKey(a.s.Public) || !canonicalPrivate(a.s.Private, a.s.Public) || !api.Label(a.s.Name) || !api.Endpoint(a.s.Endpoint) {
		return nil, errors.New("invalid protected agent identity")
	}
	a.auth = "stored"
	return a, nil
}
func (a *Agent) persist(s state) error {
	data, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = config.Atomic(a.path, data); e != nil {
		return e
	}
	a.s = s
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}
func (a *Agent) drop() error {
	a.n = api.Network{}
	a.deadline = time.Time{}
	a.probes = make(map[string]probeResult)
	a.CloseRelay()
	return a.tunnel.Down()
}

func (a *Agent) EnableRelay(ice bool, stunServer string) error {
	transport, ok := a.client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		return errors.New("relay requires the agent TLS configuration")
	}
	_, proof, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	a.relayTLS, a.relayProof = transport.TLSClientConfig, proof
	a.iceEnabled = ice
	a.stun, err = relay.ParseSTUN(stunServer)
	return err
}

func (a *Agent) CloseRelay() {
	if a.relay != nil {
		a.relay.Close()
		a.relay = nil
	}
}
func (a *Agent) Run(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		var next <-chan time.Time
		a.mu.Lock()
		if a.s.Enabled {
			timer.Reset(max(time.Until(a.timeNext), 0))
			next = timer.C
		}
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
			timer.Stop()
		case <-next:
			a.mu.Lock()
			if a.s.Enabled && !time.Now().Before(a.timeNext) {
				previous := a.issue
				if e := a.sync(ctx); e != nil && previous != a.issue {
					slog.Warn("network reconciliation failed", "reason", e.Error())
				}
			}
			a.mu.Unlock()
		}
	}
}

func (a *Agent) SetInterval(interval time.Duration) { a.interval = interval }

func (a *Agent) sync(ctx context.Context) error {
	start := time.Now()
	a.timeNext = start.Add(a.interval)
	var n api.Network
	hb := api.Heartbeat{Endpoint: a.s.Endpoint}
	if !a.legacyController {
		hb.Platform, hb.Version = runtime.GOOS+"-"+runtime.GOARCH, api.Version
	}
	if a.relayProof != nil {
		hb.RelayKey = relay.EncodePublic(a.relayProof.Public().(ed25519.PublicKey))
		if a.relay != nil && a.iceEnabled {
			hb.ICE = a.relay.Offers()
		}
	}
	e := request(ctx, a.client, a.s.Server, "/v1/sync", a.s.Identity.Credential, hb, &n)
	if errors.Is(e, api.ErrInput) && hb.RelayKey == "" && !a.legacyController {
		e = request(ctx, a.client, a.s.Server, "/v1/sync", a.s.Identity.Credential, api.Heartbeat{Endpoint: hb.Endpoint}, &n)
		a.legacyController = e == nil
	}
	switch {
	case errors.Is(e, api.ErrDenied):
		a.controller, a.auth = "connected", "rejected"
		a.issue = "controller rejected device credentials"
		return errors.Join(api.ErrDenied, a.drop())
	case e != nil:
		a.controller = "unavailable"
		a.issue = "controller synchronization failed; check DNS, HTTPS and controller health"
		return errors.New(a.issue)
	}
	a.controller, a.auth = "connected", "authenticated"
	if e = wireguard.Validate(n, a.s.Identity, a.s.Public); e != nil {
		a.issue = e.Error()
		return errors.Join(e, a.drop())
	}
	deadline := start.Add(time.Duration(n.LeaseSeconds) * time.Second)
	if refresh := start.Add(time.Duration(n.LeaseSeconds) * time.Second / 2); refresh.Before(a.timeNext) {
		a.timeNext = refresh
	}
	if !time.Now().Before(deadline) {
		a.issue = "controller authorization expired during synchronization"
		return errors.Join(errors.New(a.issue), a.drop())
	}
	c := wireguard.Settings{IP: n.Self.IP, CIDR: n.CIDR, Private: a.s.Private, Port: a.port, Keepalive: a.keepalive, Peers: n.Peers}
	if a.relayProof != nil {
		if n.Relay == nil || !relay.Address(n.Relay.Address) || n.Relay.Ticket == "" || len(n.Peers) > relay.MaxPeers {
			e = errors.New("controller did not provide valid relay authorization")
		} else {
			if a.relay == nil || a.relay.Address != n.Relay.Address {
				a.CloseRelay()
				a.relay = relay.NewClient(n.Relay.Address, a.relayTLS, a.relayProof)
			}
			var ice *relay.ICEConfig
			if a.iceEnabled {
				ice = &relay.ICEConfig{STUN: a.stun, Mesh: netip.MustParsePrefix(n.CIDR), LocalID: n.Self.ID, Offers: n.ICE}
			}
			c.Peers, e = a.relay.Configure(n.Relay.Ticket, a.port, n.Peers, ice)
			c.MTU = 1280
		}
		if e != nil {
			a.issue = e.Error()
			return errors.Join(e, a.drop())
		}
	}
	if e = a.tunnel.Apply(c, deadline); e != nil {
		a.issue = e.Error()
		return errors.Join(e, a.drop())
	}
	if len(a.probes) > 0 {
		a.retainProbes(n.Peers)
	}
	a.n, a.deadline, a.issue = n, deadline, ""
	return nil
}
func (a *Agent) up(ctx context.Context, r ipc.Request) error {
	s := a.s
	if r.Server != "" {
		u, e := serverURL(r.Server)
		if e != nil {
			return e
		}
		if s.Server != "" && s.Server != u.String() {
			return errors.New("logout before changing controllers")
		}
		s.Server = u.String()
	}
	if s.Server == "" {
		return errors.New("provide --server https://HOST with an enrollment key")
	}
	if !api.Endpoint(r.Endpoint) {
		return api.ErrInput
	}
	if r.SetEndpoint || r.Endpoint != "" {
		s.Endpoint = r.Endpoint
	}
	if s.Identity.ID == "" {
		if r.Token == "" {
			return errors.New("enrollment key required")
		}
		if !api.ValidSecret(r.Token) || !api.Label(r.Name) {
			return api.ErrInput
		}
		var e error
		s.Private, s.Public, e = api.NewKey()
		if e != nil {
			return e
		}
		s.Name = r.Name
		e = request(ctx, a.client, s.Server, "/v1/enroll", "", api.Enrollment{Token: r.Token, Name: s.Name, PublicKey: s.Public, Endpoint: s.Endpoint}, &s.Identity)
		if e != nil {
			return errors.Join(errors.New("enrollment failed"), e)
		}
		if !api.ID(s.Identity.ID) || !api.ValidSecret(s.Identity.Credential) {
			return errors.New("invalid controller identity response")
		}
	}
	s.Enabled = true
	if e := a.persist(s); e != nil {
		return e
	}
	return a.sync(ctx)
}
func (a *Agent) status() Status {
	s := Status{Controller: a.controller, Server: a.s.Server, Authentication: a.auth, Node: a.s.Name, Issue: a.issue, Peers: []Peer{}, Relay: "disabled"}
	if a.relayProof != nil {
		s.Relay = "disconnected"
		if a.relay != nil && a.relay.Connected() && time.Now().Before(a.deadline) {
			s.Relay = "connected"
		}
	}
	if !a.s.Enabled {
		return s
	}
	if !time.Now().Before(a.deadline) {
		if !a.deadline.IsZero() {
			s.Issue = "controller authorization expired"
		}
		return s
	}
	t := a.deadline
	s.LeaseUntil = &t
	stats, e := a.tunnel.Stats()
	if e != nil {
		s.Issue = "unable to read WireGuard interface state"
	} else {
		s.IP, s.Interface = a.n.Self.IP, wireguard.Name
	}
	for _, p := range a.n.Peers {
		peer := Peer{Device: p, Stats: stats[p.PublicKey], Authorized: true, Reachability: "unchecked", Path: "offline"}
		if peer.Handshake > 0 && time.Since(time.Unix(peer.Handshake, 0)) <= 180*time.Second {
			if a.relay != nil {
				peer.Path, peer.LatencyMS = a.relay.Path(p.ID)
			} else if s.Relay == "disabled" {
				peer.Path = "direct"
			}
		}
		if probe, ok := a.probes[p.ID]; ok && time.Since(probe.At) < time.Minute {
			peer.Reachability, peer.ProbeAt = probe.State, &probe.At
		}
		s.Peers = append(s.Peers, peer)
	}
	return s
}
func (a *Agent) Handle(ctx context.Context, r ipc.Request) (any, error) {
	switch r.Action {
	case "ping":
		return a.pingPeer(ctx, r.Peer)
	case "doctor", "netcheck":
		return a.doctor(ctx, r.Action == "doctor"), nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.Action {
	case "resolve":
		if !a.s.Enabled || !time.Now().Before(a.deadline) {
			return nil, errors.New("no active peer authorization")
		}
		peer, err := a.findPeer(r.Peer)
		if err != nil {
			return nil, err
		}
		return map[string]string{"id": peer.ID, "name": peer.Name, "ip": peer.IP}, nil
	case "up":
		e := a.up(ctx, r)
		if e != nil {
			return nil, e
		}
		return a.status(), nil
	case "down", "logout":
		s := a.s
		s.Enabled = false
		if s.Identity.ID != "" {
			if e := a.persist(s); e != nil {
				return nil, e
			}
		}
		if e := a.drop(); e != nil {
			return nil, e
		}
		if r.Action == "logout" {
			if e := os.Remove(a.path); e != nil && !errors.Is(e, os.ErrNotExist) {
				return nil, e
			}
			a.s = state{}
			a.auth = "unenrolled"
			a.legacyController = false
		} else if a.s.Identity.ID != "" {
			a.auth = "stored"
		}
		a.controller, a.issue = "unchecked", ""
		return a.status(), nil
	case "status", "peers", "ip", "relay status":
		return a.status(), nil
	case "routes":
		status := a.status()
		peers := make([]string, 0, len(status.Peers))
		if status.Interface != "" {
			for _, peer := range status.Peers {
				peers = append(peers, peer.IP+"/32")
			}
		}
		return map[string]any{"interface": status.Interface, "configured_routes": peers}, nil
	default:
		return nil, api.ErrInput
	}
}

func (a *Agent) pingPeer(ctx context.Context, target string) (any, error) {
	a.mu.Lock()
	deadline := a.deadline
	peer, err := a.findPeer(target)
	source := a.n.Self.IP
	a.mu.Unlock()
	if !time.Now().Before(deadline) {
		return nil, errors.New("no active peer authorization")
	}
	if err != nil {
		return nil, err
	}
	probeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	result := probeResult{At: time.Now(), State: "unreachable"}
	if ping(probeCtx, source, peer.IP) {
		result.State = "reachable"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.findPeer(peer.ID)
	if err != nil || probeCtx.Err() != nil || !time.Now().Before(a.deadline) || current.PublicKey != peer.PublicKey || current.IP != peer.IP {
		return nil, errors.New("peer authorization changed during the probe")
	}
	a.probes[peer.ID] = result
	if result.State != "reachable" {
		return nil, errors.New("no ICMP echo reply; check peer reachability and firewall rules")
	}
	return map[string]any{"peer": peer.ID, "ip": peer.IP, "probe": result}, nil
}
func (a *Agent) findPeer(target string) (api.Device, error) {
	var found api.Device
	for _, p := range a.n.Peers {
		if target != p.ID && target != p.Name && target != p.IP {
			continue
		}
		if found.ID != "" {
			return api.Device{}, errors.New("ambiguous peer name; use the device ID or IP")
		}
		found = p
	}
	if found.ID == "" {
		return found, errors.New("peer is not authorized or could not be found")
	}
	return found, nil
}
func (a *Agent) doctor(ctx context.Context, probePeers bool) map[string]any {
	a.mu.Lock()
	s := a.status()
	checks := map[string]any{"status": s, "platform": platform(), "privileged": config.Privileged(), "permission_check": "agent state directory verified at startup", "network": a.tunnel.Check()}
	state, issue := a.s, a.issue
	a.mu.Unlock()
	if e := config.CheckPrivate(filepath.Dir(a.path), true); e != nil {
		checks["permission_check"] = "state directory protection check failed"
	} else if state.Identity.ID != "" {
		if e := config.CheckPrivate(a.path, false); e != nil {
			checks["permission_check"] = "identity file protection check failed"
		} else {
			checks["permission_check"] = "state directory and identity file access verified"
		}
	}
	if s.Interface == "" {
		checks["udp_port"] = wireguard.CheckPort(a.port)
	} else {
		checks["udp_port"] = "assigned to active VeyrNet interface"
	}
	if state.Server != "" {
		u, _ := serverURL(state.Server)
		dns, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, e := net.DefaultResolver.LookupHost(dns, u.Hostname())
		cancel()
		checks["dns"] = "resolved"
		if e != nil {
			checks["dns"] = "resolution failed; check configured hostname and resolver"
		}
		var result map[string]string
		e = request(ctx, a.client, state.Server, "/healthz", "", nil, &result)
		checks["https"] = "controller reached and TLS certificate verified"
		if e != nil {
			var unknown x509.UnknownAuthorityError
			var hostname x509.HostnameError
			var invalid x509.CertificateInvalidError
			switch {
			case errors.As(e, &unknown):
				checks["https"] = "certificate issuer is untrusted; install the issuing CA or configure the agent CA file"
			case errors.As(e, &hostname):
				checks["https"] = "certificate name mismatch; use a hostname or IP listed in the certificate"
			case errors.As(e, &invalid):
				checks["https"] = "certificate validation failed; check expiration, system clock and certificate usage"
			default:
				checks["https"] = "HTTPS health check failed; verify controller health and TCP reachability"
			}
		}
	}
	checks["routing"] = "route conflict checks run during activation"
	if strings.Contains(issue, "overlaps") {
		checks["routing"] = issue
	}
	limit := len(s.Peers)
	if !probePeers {
		limit = 0
	}
	if limit > 3 {
		limit = 3
	}
	for _, p := range s.Peers[:limit] {
		if _, err := a.pingPeer(ctx, p.ID); err != nil {
			checks["connectivity_hint"] = "ICMP received no reply; filtering, a disconnected peer, or an unreachable UDP endpoint are possible"
		}
	}
	checks["probed_peers"] = limit
	a.mu.Lock()
	checks["status"] = a.status()
	a.mu.Unlock()
	return checks
}

// Keep recent observations only for unchanged, still authorized identities.
// Index both snapshots once instead of scanning them for every probe.
func (a *Agent) retainProbes(next []api.Device) {
	old := make(map[string]api.Device, len(a.n.Peers))
	for _, p := range a.n.Peers {
		old[p.ID] = p
	}
	kept := make(map[string]probeResult, len(a.probes))
	for _, p := range next {
		prev, exists := old[p.ID]
		probe, ok := a.probes[p.ID]
		if exists && ok && prev.IP == p.IP && prev.PublicKey == p.PublicKey && time.Since(probe.At) < time.Minute {
			kept[p.ID] = probe
		}
	}
	a.probes = kept
}
