package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/usensoz/veyrnet/internal/api"
)

type Client struct {
	Address   string
	config    *tls.Config
	proof     ed25519.PrivateKey
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	send      chan []byte
	refresh   chan struct{}
	mu        sync.Mutex
	ticket    string
	sockets   map[string]*net.UDPConn
	icePaths  map[string]*icePath
	connected bool
	readers   sync.WaitGroup
}

func EncodePublic(key ed25519.PublicKey) string { return encoding.EncodeToString(key) }

func NewClient(address string, config *tls.Config, proof ed25519.PrivateKey) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	options := config.Clone()
	options.MinVersion = tls.VersionTLS13
	options.NextProtos = []string{ALPN}
	client := &Client{
		Address: address, config: options, proof: proof, ctx: ctx, cancel: cancel,
		done: make(chan struct{}), send: make(chan []byte, 64), refresh: make(chan struct{}, 1),
		sockets:  make(map[string]*net.UDPConn),
		icePaths: make(map[string]*icePath),
	}
	go client.run()
	return client
}

func (c *Client) Close() {
	c.cancel()
	c.mu.Lock()
	for _, socket := range c.sockets {
		_ = socket.Close()
	}
	clear(c.sockets)
	for _, path := range c.icePaths {
		path.cancel()
	}
	c.mu.Unlock()
	<-c.done
	for _, path := range c.icePaths {
		<-path.done
	}
	c.readers.Wait()
}

func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

type ICEConfig struct {
	STUN    *stun.URI
	Mesh    netip.Prefix
	LocalID string
	Offers  []api.ICEOffer
}

func (c *Client) Configure(ticket string, port int, peers []api.Device, settings *ICEConfig) ([]api.Device, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := make([]api.Device, len(peers))
	keep := make(map[string]bool, len(peers))
	for i, peer := range peers {
		socket := c.sockets[peer.ID]
		if socket == nil {
			loopback := netip.MustParseAddr("127.0.0.1")
			var err error
			socket, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)),
				net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, uint16(port))))
			if err != nil {
				return nil, err
			}
			c.sockets[peer.ID] = socket
			c.readers.Go(func() { c.readUDP(peer.ID, socket) })
		}
		keep[peer.ID] = true
		peer.Endpoint = socket.LocalAddr().String()
		list[i] = peer
		if settings != nil && i < api.MaxICEPeers && c.icePaths[peer.ID] == nil {
			c.icePaths[peer.ID] = newICE(c.ctx, socket, settings.STUN, settings.LocalID, peer.ID, settings.Mesh)
		}
	}
	for id, socket := range c.sockets {
		if !keep[id] {
			_ = socket.Close()
			delete(c.sockets, id)
		}
	}
	for id, path := range c.icePaths {
		if !keep[id] {
			path.cancel()
			<-path.done
			delete(c.icePaths, id)
		}
	}
	if settings != nil {
		for _, offer := range settings.Offers {
			if path := c.icePaths[offer.Peer]; path != nil && offer.Valid() {
				path.update(offer)
			}
		}
	}
	if c.ticket != ticket {
		c.ticket = ticket
		select {
		case c.refresh <- struct{}{}:
		default:
		}
	}
	return list, nil
}

func (c *Client) Offers() []api.ICEOffer {
	c.mu.Lock()
	defer c.mu.Unlock()
	var offers []api.ICEOffer
	for id, path := range c.icePaths {
		offer := path.offer(id)
		if offer.Valid() {
			offers = append(offers, offer)
		}
	}
	return offers
}

func (c *Client) Path(peer string) (string, float64) {
	c.mu.Lock()
	path, connected := c.icePaths[peer], c.connected
	c.mu.Unlock()
	if path != nil {
		if conn, kind := path.selected(); conn != nil && kind != "" {
			return kind, path.latency()
		}
	}
	if connected {
		return "relay", 0
	}
	return "offline", 0
}

func (c *Client) readUDP(peer string, socket *net.UDPConn) {
	var udp [32 + MaxDatagram + 1]byte
	copy(udp[:32], peer)
	for {
		n, err := socket.Read(udp[32:])
		if err != nil {
			// Loopback ICMP port-unreachable is possible while the tunnel restarts.
			var op *net.OpError
			if errors.As(err, &op) && !errors.Is(err, net.ErrClosed) {
				select {
				case <-c.ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			return
		}
		if n == 0 || n > MaxDatagram {
			continue
		}
		c.mu.Lock()
		path := c.icePaths[peer]
		c.mu.Unlock()
		if path != nil {
			if conn, kind := path.selected(); conn != nil && kind != "" {
				if _, err := conn.Write(udp[32 : 32+n]); err == nil {
					continue
				}
			}
		}
		select {
		case c.send <- append([]byte(nil), udp[:32+n]...):
		default:
		}
	}
}

func (c *Client) run() {
	defer close(c.done)
	select {
	case <-c.ctx.Done():
		return
	case <-c.refresh:
	}
	delay := 200 * time.Millisecond
	for c.ctx.Err() == nil {
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: c.config}
		conn, err := dialer.DialContext(c.ctx, "tcp", c.Address)
		if err == nil {
			tlsConn := conn.(*tls.Conn)
			if tlsConn.ConnectionState().NegotiatedProtocol == ALPN {
				if c.exchange(tlsConn) {
					delay = 200 * time.Millisecond
				}
			}
			_ = conn.Close()
		}
		wait := delay + time.Duration(rand.Int64N(int64(delay)/2))
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(wait):
		}
		delay = min(delay*2, 5*time.Second)
	}
}

func (c *Client) exchange(conn *tls.Conn) bool {
	stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	defer stop()
	send := func(kind byte, data []byte) error {
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		return writeFrame(conn, kind, data)
	}
	authorize := func() error {
		c.mu.Lock()
		ticket := c.ticket
		c.mu.Unlock()
		key, err := binding(conn, ticket)
		if err != nil {
			return err
		}
		return send(auth, append(ed25519.Sign(c.proof, key), ticket...))
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if authorize() != nil {
		return false
	}
	kind, payload, err := readFrame(conn)
	if err != nil || kind != ack || len(payload) != 0 {
		return false
	}
	c.mu.Lock()
	c.connected = true
	c.mu.Unlock()
	readerDone := make(chan struct{})
	go func() { defer close(readerDone); c.readRelay(conn) }()
	defer func() {
		_ = conn.Close()
		<-readerDone
		c.mu.Lock()
		c.connected = false
		c.mu.Unlock()
	}()
	for {
		select {
		case <-c.ctx.Done():
			return true
		case <-readerDone:
			return true
		case <-c.refresh:
			if authorize() != nil {
				return true
			}
		case data := <-c.send:
			if send(packet, data) != nil {
				return true
			}
		}
	}
}

func (c *Client) readRelay(conn *tls.Conn) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add((api.MaxLease + 5) * time.Second))
		kind, data, err := readFrame(conn)
		if err != nil {
			return
		}
		if kind == ack && len(data) == 0 {
			continue
		}
		if kind != packet || !validPacket(data) {
			return
		}
		c.mu.Lock()
		socket := c.sockets[string(data[:32])]
		c.mu.Unlock()
		if socket != nil {
			_ = socket.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = socket.Write(data[32:])
		}
	}
}
