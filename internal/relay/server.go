package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

type Server struct {
	Key              ed25519.PublicKey
	Connections      int
	Queue            int
	PacketsPerSecond int
	mu               sync.Mutex
	sessions         map[string]*session
}

type session struct {
	conn   *tls.Conn
	claims claims
	queue  chan []byte
}

func (s *Server) Serve(ctx context.Context, listener net.Listener, config *tls.Config) error {
	if len(s.Key) != ed25519.PublicKeySize || s.Connections < 1 || s.Queue < 1 || s.PacketsPerSecond < 1 {
		return errors.New("invalid relay server limits")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	s.sessions = make(map[string]*session)
	gate := make(chan struct{}, s.Connections)
	var active sync.WaitGroup
	defer func() { cancel(); active.Wait() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case gate <- struct{}{}:
			active.Go(func() {
				defer func() { <-gate }()
				s.handle(ctx, tls.Server(conn, config))
			})
		default:
			_ = conn.Close()
		}
	}
}

func (s *Server) handle(ctx context.Context, conn *tls.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if conn.HandshakeContext(ctx) != nil || conn.ConnectionState().NegotiatedProtocol != ALPN {
		return
	}
	current := &session{conn: conn, queue: make(chan []byte, s.Queue)}
	var id string
	writerCtx, cancel := context.WithCancel(ctx)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-writerCtx.Done():
				return
			case data := <-current.queue:
				kind := byte(packet)
				if data == nil {
					kind = ack
				} else if !s.canDeliver(current, string(data[:32]), time.Now().Unix()) {
					continue
				}
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if writeFrame(conn, kind, data) != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		_ = conn.Close()
		<-writerDone
		s.mu.Lock()
		if s.sessions[id] == current {
			delete(s.sessions, id)
		}
		s.mu.Unlock()
	}()
	epoch := time.Now()
	count, authorizations := 0, 0
	for {
		kind, data, err := readFrame(conn)
		if err != nil {
			return
		}
		now := time.Now()
		if now.Sub(epoch) >= time.Second {
			count, authorizations, epoch = 0, 0, now
		}
		count++
		if count > s.PacketsPerSecond {
			return
		}
		switch kind {
		case auth:
			authorizations++
			if authorizations > 4 || len(data) <= ed25519.SignatureSize {
				return
			}
			ticket := string(data[ed25519.SignatureSize:])
			grant, err := verify(s.Key, ticket, now)
			if err != nil || (id != "" && id != grant.Device) {
				return
			}
			key, _ := PublicKey(grant.Proof)
			bound, err := binding(conn, ticket)
			if err != nil || !ed25519.Verify(key, bound, data[:ed25519.SignatureSize]) {
				return
			}
			s.mu.Lock()
			previous := s.sessions[grant.Device]
			current.claims = grant
			s.sessions[grant.Device] = current
			s.mu.Unlock()
			if previous != nil && previous != current {
				_ = previous.conn.Close()
			}
			if id == "" {
				slog.Info("relay session authorized", "device_id", grant.Device)
			}
			id = grant.Device
			_ = conn.SetReadDeadline(time.Unix(grant.Expires, 0))
			select {
			case current.queue <- nil:
			default:
				return
			}
		case packet:
			if id == "" || !validPacket(data) {
				return
			}
			s.forward(current, data, now.Unix())
		default:
			return
		}
	}
}

func (s *Server) canDeliver(to *session, sender string, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	from := s.sessions[sender]
	id := to.claims.Device
	return from != nil && s.sessions[id] == to &&
		permits(from.claims, id, now) && permits(to.claims, sender, now)
}

func permits(c claims, id string, now int64) bool {
	if c.Expires <= now {
		return false
	}
	for _, peer := range c.Peers {
		if peer == id {
			return true
		}
	}
	return false
}

func (s *Server) forward(from *session, data []byte, now int64) {
	to := string(data[:32])
	s.mu.Lock()
	defer s.mu.Unlock()
	sender := from.claims.Device
	receiver := s.sessions[to]
	if s.sessions[sender] != from || receiver == nil ||
		!permits(from.claims, to, now) || !permits(receiver.claims, sender, now) {
		return
	}
	copy(data[:32], sender)
	select {
	case receiver.queue <- data:
	default:
	}
}
