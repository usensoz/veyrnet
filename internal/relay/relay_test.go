package relay

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/usensoz/veyrnet/internal/api"
)

func TestSTUNBinding(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _ = serveSTUN(t.Context(), listener) }()
	udp := listener.LocalAddr().(*net.UDPAddr)
	conn, err := net.DialUDP("udp4", nil, udp)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	request := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err = conn.Write(request.Raw); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	var response stun.Message
	var mapped stun.XORMappedAddress
	if err := stun.Decode(buf[:n], &response); err != nil || response.Type != stun.BindingSuccess ||
		response.TransactionID != request.TransactionID || mapped.GetFrom(&response) != nil {
		t.Fatalf("invalid binding response: %v", err)
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	if !mapped.IP.Equal(local.IP) || mapped.Port != local.Port {
		t.Fatalf("mapping %s does not match %s", mapped.String(), local)
	}
}

func TestTLSRelayAuthorizationAndDatagrams(t *testing.T) {
	// Reuse the Go test server's local certificate while running the actual relay.
	cert := httptest.NewTLSServer(nil)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}}
	serverTLS := config.Clone()
	serverTLS.Certificates = cert.TLS.Certificates
	cert.Close()
	public, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Key: public, Connections: 8, Queue: 8, PacketsPerSecond: 100}
	go func() { _ = server.Serve(t.Context(), l, serverTLS) }()
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	_, keyA, _ := ed25519.GenerateKey(nil)
	_, keyB, _ := ed25519.GenerateKey(nil)
	ticket := func(id, peer string, key ed25519.PrivateKey) string {
		network := api.Network{Self: api.Device{ID: id}}
		if peer != "" {
			network.Peers = []api.Device{{ID: peer}}
		}
		token, err := Issue(signer, network, EncodePublic(key.Public().(ed25519.PublicKey)), time.Now().Add(20*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	dial := func() *tls.Conn {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	sendAuth := func(conn *tls.Conn, token string, key ed25519.PrivateKey) {
		t.Helper()
		value, err := binding(conn, token)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(conn, auth, append(ed25519.Sign(key, value), token...)); err != nil {
			t.Fatal(err)
		}
	}
	expectClosed := func(conn *tls.Conn) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := readFrame(conn); err != io.EOF {
			t.Fatalf("expected the relay to close the connection, got %v", err)
		}
	}
	rogue := dial()
	sendAuth(rogue, ticket(a, b, keyA), keyB)
	expectClosed(rogue)
	// A TLS-bound proof captured on one connection is invalid on another.
	other := dial()
	proofTicket := ticket(a, b, keyA)
	proof, err := binding(other, proofTicket)
	if err != nil {
		t.Fatal(err)
	}
	replayed := dial()
	if err := writeFrame(replayed, auth, append(ed25519.Sign(keyA, proof), proofTicket...)); err != nil {
		t.Fatal(err)
	}
	expectClosed(replayed)
	_ = other.Close()
	rogue = dial()
	if err := writeFrame(rogue, packet, []byte(b+"opaque")); err != nil {
		t.Fatal(err)
	}
	expectClosed(rogue)

	readAck := func(conn *tls.Conn) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if kind, data, err := readFrame(conn); err != nil || kind != ack || len(data) != 0 {
			t.Fatalf("expected relay acknowledgment, got %d %q %v", kind, data, err)
		}
	}
	clientA, clientB := dial(), dial()
	sendAuth(clientA, ticket(a, b, keyA), keyA)
	readAck(clientA)
	sendAuth(clientB, ticket(b, "", keyB), keyB)
	readAck(clientB)
	if err := writeFrame(clientA, packet, []byte(b+"blocked")); err != nil {
		t.Fatal(err)
	}
	_ = clientB.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := readFrame(clientB); err == nil {
		t.Fatal("forwarded without reciprocal authorization")
	}

	sendAuth(clientB, ticket(b, a, keyB), keyB)
	readAck(clientB)
	if err := writeFrame(clientA, packet, []byte(b+"opaque")); err != nil {
		t.Fatal(err)
	}
	if kind, data, err := readFrame(clientB); err != nil || kind != packet || string(data) != a+"opaque" {
		t.Fatalf("expected the opaque datagram with authentic sender metadata, got %d %q %v", kind, data, err)
	}
}

func BenchmarkRelayForward(b *testing.B) {
	a, z := strings.Repeat("a", 32), strings.Repeat("b", 32)
	from := &session{claims: claims{Device: a, Peers: []string{z}, Expires: 10}}
	to := &session{claims: claims{Device: z, Peers: []string{a}, Expires: 10}, queue: make(chan []byte, 1)}
	server := &Server{sessions: map[string]*session{a: from, z: to}}
	payload := make([]byte, 32+1280)
	b.SetBytes(1280)
	b.ReportAllocs()
	for b.Loop() {
		copy(payload, z)
		server.forward(from, payload, 1)
		<-to.queue
	}
}
