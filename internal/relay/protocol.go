package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

const (
	ALPN        = "veyrnet-relay/1"
	MaxPeers    = 128
	MaxDatagram = 1500
	maxFrame    = 8192
	auth        = 1
	packet      = 2
	ack         = 3
)

var errProtocol = errors.New("invalid relay protocol message")
var encoding = base64.RawURLEncoding.Strict()

type claims struct {
	Device  string   `json:"device"`
	Proof   string   `json:"proof"`
	Expires int64    `json:"expires"`
	Peers   []string `json:"peers"`
}

func Address(address string) bool {
	host, port, err := net.SplitHostPort(address)
	value, portErr := strconv.Atoi(port)
	return err == nil && portErr == nil && value > 0 && value <= 65535 &&
		host != "" && !strings.ContainsAny(host, " /\\@?#%\t\r\n")
}

func PublicKey(encoded string) (ed25519.PublicKey, bool) {
	key, err := encoding.DecodeString(encoded)
	return key, err == nil && len(key) == ed25519.PublicKeySize && encoding.EncodeToString(key) == encoded
}

func SigningKey(seed string) (ed25519.PrivateKey, bool) {
	key, ok := PublicKey(seed)
	if !ok {
		return nil, false
	}
	return ed25519.NewKeyFromSeed(key), true
}

func Issue(key ed25519.PrivateKey, network api.Network, proof string, expires time.Time) (string, error) {
	if _, ok := PublicKey(proof); !ok || len(network.Peers) > MaxPeers {
		return "", api.ErrInput
	}
	c := claims{Device: network.Self.ID, Proof: proof, Expires: expires.Unix(), Peers: make([]string, 0, len(network.Peers))}
	for _, peer := range network.Peers {
		c.Peers = append(c.Peers, peer.ID)
	}
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	message := encoding.EncodeToString(data)
	return message + "." + encoding.EncodeToString(ed25519.Sign(key, []byte(ALPN+" "+message))), nil
}

func verify(key ed25519.PublicKey, ticket string, now time.Time) (claims, error) {
	var c claims
	message, signature, ok := strings.Cut(ticket, ".")
	sig, err := encoding.DecodeString(signature)
	if !ok || err != nil || !ed25519.Verify(key, []byte(ALPN+" "+message), sig) {
		return c, errProtocol
	}
	raw, err := encoding.DecodeString(message)
	if err != nil || api.Decode(bytes.NewReader(raw), &c) != nil || !api.ID(c.Device) || len(c.Peers) > MaxPeers ||
		c.Expires <= now.Unix() || c.Expires > now.Add(api.MaxLease*time.Second).Unix() {
		return c, errProtocol
	}
	if _, ok = PublicKey(c.Proof); !ok {
		return c, errProtocol
	}
	for _, peer := range c.Peers {
		if !api.ID(peer) || peer == c.Device {
			return c, errProtocol
		}
	}
	return c, nil
}

func binding(conn *tls.Conn, ticket string) ([]byte, error) {
	state := conn.ConnectionState()
	return state.ExportKeyingMaterial("EXPORTER-Veyrnet-Relay-Authenticate", []byte(ticket), 32)
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(header[1:]))
	if size > maxFrame {
		return 0, nil, errProtocol
	}
	payload := make([]byte, size)
	_, err := io.ReadFull(r, payload)
	return header[0], payload, err
}

func writeFrame(w io.Writer, kind byte, data []byte) error {
	if len(data) > maxFrame {
		return errProtocol
	}
	frame := make([]byte, 3+len(data))
	frame[0] = kind
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(data)))
	copy(frame[3:], data)
	_, err := w.Write(frame)
	return err
}

func validPacket(data []byte) bool {
	return len(data) > 32 && len(data) <= 32+MaxDatagram && api.ID(string(data[:32]))
}
