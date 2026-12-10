package api

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
)

const Version = "v0.1.0-rc2"
const MaxLease = 60

var label = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
var ErrDenied = errors.New("invalid or revoked credential")
var ErrInput = errors.New("invalid request")
var ErrFull = errors.New("address pool exhausted")

type Device struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	IP        string `json:"ip"`
	Endpoint  string `json:"endpoint,omitempty"`
	Heartbeat int64  `json:"heartbeat,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
}
type Enrollment struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint,omitempty"`
}
type Identity struct {
	ID         string `json:"id"`
	Credential string `json:"credential"`
}
type Heartbeat struct {
	Endpoint string `json:"endpoint"`
	RelayKey string `json:"relay_key,omitempty"`
}
type RelayGrant struct {
	Address string `json:"address"`
	Ticket  string `json:"ticket"`
}
type Network struct {
	Self         Device      `json:"self"`
	CIDR         string      `json:"cidr"`
	LeaseSeconds int         `json:"lease_seconds"`
	Peers        []Device    `json:"peers"`
	Relay        *RelayGrant `json:"relay,omitempty"`
}

func Decode(r io.Reader, dest any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return ErrInput
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInput
	}
	return nil
}
func Secret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func ValidSecret(s string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func Hash(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}
func NewKey() (string, string, error) {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return "", "", e
	}
	private := k.Bytes()
	// Store WireGuard's canonical clamped form.
	private[0] &= 248
	private[31] &= 127
	private[31] |= 64
	return base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
func ValidKey(s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return false
	}
	p, e := ecdh.X25519().NewPublicKey(b)
	if e != nil {
		return false
	}
	k, e := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if e != nil {
		return false
	}
	_, e = k.ECDH(p)
	return e == nil
}
func Label(s string) bool { return label.MatchString(s) }
func ID(s string) bool {
	if len(s) != 32 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(b) == s
}
func Endpoint(s string) bool {
	if s == "" {
		return true
	}
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return false
	}
	ip := a.Addr()
	return a.Port() != 0 && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast()
}
