package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/ipam"
	"github.com/usensoz/veyrnet/internal/policy"
	_ "modernc.org/sqlite"
)

type Store struct{ *sql.DB }
type Key struct {
	ID      string `json:"id"`
	Expires int64  `json:"expires"`
	Used    bool   `json:"used"`
	Revoked bool   `json:"revoked"`
}

const schema = `
CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), cidr TEXT NOT NULL, policy TEXT NOT NULL, next_ip INTEGER NOT NULL DEFAULT 1);
CREATE TABLE auth_keys (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, pub TEXT UNIQUE NOT NULL, ip TEXT UNIQUE NOT NULL, credential TEXT UNIQUE NOT NULL, endpoint TEXT NOT NULL, heartbeat INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE audit (id INTEGER PRIMARY KEY, time INTEGER NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);
PRAGMA user_version=1;`

// Additive tables let older controllers reopen the database during rollback.
const inventorySchema = `
CREATE TABLE IF NOT EXISTS device_inventory (id TEXT PRIMARY KEY, platform TEXT NOT NULL, version TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS relay_config (id INTEGER PRIMARY KEY CHECK(id=1), address TEXT NOT NULL);`

func Open(ctx context.Context, path string, create bool) (*Store, error) {
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	uriPath := filepath.ToSlash(abs)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath}
	mode := "rw"
	if create {
		mode = "rwc"
	}
	db, e := sql.Open("sqlite", uri.String()+"?mode="+mode+"&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	s := &Store{db}
	e = s.tx(ctx, func(t *sql.Tx) error {
		var v int
		if e := t.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); e != nil {
			return e
		}
		switch v {
		case 0:
			if !create {
				return errors.New("database is uninitialized")
			}
			if _, e := t.ExecContext(ctx, schema); e != nil {
				return e
			}
		case 1:
		default:
			return errors.New("unsupported database schema")
		}
		_, e := t.ExecContext(ctx, inventorySchema)
		return e
	})
	if e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}
func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	t, e := s.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer t.Rollback()
	if e = f(t); e != nil {
		return e
	}
	return t.Commit()
}
func id() (string, error) {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func audit(ctx context.Context, t *sql.Tx, action, subject string) error {
	_, e := t.ExecContext(ctx, "INSERT INTO audit(time,action,subject) VALUES (?,?,?)", time.Now().Unix(), action, subject)
	return e
}
func (s *Store) Init(ctx context.Context, cidr string) error {
	if _, e := ipam.Pool(cidr); e != nil {
		return e
	}
	return s.tx(ctx, func(t *sql.Tx) error {
		if _, e := t.ExecContext(ctx, "INSERT INTO settings(id,cidr,policy) VALUES (1,?,?)", cidr, `{"groups":{},"rules":[]}`); e != nil {
			return e
		}
		return audit(ctx, t, "initialize", cidr)
	})
}
func (s *Store) CIDR(ctx context.Context) (string, error) {
	var cidr string
	e := s.QueryRowContext(ctx, "SELECT cidr FROM settings WHERE id=1").Scan(&cidr)
	return cidr, e
}
func (s *Store) CreateKey(ctx context.Context, ttl time.Duration) (Key, string, error) {
	if ttl < time.Second || ttl > 30*24*time.Hour {
		return Key{}, "", api.ErrInput
	}
	keyID, e := id()
	if e != nil {
		return Key{}, "", e
	}
	secret, e := api.Secret()
	if e != nil {
		return Key{}, "", e
	}
	k := Key{ID: keyID, Expires: time.Now().Add(ttl).Unix()}
	e = s.tx(ctx, func(t *sql.Tx) error {
		if _, e := t.ExecContext(ctx, "INSERT INTO auth_keys(id,hash,expires) VALUES (?,?,?)", k.ID, api.Hash(secret), k.Expires); e != nil {
			return e
		}
		return audit(ctx, t, "create_key", k.ID)
	})
	if e != nil {
		return Key{}, "", e
	}
	return k, secret, nil
}
func (s *Store) Enroll(ctx context.Context, r api.Enrollment) (api.Identity, error) {
	if !api.ValidSecret(r.Token) {
		return api.Identity{}, api.ErrDenied
	}
	if !api.Label(r.Name) || !api.ValidKey(r.PublicKey) || !api.Endpoint(r.Endpoint) {
		return api.Identity{}, api.ErrInput
	}
	deviceID, e := id()
	if e != nil {
		return api.Identity{}, e
	}
	secret, e := api.Secret()
	if e != nil {
		return api.Identity{}, e
	}
	e = s.tx(ctx, func(t *sql.Tx) error {
		var keyID string
		e := t.QueryRowContext(ctx, "UPDATE auth_keys SET used=1 WHERE hash=? AND used=0 AND revoked=0 AND expires>? RETURNING id", api.Hash(r.Token), time.Now().Unix()).Scan(&keyID)
		if errors.Is(e, sql.ErrNoRows) {
			return api.ErrDenied
		}
		if e != nil {
			return e
		}
		var cidr string
		var next uint32
		if e := t.QueryRowContext(ctx, "SELECT cidr,next_ip FROM settings WHERE id=1").Scan(&cidr, &next); e != nil {
			return e
		}
		p, e := ipam.Pool(cidr)
		if e != nil {
			return e
		}
		if r.Endpoint != "" && p.Contains(netip.MustParseAddrPort(r.Endpoint).Addr()) {
			return api.ErrInput
		}
		if next >= ipam.Size(p)-1 {
			return api.ErrFull
		}
		res, e := t.ExecContext(ctx, "INSERT INTO devices(id,name,pub,ip,credential,endpoint,heartbeat) VALUES (?,?,?,?,?,?,?) ON CONFLICT(pub) DO NOTHING", deviceID, r.Name, r.PublicKey, ipam.At(p, next).String(), api.Hash(secret), r.Endpoint, time.Now().Unix())
		if e != nil {
			return e
		}
		count, e := res.RowsAffected()
		if e != nil {
			return e
		}
		if count != 1 {
			return api.ErrInput
		}
		if _, e := t.ExecContext(ctx, "UPDATE settings SET next_ip=next_ip+1 WHERE id=1"); e != nil {
			return e
		}
		if e := audit(ctx, t, "consume_key", keyID); e != nil {
			return e
		}
		return audit(ctx, t, "enroll_device", deviceID)
	})
	if e != nil {
		return api.Identity{}, e
	}
	return api.Identity{ID: deviceID, Credential: secret}, nil
}

const columns = "id,name,pub,ip,endpoint,heartbeat,revoked"

func scanDevice(row interface{ Scan(...any) error }) (api.Device, error) {
	var d api.Device
	e := row.Scan(&d.ID, &d.Name, &d.PublicKey, &d.IP, &d.Endpoint, &d.Heartbeat, &d.Revoked)
	return d, e
}
func (s *Store) Sync(ctx context.Context, secret, endpoint string, lease int) (api.Network, error) {
	return s.SyncHeartbeat(ctx, secret, api.Heartbeat{Endpoint: endpoint}, lease)
}

func (s *Store) SyncHeartbeat(ctx context.Context, secret string, heartbeat api.Heartbeat, lease int) (api.Network, error) {
	var n api.Network
	if !api.ValidSecret(secret) {
		return n, api.ErrDenied
	}
	endpoint := heartbeat.Endpoint
	if !api.Endpoint(endpoint) || (heartbeat.Platform != "" && !api.Label(heartbeat.Platform)) ||
		(heartbeat.Version != "" && !api.Label(heartbeat.Version)) {
		return n, api.ErrInput
	}
	e := s.tx(ctx, func(t *sql.Tx) error {
		var e error
		n.Self, e = scanDevice(t.QueryRowContext(ctx, "SELECT "+columns+" FROM devices WHERE credential=? AND revoked=0", api.Hash(secret)))
		if errors.Is(e, sql.ErrNoRows) {
			return api.ErrDenied
		}
		if e != nil {
			return e
		}
		now := time.Now().Unix()
		if n.Self.Endpoint != endpoint || now-n.Self.Heartbeat >= 10 {
			if _, e = t.ExecContext(ctx, "UPDATE devices SET endpoint=?,heartbeat=? WHERE id=?", endpoint, now, n.Self.ID); e != nil {
				return e
			}
			n.Self.Endpoint, n.Self.Heartbeat = endpoint, now
		}
		if heartbeat.Platform != "" && heartbeat.Version != "" {
			if _, e = t.ExecContext(ctx, `INSERT INTO device_inventory(id,platform,version) VALUES (?,?,?)
ON CONFLICT(id) DO UPDATE SET platform=excluded.platform,version=excluded.version
WHERE device_inventory.platform<>excluded.platform OR device_inventory.version<>excluded.version`, n.Self.ID, heartbeat.Platform, heartbeat.Version); e != nil {
				return e
			}
		}
		var data []byte
		if e := t.QueryRowContext(ctx, "SELECT cidr,policy FROM settings WHERE id=1").Scan(&n.CIDR, &data); e != nil {
			return e
		}
		pool, e := ipam.Pool(n.CIDR)
		if e != nil {
			return e
		}
		if endpoint != "" && pool.Contains(netip.MustParseAddrPort(endpoint).Addr()) {
			return api.ErrInput
		}
		var p policy.Policy
		if e := json.Unmarshal(data, &p); e != nil {
			return e
		}
		allowed, e := p.Peers(n.Self.ID)
		if e != nil {
			return e
		}
		n.Peers = make([]api.Device, 0)
		if len(allowed) == 0 {
			return nil
		}
		ids := make([]string, 0, len(allowed))
		for id := range allowed {
			ids = append(ids, id)
		}
		idJSON, e := json.Marshal(ids)
		if e != nil {
			return e
		}
		rows, e := t.QueryContext(ctx, "SELECT "+columns+" FROM devices WHERE revoked=0 AND id IN (SELECT value FROM json_each(?)) ORDER BY id", string(idJSON))
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			d, e := scanDevice(rows)
			if e != nil {
				return e
			}
			n.Peers = append(n.Peers, d)
		}
		return rows.Err()
	})
	n.LeaseSeconds = lease
	return n, e
}
func (s *Store) Devices(ctx context.Context) ([]api.Device, error) {
	list := make([]api.Device, 0)
	rows, e := s.QueryContext(ctx, "SELECT "+columns+" FROM devices ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		d, e := scanDevice(rows)
		if e != nil {
			return nil, e
		}
		list = append(list, d)
	}
	return list, rows.Err()
}
func (s *Store) Device(ctx context.Context, id string) (api.Device, error) {
	return scanDevice(s.QueryRowContext(ctx, "SELECT "+columns+" FROM devices WHERE id=?", id))
}
func (s *Store) Keys(ctx context.Context) ([]Key, error) {
	list := make([]Key, 0)
	rows, e := s.QueryContext(ctx, "SELECT id,expires,used,revoked FROM auth_keys ORDER BY expires,id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var k Key
		if e := rows.Scan(&k.ID, &k.Expires, &k.Used, &k.Revoked); e != nil {
			return nil, e
		}
		list = append(list, k)
	}
	return list, rows.Err()
}
func (s *Store) Change(ctx context.Context, action, subject string) error {
	var query string
	switch action {
	case "revoke_device":
		query = "UPDATE devices SET revoked=1, credential='revoked:'||id WHERE id=?"
	case "remove_device":
		query = "DELETE FROM devices WHERE id=? AND revoked=1"
	case "revoke_key":
		query = "UPDATE auth_keys SET revoked=1 WHERE id=?"
	default:
		return api.ErrInput
	}
	return s.tx(ctx, func(t *sql.Tx) error {
		r, e := t.ExecContext(ctx, query, subject)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e != nil {
			return e
		}
		if n != 1 {
			return fmt.Errorf("%s requires an existing eligible ID", action)
		}
		if action == "remove_device" {
			if _, e = t.ExecContext(ctx, "DELETE FROM device_inventory WHERE id=?", subject); e != nil {
				return e
			}
		}
		return audit(ctx, t, action, subject)
	})
}
func (s *Store) Apply(ctx context.Context, p policy.Policy) error {
	if _, e := p.Compile(); e != nil {
		return e
	}
	data, e := json.Marshal(p)
	if e != nil {
		return e
	}
	return s.tx(ctx, func(t *sql.Tx) error {
		for _, members := range p.Groups {
			for _, id := range members {
				var exists bool
				if e := t.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND revoked=0)", id).Scan(&exists); e != nil {
					return e
				}
				if !exists {
					return fmt.Errorf("device %s is unknown or revoked", id)
				}
			}
		}
		if _, e := t.ExecContext(ctx, "UPDATE settings SET policy=? WHERE id=1", data); e != nil {
			return e
		}
		return audit(ctx, t, "apply_policy", api.Hash(string(data)))
	})
}
