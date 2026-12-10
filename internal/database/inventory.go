package database

import (
	"context"
	"database/sql"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

type DeviceInventory struct {
	api.Device
	Platform string `json:"platform,omitempty"`
	Version  string `json:"agent_version,omitempty"`
	Status   string `json:"status"`
}

func (s *Store) Inventory(ctx context.Context) ([]DeviceInventory, error) {
	return s.inventory(ctx, "")
}

func (s *Store) InventoryDevice(ctx context.Context, id string) (DeviceInventory, error) {
	list, err := s.inventory(ctx, id)
	if err != nil {
		return DeviceInventory{}, err
	}
	if len(list) == 0 {
		return DeviceInventory{}, sql.ErrNoRows
	}
	return list[0], nil
}

func (s *Store) inventory(ctx context.Context, id string) ([]DeviceInventory, error) {
	const base = `SELECT d.id,d.name,d.pub,d.ip,d.endpoint,d.heartbeat,d.revoked,
COALESCE(i.platform,''),COALESCE(i.version,'') FROM devices d LEFT JOIN device_inventory i ON i.id=d.id`
	var rows *sql.Rows
	var err error
	if id == "" {
		rows, err = s.QueryContext(ctx, base+" ORDER BY d.id")
	} else {
		rows, err = s.QueryContext(ctx, base+" WHERE d.id=?", id)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]DeviceInventory, 0)
	cutoff := time.Now().Add(-30 * time.Second).Unix()
	for rows.Next() {
		var d DeviceInventory
		if err := rows.Scan(&d.ID, &d.Name, &d.PublicKey, &d.IP, &d.Endpoint, &d.Heartbeat, &d.Revoked, &d.Platform, &d.Version); err != nil {
			return nil, err
		}
		d.Status = "offline"
		if d.Revoked {
			d.Status = "revoked"
		} else if d.Heartbeat >= cutoff {
			d.Status = "recent"
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

type AuditEvent struct {
	ID      int64  `json:"id"`
	Time    int64  `json:"time"`
	Action  string `json:"action"`
	Subject string `json:"subject"`
}

func (s *Store) Audit(ctx context.Context, limit int, before int64) ([]AuditEvent, error) {
	if limit < 1 || limit > 1000 || before < 0 {
		return nil, api.ErrInput
	}
	rows, err := s.QueryContext(ctx, "SELECT id,time,action,subject FROM audit WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT ?", before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]AuditEvent, 0)
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(&event.ID, &event.Time, &event.Action, &event.Subject); err != nil {
			return nil, err
		}
		list = append(list, event)
	}
	return list, rows.Err()
}

func (s *Store) SetRelay(ctx context.Context, address string) error {
	_, err := s.ExecContext(ctx, `INSERT INTO relay_config(id,address) VALUES(1,?)
ON CONFLICT(id) DO UPDATE SET address=excluded.address WHERE relay_config.address<>excluded.address`, address)
	return err
}

func (s *Store) Relays(ctx context.Context) ([]string, error) {
	rows, err := s.QueryContext(ctx, "SELECT address FROM relay_config WHERE address<>''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]string, 0)
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, err
		}
		list = append(list, address)
	}
	return list, rows.Err()
}
