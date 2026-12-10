package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/controller"
	"github.com/usensoz/veyrnet/internal/database"
	"github.com/usensoz/veyrnet/internal/policy"
)

func setup(t *testing.T, cidr string) (*database.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller.db")
	db, e := database.Open(t.Context(), path, true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	if e = db.Init(t.Context(), cidr); e != nil {
		t.Fatal(e)
	}
	return db, path
}
func enrollment(t *testing.T, db *database.Store) api.Enrollment {
	t.Helper()
	_, token, e := db.CreateKey(t.Context(), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	_, pub, e := api.NewKey()
	if e != nil {
		t.Fatal(e)
	}
	return api.Enrollment{Token: token, Name: "workstation", PublicKey: pub}
}
func TestConcurrentEnrollmentAcrossConnections(t *testing.T) {
	db, path := setup(t, "10.77.0.0/26")
	other, e := database.Open(t.Context(), path, false)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		req := enrollment(t, db)
		req.Name = fmt.Sprintf("node-%d", i)
		first, second := db, other
		if i%2 == 1 {
			first, second = other, db
		}
		wg.Go(func() {
			if _, e := first.Enroll(context.Background(), req); e != nil && !errors.Is(e, api.ErrDenied) {
				t.Error(e)
			}
		})
		wg.Go(func() {
			if _, e := second.Enroll(context.Background(), req); e != nil && !errors.Is(e, api.ErrDenied) {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	devices, e := db.Devices(t.Context())
	if e != nil || len(devices) != 24 {
		t.Fatalf("devices=%d: %v", len(devices), e)
	}
	ips := map[string]bool{}
	for _, d := range devices {
		if ips[d.IP] {
			t.Fatalf("duplicate %s", d.IP)
		}
		ips[d.IP] = true
	}
}
func TestEnrollmentExpiryExhaustionAndRedaction(t *testing.T) {
	db, path := setup(t, "10.77.0.0/30")
	req := enrollment(t, db)
	if _, e := db.Exec("UPDATE auth_keys SET expires=?", time.Now().Unix()-1); e != nil {
		t.Fatal(e)
	}
	if _, e := db.Enroll(t.Context(), req); !errors.Is(e, api.ErrDenied) {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		req = enrollment(t, db)
		bad := req
		bad.Endpoint = "127.0.0.1:1234"
		if _, e := db.Enroll(t.Context(), bad); !errors.Is(e, api.ErrInput) {
			t.Fatal(e)
		}
		bad.Endpoint = "10.77.0.2:51820"
		if _, e := db.Enroll(t.Context(), bad); !errors.Is(e, api.ErrInput) {
			t.Fatal(e)
		}
		identity, e := db.Enroll(t.Context(), req)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.Enroll(t.Context(), req); !errors.Is(e, api.ErrDenied) {
			t.Fatal(e)
		}
		for _, f := range []string{path, path + "-wal"} {
			b, e := os.ReadFile(f)
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				t.Fatal(e)
			}
			for _, secret := range []string{req.Token, identity.Credential} {
				if bytes.Contains(b, []byte(secret)) {
					t.Fatal("plaintext secret in database")
				}
			}
		}
	}
	if _, e := db.Enroll(t.Context(), enrollment(t, db)); !errors.Is(e, api.ErrFull) {
		t.Fatal(e)
	}
}
func TestHTTPSPolicyRevocationAndRestart(t *testing.T) {
	db, path := setup(t, "10.77.0.0/24")
	endpoint := httptest.NewTLSServer(controller.Handler(db, 60))
	call := func(route, secret string, data, out any) int {
		t.Helper()
		body, e := json.Marshal(data)
		if e != nil {
			t.Fatal(e)
		}
		r, e := http.NewRequest("POST", endpoint.URL+route, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if secret != "" {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		res, e := endpoint.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if out != nil {
			if e = json.NewDecoder(res.Body).Decode(out); e != nil {
				t.Fatal(e)
			}
		}
		return res.StatusCode
	}
	var a, b api.Identity
	for _, dest := range []*api.Identity{&a, &b} {
		if got := call("/v1/enroll", "", enrollment(t, db), dest); got != 201 {
			t.Fatal(got)
		}
	}
	var n api.Network
	hb := api.Heartbeat{}
	if got := call("/v1/sync", "", hb, nil); got != 401 {
		t.Fatal(got)
	}
	if got := call("/v1/sync", a.Credential, map[string]string{"unexpected": "bad"}, nil); got != 400 {
		t.Fatal(got)
	}
	if got := call("/v1/sync", a.Credential, hb, &n); got != 200 || len(n.Peers) != 0 {
		t.Fatalf("%d %+v", got, n)
	}
	p := policy.Policy{Groups: map[string][]string{"left": {a.ID}, "right": {b.ID}}, Rules: []policy.Rule{{Action: "allow", Source: "left", Destination: "right"}}}
	if e := db.Apply(t.Context(), p); e != nil {
		t.Fatal(e)
	}
	endpoint.Close()
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := database.Open(t.Context(), path, false)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	endpoint = httptest.NewTLSServer(controller.Handler(db, 60))
	defer endpoint.Close()
	for _, pair := range [][2]api.Identity{{a, b}, {b, a}} {
		if got := call("/v1/sync", pair[0].Credential, hb, &n); got != 200 || len(n.Peers) != 1 || n.Peers[0].ID != pair[1].ID || n.LeaseSeconds != 60 {
			t.Fatalf("%d %+v", got, n)
		}
	}
	if e = db.Change(t.Context(), "revoke_device", b.ID); e != nil {
		t.Fatal(e)
	}
	if got := call("/v1/sync", b.Credential, hb, nil); got != 401 {
		t.Fatal(got)
	}
	if got := call("/v1/sync", a.Credential, hb, &n); got != 200 || len(n.Peers) != 0 {
		t.Fatalf("%d %+v", got, n)
	}
	if e = db.Change(t.Context(), "remove_device", b.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Device(t.Context(), b.ID); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal(e)
	}
}
func TestMigrationRejectsUnknownVersion(t *testing.T) {
	db, path := setup(t, "10.77.0.0/24")
	if _, e := db.Exec("PRAGMA user_version=500"); e != nil {
		t.Fatal(e)
	}
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	if reopened, e := database.Open(t.Context(), path, false); e == nil {
		reopened.Close()
		t.Fatal("opened unsupported schema")
	}
}

func TestLegacySchemaUpgradePreservesEnrollment(t *testing.T) {
	db, path := setup(t, "10.77.0.0/24")
	ctx := t.Context()
	_, token, err := db.CreateKey(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, public, err := api.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := db.Enroll(ctx, api.Enrollment{Token: token, Name: "legacy-node", PublicKey: public})
	if err != nil {
		t.Fatal(err)
	}
	before, err := db.Device(ctx, identity.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Restore the exact legacy table layout after enrolling the fixture.
	if _, err := db.ExecContext(ctx, "DROP TABLE device_inventory; DROP TABLE relay_config"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := database.Open(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	if _, err = upgraded.SyncHeartbeat(ctx, identity.Credential, api.Heartbeat{Platform: "linux-arm64", Version: api.Version}, 30); err != nil {
		t.Fatal(err)
	}
	after, err := upgraded.InventoryDevice(ctx, identity.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != before.ID || after.IP != before.IP || after.PublicKey != before.PublicKey || after.Name != before.Name ||
		after.Platform != "linux-arm64" || after.Version != api.Version {
		t.Fatalf("identity or inventory changed unexpectedly: %+v", after)
	}
	if _, err = upgraded.Enroll(ctx, api.Enrollment{Token: token, Name: "duplicate", PublicKey: public}); !errors.Is(err, api.ErrDenied) {
		t.Fatalf("consumed legacy enrollment token became usable: %v", err)
	}
}
