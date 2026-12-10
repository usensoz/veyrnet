package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/database"
	"github.com/usensoz/veyrnet/internal/relay"
)

type bucket struct {
	since time.Time
	count int
}

func Handler(db *database.Store, lease int) http.Handler {
	return HandlerWithRelay(db, lease, "", nil)
}

func HandlerWithRelay(db *database.Store, lease int, address string, signer ed25519.PrivateKey) http.Handler {
	var mu sync.Mutex
	limits := make(map[string]bucket)
	var nextSweep time.Time
	signals := signaling{nodes: make(map[string]signalEntry)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if _, e := db.CIDR(r.Context()); e != nil {
			reply(w, 503, map[string]string{"status": "unavailable"})
			return
		}
		reply(w, 200, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("POST /v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req api.Enrollment
		if e := api.Decode(r.Body, &req); e != nil {
			fail(w, e)
			return
		}
		id, e := db.Enroll(r.Context(), req)
		if e != nil {
			fail(w, e)
			return
		}
		slog.Info("device enrolled", "device_id", id.ID)
		reply(w, 201, id)
	})
	mux.HandleFunc("POST /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !api.ValidSecret(secret) {
			fail(w, api.ErrDenied)
			return
		}
		var hb api.Heartbeat
		if e := api.Decode(r.Body, &hb); e != nil {
			fail(w, e)
			return
		}
		expires := time.Now().Add(time.Duration(lease) * time.Second)
		if hb.RelayKey != "" {
			if _, ok := relay.PublicKey(hb.RelayKey); !ok || len(signer) != ed25519.PrivateKeySize {
				fail(w, api.ErrInput)
				return
			}
		}
		if len(hb.ICE) > api.MaxICEPeers || (len(hb.ICE) > 0 && hb.RelayKey == "") {
			fail(w, api.ErrInput)
			return
		}
		for _, offer := range hb.ICE {
			if !offer.Valid() {
				fail(w, api.ErrInput)
				return
			}
		}
		n, e := db.SyncHeartbeat(r.Context(), secret, hb, lease)
		if e != nil {
			fail(w, e)
			return
		}
		if hb.RelayKey != "" {
			ticket, err := relay.Issue(signer, n, hb.RelayKey, expires)
			if err != nil {
				fail(w, err)
				return
			}
			n.Relay = &api.RelayGrant{Address: address, Ticket: ticket}
			if len(hb.ICE) != 0 {
				n.ICE = signals.exchange(n, hb.ICE, time.Now())
			}
		}
		reply(w, 200, n)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			mux.ServeHTTP(w, r)
			return
		}
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			host = r.RemoteAddr
		}
		class := "sync"
		limit := 3000
		if r.URL.Path == "/v1/enroll" {
			class = "enroll"
			limit = 60
		}
		now := time.Now()
		mu.Lock()
		if now.After(nextSweep) {
			for key, b := range limits {
				if now.Sub(b.since) >= time.Minute {
					delete(limits, key)
				}
			}
			nextSweep = now.Add(time.Minute)
		}
		key := class + " " + host
		b, exists := limits[key]
		allowed := exists || len(limits) < 16384
		if now.Sub(b.since) >= time.Minute {
			b = bucket{since: now}
		}
		if allowed {
			b.count++
			limits[key] = b
		}
		mu.Unlock()
		if !allowed || b.count > limit {
			w.Header().Set("Retry-After", "60")
			reply(w, 429, map[string]string{"error": "rate limited"})
			return
		}
		maxBody := int64(8192)
		if r.URL.Path == "/v1/sync" {
			maxBody = 32768
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}
func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func fail(w http.ResponseWriter, e error) {
	status, msg := 500, "internal controller error"
	switch {
	case errors.Is(e, api.ErrInput):
		status, msg = 400, "invalid request or public key already registered"
	case errors.Is(e, api.ErrDenied):
		status, msg = 401, "invalid or revoked credential"
	case errors.Is(e, api.ErrFull):
		status, msg = 409, "address pool exhausted"
	default:
		slog.Error("controller operation failed")
	}
	reply(w, status, map[string]string{"error": msg})
}
