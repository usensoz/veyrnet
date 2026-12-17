package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/usensoz/veyrnet/internal/agent"
	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/ipc"
)

//go:embed web/*
var assets embed.FS

func dashboard(dir string) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var key [32]byte
	rand.Read(key[:])
	host, token := listener.Addr().String(), hex.EncodeToString(key[:])
	server := http.Server{
		Handler:           dashboardHandler(dir, host, token),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    8192,
	}
	fmt.Printf("Open this private link locally. Ctrl+C stops the dashboard.\nhttp://%s/#%s\n", host, token)
	return server.Serve(listener)
}

func dashboardHandler(dir, host, token string) http.Handler {
	files := http.FileServerFS(assets)
	slots := make(chan struct{}, 3)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if r.Host != host {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/", "/app.js", "/style.css":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			r.URL.Path = "/web" + r.URL.Path
			files.ServeHTTP(w, r)
			return
		case "/status", "/ping":
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Origin") != "http://"+host ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		req := ipc.Request{Action: "status"}
		if r.URL.Path == "/ping" {
			req = ipc.Request{Action: "ping", Peer: r.Header.Get("X-Peer")}
			if !api.ID(req.Peer) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		out, err := ipc.Call(r.Context(), dir, req)
		if err != nil {
			http.Error(w, "Cannot reach the local agent. Check the service and local permissions.", http.StatusBadGateway)
			return
		}
		if out.Error != "" {
			http.Error(w, out.Error, http.StatusConflict)
			return
		}
		if req.Action == "ping" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var status agent.Status
		if json.Unmarshal(out.Data, &status) != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		status.Server = ""
		for i := range status.Peers {
			status.Peers[i].PublicKey = ""
			status.Peers[i].Endpoint = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	})
}
