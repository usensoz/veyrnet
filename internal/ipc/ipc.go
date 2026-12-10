package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

type Request struct {
	Action      string `json:"action"`
	Server      string `json:"server,omitempty"`
	Name        string `json:"name,omitempty"`
	Token       string `json:"token,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	SetEndpoint bool   `json:"set_endpoint,omitempty"`
	Peer        string `json:"peer,omitempty"`
}
type Response struct {
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

func Call(ctx context.Context, dir string, r Request) (Response, error) {
	var out Response
	data, e := json.Marshal(r)
	if e != nil {
		return out, e
	}
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, dir) }, DisableKeepAlives: true}
	c := &http.Client{Transport: t, Timeout: 30 * time.Second}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://veyrnet.local/v1/local", bytes.NewReader(data))
	if e != nil {
		return out, e
	}
	resp, e := c.Do(req)
	if e != nil {
		return out, errors.New("cannot reach the local agent; verify it is running and use an elevated shell")
	}
	defer resp.Body.Close()
	e = api.Decode(resp.Body, &out)
	return out, e
}
func Serve(l net.Listener, ctx context.Context, handle func(context.Context, Request) (any, error)) error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/local", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		var req Request
		var out Response
		if e := api.Decode(r.Body, &req); e != nil {
			out.Error = e.Error()
		} else {
			data, e := handle(r.Context(), req)
			if e != nil {
				out.Error = e.Error()
			} else {
				out.Data, _ = json.Marshal(data)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 29 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	stopped := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if s.Shutdown(shutdown) != nil {
				_ = s.Close()
			}
		case <-stopped:
		}
	}()
	e := s.Serve(l)
	close(stopped)
	<-shutdownDone
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
