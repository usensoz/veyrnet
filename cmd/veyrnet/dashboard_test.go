package main

import (
	"net/http/httptest"
	"testing"
)

func TestDashboardBoundary(t *testing.T) {
	const host = "127.0.0.1:4321"
	const origin = "http://" + host
	handler := dashboardHandler(t.TempDir(), host, "secret")
	for _, tc := range []struct {
		method, path, host, origin, token string
		want                              int
	}{
		{"GET", "/", host, "", "", 200},
		{"GET", "/app.js", host, "", "", 200},
		{"GET", "/style.css", host, "", "", 200},
		{"GET", "/status", host, origin, "secret", 403},
		{"POST", "/status", "evil.invalid", origin, "secret", 403},
		{"POST", "/status", host, "null", "secret", 403},
		{"POST", "/status", host, origin, "wrong", 403},
		{"POST", "/logout", host, origin, "secret", 404},
		{"POST", "/ping", host, origin, "secret", 400},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%+v: got %d", tc, w.Code)
		}
	}
}
