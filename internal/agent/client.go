package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

func serverURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.ForceQuery {
		return nil, errors.New("server must be an HTTPS origin without embedded credentials, path, query or fragment")
	}
	u.Path = ""
	return u, nil
}
func Client(ca string) (*http.Client, error) {
	pool, e := x509.SystemCertPool()
	if e != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ca != "" {
		data, e := os.ReadFile(ca)
		if e != nil || !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("could not load PEM controller CA")
		}
	}
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, IdleConnTimeout: 30 * time.Second,
			MaxResponseHeaderBytes: 8192},
	}, nil
}
func request(ctx context.Context, c *http.Client, server, path, secret string, in, out any) error {
	var body io.Reader
	method := "GET"
	if in != nil {
		data, e := json.Marshal(in)
		if e != nil {
			return e
		}
		body = bytes.NewReader(data)
		method = "POST"
	}
	r, e := http.NewRequestWithContext(ctx, method, server+path, body)
	if e != nil {
		return errors.New("invalid controller request")
	}
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, e := c.Do(r)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200, 201:
	case 401:
		return api.ErrDenied
	case 409:
		return api.ErrFull
	case 400:
		return api.ErrInput
	case 429:
		return errors.New("controller rate limit reached")
	default:
		return errors.New("controller returned an unexpected HTTP status")
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	if e != nil || len(data) > 8<<20 {
		return errors.New("invalid or oversized controller response")
	}
	return api.Decode(bytes.NewReader(data), out)
}
