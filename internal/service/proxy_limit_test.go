package service

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// countingTransport counts the response body bytes the client reads.
type countingTransport struct {
	rt   http.RoundTripper
	read *atomic.Int64
}

func (t countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.rt.RoundTrip(req)
	if err == nil {
		resp.Body = countingBody{resp.Body, t.read}
	}
	return resp, err
}

type countingBody struct {
	io.ReadCloser
	read *atomic.Int64
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	return n, err
}

// newCountingProxy returns a proxy service against a server that answers every
// request with size bytes, and the counter of body bytes the service read.
func newCountingProxy(t *testing.T, size int) (*ProxyService, string, *atomic.Int64) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), size))
	}))
	t.Cleanup(server.Close)

	cfg := &config.Config{HTTPClient: config.HTTPClientConfig{AllowPrivateIPs: true}}
	svc := NewProxyService(cfg, zap.NewNop())
	rt := svc.client.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	read := &atomic.Int64{}
	svc.client.Transport = countingTransport{rt: rt, read: read}
	return svc, server.URL, read
}

func TestProxyService_Execute_ResponseOverLimit(t *testing.T) {
	for _, path := range []string{"/doc", "/image.png"} {
		svc, url, read := newCountingProxy(t, maxProxyResponseBytes+1<<20)

		resp, binary, err := svc.Execute(context.Background(), &ProxyRequest{URL: url + path})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", path, err)
		}
		if resp.Status != http.StatusBadGateway {
			t.Errorf("%s: status = %d, want %d", path, resp.Status, http.StatusBadGateway)
		}
		if resp.Headers["X-Proxy-Error"] == "" {
			t.Errorf("%s: X-Proxy-Error header is empty", path)
		}
		if resp.Data != nil || binary != nil {
			t.Errorf("%s: over-limit response carries a body", path)
		}
		if n := read.Load(); n > maxProxyResponseBytes+1 {
			t.Errorf("%s: read %d body bytes, want at most %d", path, n, maxProxyResponseBytes+1)
		}
	}
}

func TestProxyService_Execute_ResponseAtLimit(t *testing.T) {
	svc, url, _ := newCountingProxy(t, maxProxyResponseBytes)

	resp, _, err := svc.Execute(context.Background(), &ProxyRequest{URL: url})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.Status, http.StatusOK)
	}
	if data, _ := resp.Data.(string); len(data) != maxProxyResponseBytes {
		t.Errorf("body length = %d, want %d", len(data), maxProxyResponseBytes)
	}
}
