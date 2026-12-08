package trust

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFetchJWKS_SizeLimit(t *testing.T) {
	const head, tail = `{"keys":[],"pad":"`, `"}`
	var size atomic.Int64
	size.Store(maxJWKSBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(head + strings.Repeat("a", int(size.Load())-len(head)-len(tail)) + tail))
	}))
	defer srv.Close()

	if _, err := FetchJWKS(context.Background(), srv.URL, srv.Client()); err != nil {
		t.Errorf("JWKS at the limit: %v", err)
	}

	size.Store(maxJWKSBytes + 1)
	_, err := FetchJWKS(context.Background(), srv.URL, srv.Client())
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("JWKS over the limit: err = %v, want a size error", err)
	}
}

// Whitespace after the JWKS counts towards the limit.
func TestFetchJWKS_TrailingDataCountsTowardsLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}` + strings.Repeat(" ", maxJWKSBytes)))
	}))
	defer srv.Close()

	_, err := FetchJWKS(context.Background(), srv.URL, srv.Client())
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("small JWKS with trailing whitespace over the limit: err = %v, want a size error", err)
	}
}
