package metadata

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Candidate order for a root identifier: the 1.0 literal form (path "/") first,
// the 1.1 draft form second, only on 404. A host-only identifier has one.
func TestFetchIssuerMetadata_RootSlashCandidates(t *testing.T) {
	for _, tc := range []struct {
		suffix string
		want   []string
	}{
		{"", []string{"/.well-known/openid-credential-issuer"}},
		{"/", []string{"/.well-known/openid-credential-issuer/", "/.well-known/openid-credential-issuer"}},
	} {
		var got []string
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, r.URL.Path)
			if r.URL.Path != "/.well-known/openid-credential-issuer" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"credential_issuer":"` + srv.URL + tc.suffix + `"}`))
		}))
		if _, err := fetchIssuerMetadata(context.Background(), srv.URL+tc.suffix, srv.Client()); err != nil {
			t.Fatalf("suffix %q: %v", tc.suffix, err)
		}
		srv.Close()
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("suffix %q: requests %v, want %v", tc.suffix, got, tc.want)
		}
	}
}

// An issuer with a path keeps that path after the well-known segment, with a
// terminating slash kept in the first (1.0 literal) request. RFC 8615 only
// defines the /.well-known/ namespace; the insertion rule is OpenID4VCI's.
func TestFetchIssuerMetadata_PathIssuerKeepsPath(t *testing.T) {
	var got []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path)
		_, _ = w.Write([]byte(`{"credential_issuer":"` + srv.URL + `/tenant/"}`))
	}))
	defer srv.Close()
	if _, err := fetchIssuerMetadata(context.Background(), srv.URL+"/tenant/", srv.Client()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"/.well-known/openid-credential-issuer/tenant/"}; !reflect.DeepEqual(got, want) {
		t.Errorf("requests %v, want %v", got, want)
	}
}

// 5xx on the first candidate is not retried against the second.
func TestFetchIssuerMetadata_NoFallbackOn5xx(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if _, err := fetchIssuerMetadata(context.Background(), srv.URL+"/tenant/", srv.Client()); err == nil || n != 1 {
		t.Fatalf("err=%v requests=%d", err, n)
	}
}

// Identity stays exact whichever candidate served the document: if /tenant/
// 404s and the stripped endpoint declares the other identifier, it is refused.
func TestFetchIssuerMetadata_FallbackCredentialIssuerMismatchRefused(t *testing.T) {
	for _, claimSuffix := range []string{"/tenant", "/tenant/x", ""} {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/openid-credential-issuer/tenant/" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"credential_issuer":"` + srv.URL + claimSuffix + `"}`))
		}))
		_, err := fetchIssuerMetadata(context.Background(), srv.URL+"/tenant/", srv.Client())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Errorf("claim %q: expected mismatch, got %v", claimSuffix, err)
		}
	}
}

// The literal candidate's document is checked too (no claim at all is refused).
func TestFetchIssuerMetadata_MissingCredentialIssuerRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := fetchIssuerMetadata(context.Background(), srv.URL+"/tenant/", srv.Client()); err == nil {
		t.Fatal("expected refusal")
	}
}

// jsonOfSize returns a JSON object of exactly n bytes that starts with prefix
// (an object opening such as `{"a":1,`).
func jsonOfSize(prefix string, n int) string {
	const head, tail = `"pad":"`, `"}`
	return prefix + head + strings.Repeat("a", n-len(prefix)-len(head)-len(tail)) + tail
}

func TestDecodeJSONBody_SizeLimit(t *testing.T) {
	var v map[string]interface{}
	if err := decodeJSONBody(strings.NewReader(jsonOfSize("{", maxResponseBodyBytes)), &v); err != nil {
		t.Errorf("body at the limit: %v", err)
	}
	err := decodeJSONBody(strings.NewReader(jsonOfSize("{", maxResponseBodyBytes+1)), &v)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("body over the limit: err = %v, want a size error", err)
	}
	// Whitespace after the value counts towards the limit.
	err = decodeJSONBody(strings.NewReader(`{"a":1}`+strings.Repeat(" ", maxResponseBodyBytes)), &v)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("small value with trailing whitespace over the limit: err = %v, want a size error", err)
	}
}

// Every remote metadata fetch refuses a response body over the limit.
func TestMetadataFetch_ResponseOverLimit(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(jsonOfSize(`{"credential_issuer":"`+srv.URL+`","iacas":[],`, maxResponseBodyBytes+1)))
	}))
	defer srv.Close()

	ctx := context.Background()
	_, issuerErr := fetchIssuerMetadata(ctx, srv.URL, srv.Client())
	_, iacaErr := fetchIACACertificates(ctx, srv.URL, srv.Client())
	_, verifierErr := fetchVerifierMetadata(ctx, srv.URL, srv.Client())
	for name, err := range map[string]error{"issuer": issuerErr, "iacas": iacaErr, "verifier": verifierErr} {
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Errorf("%s: err = %v, want a size error", name, err)
		}
	}
}

// The body of a non-200 response is quoted in the error up to maxErrorBodyBytes.
func TestMetadataFetch_ErrorBodyBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("e", 10*maxErrorBodyBytes)))
	}))
	defer srv.Close()

	ctx := context.Background()
	_, issuerErr := fetchIssuerMetadata(ctx, srv.URL, srv.Client())
	_, iacaErr := fetchIACACertificates(ctx, srv.URL, srv.Client())
	_, verifierErr := fetchVerifierMetadata(ctx, srv.URL, srv.Client())
	for name, err := range map[string]error{"issuer": issuerErr, "iacas": iacaErr, "verifier": verifierErr} {
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if n := strings.Count(err.Error(), "e"); n > maxErrorBodyBytes+16 {
			t.Errorf("%s: error quotes %d body bytes, want at most %d", name, n, maxErrorBodyBytes)
		}
	}
}
