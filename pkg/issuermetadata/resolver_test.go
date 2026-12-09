package issuermetadata

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

func newTestResolver(t *testing.T) *Resolver {
	t.Helper()
	r, err := New(Config{HTTPClient: testHTTPClient(),
		CacheTTL:     5 * time.Minute,
		AllowHTTP:    true,
		MetadataType: MetadataTypeAny, // one request, no staging
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return r
}

// newTestResolverPreferSigned returns a resolver with the default staged
// prefer-signed policy.
// signedFixtureID is the identifier baked into the signed fixtures; the
// identity check is exact, so those tests resolve this identifier and a
// transport sends the request to the httptest server.
const signedFixtureID = "https://issuer.example.com"

func fixtureClient(srv *httptest.Server) *http.Client {
	target := strings.TrimPrefix(srv.URL, "http://")
	return &http.Client{Timeout: 10 * time.Second, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "issuer.example.com" {
			return http.DefaultTransport.RoundTrip(r)
		}
		r2 := r.Clone(r.Context())
		r2.URL.Scheme, r2.URL.Host = "http", target
		return http.DefaultTransport.RoundTrip(r2)
	})}
}

func newFixtureResolver(t *testing.T, srv *httptest.Server, _ Config) *Resolver {
	t.Helper()
	r, err := New(Config{HTTPClient: fixtureClient(srv), CacheTTL: 5 * time.Minute, AllowHTTP: true, MetadataType: MetadataTypeAny})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func newTestResolverPreferSigned(t *testing.T) *Resolver {
	t.Helper()
	r, err := New(Config{HTTPClient: testHTTPClient(),
		CacheTTL:     5 * time.Minute,
		AllowHTTP:    true,
		MetadataType: MetadataTypePreferSigned,
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return r
}

// newTestKey returns a fresh ECDSA P-256 key pair and its public JWK for test use.
func newTestKey(t *testing.T) (*ecdsa.PrivateKey, jose.JSONWebKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	pubJWK := jose.JSONWebKey{Key: priv.Public(), Algorithm: string(jose.ES256), Use: "sig"}
	return priv, pubJWK
}

// signClaims signs the given claims as a compact JWS using ES256.
func signClaims(t *testing.T, priv *ecdsa.PrivateKey, claims map[string]interface{}) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshaling claims: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWS: %v", err)
	}
	return compact
}

// inlineJWKS returns the JSON-marshaled JWKS containing just the given public JWK.
func inlineJWKS(t *testing.T, pub jose.JSONWebKey) map[string]interface{} {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
	if err != nil {
		t.Fatalf("marshaling JWKS: %v", err)
	}
	var jwksMap map[string]interface{}
	if err := json.Unmarshal(b, &jwksMap); err != nil {
		t.Fatalf("unmarshaling JWKS: %v", err)
	}
	return jwksMap
}

// TestResolve_NoSignedMetadata verifies that plain (unsigned) metadata is
// returned as-is when signed_metadata is absent.
func TestResolve_NoSignedMetadata(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"credential_issuer": server.URL,
		})
	}))
	defer server.Close()

	r := newTestResolver(t)
	got, err := r.Resolve(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if got["credential_issuer"] != server.URL {
		t.Errorf("credential_issuer: got %v", got["credential_issuer"])
	}
}

// TestResolve_CredentialIssuerMismatch verifies that a plain-JSON metadata
// document whose credential_issuer claim does not match the requested issuer
// URL is rejected (M-5 fix: bind unsigned metadata to the requested issuer).
func TestResolve_CredentialIssuerMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"credential_issuer": "https://attacker.example.com",
		})
	}))
	defer server.Close()

	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Fatal("expected error for credential_issuer mismatch, got nil")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Errorf("expected 'does not match' in error, got: %v", err)
	}
}

// TestResolve_CredentialIssuerMissing verifies that a plain-JSON metadata
// document with no credential_issuer claim at all is rejected.
func TestResolve_CredentialIssuerMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"credential_endpoint": "https://issuer.example.com/credential",
		})
	}))
	defer server.Close()

	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Fatal("expected error for missing credential_issuer claim, got nil")
	}
	if !strings.Contains(err.Error(), "credential_issuer") {
		t.Errorf("expected 'credential_issuer' in error, got: %v", err)
	}
}

// TestResolve_SignedMetadata_InlineJWKS verifies that when signed_metadata is
// present with an inline JWKS, the JWT signature is validated and the JWT
// payload claims are returned as the authoritative metadata.
func TestResolve_SignedMetadata_InlineJWKS(t *testing.T) {
	priv, pub := newTestKey(t)

	// JWT claims are the authoritative metadata.
	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"credential_configurations_supported": map[string]interface{}{
			"UniversityDegree": map[string]interface{}{"format": "vc+sd-jwt"},
		},
	}
	token := signClaims(t, priv, jwtClaims)

	// Outer document includes the inline JWKS and signed_metadata.
	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	got, err := newFixtureResolver(t, server, Config{}).Resolve(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	// Authoritative claim comes from the JWT payload.
	if got["credential_issuer"] != "https://issuer.example.com" {
		t.Errorf("credential_issuer from JWT claims: got %v", got["credential_issuer"])
	}
	// signed_metadata is preserved as the original compact JWS string.
	if got["signed_metadata"] != token {
		t.Errorf("signed_metadata not preserved: got %v", got["signed_metadata"])
	}
	// JWT payload claim is returned.
	if _, ok := got["credential_configurations_supported"]; !ok {
		t.Error("credential_configurations_supported not found in JWT payload claims")
	}
}

// TestResolve_SignedMetadata_JWKSURI verifies that when signed_metadata is
// present and the outer metadata only has jwks_uri (no inline jwks), the
// resolver fetches the JWKS, validates the signature, and returns JWT claims.
func TestResolve_SignedMetadata_JWKSURI(t *testing.T) {
	priv, pub := newTestKey(t)

	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	}
	token := signClaims(t, priv, jwtClaims)

	jwksBody, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
	if err != nil {
		t.Fatalf("marshaling JWKS: %v", err)
	}

	var jwksServer *httptest.Server
	jwksServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jwksBody) //nolint:errcheck
	}))
	defer jwksServer.Close()

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks_uri":          jwksServer.URL + "/jwks",
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	got, err := newFixtureResolver(t, server, Config{}).Resolve(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if got["credential_issuer"] != "https://issuer.example.com" {
		t.Errorf("credential_issuer: got %v", got["credential_issuer"])
	}
	if got["signed_metadata"] != token {
		t.Errorf("signed_metadata not preserved: got %v", got["signed_metadata"])
	}
}

// TestResolve_SignedMetadata_InvalidSignature verifies that a signed_metadata
// JWT with a signature that does not match the JWKS is rejected with an error.
func TestResolve_SignedMetadata_InvalidSignature(t *testing.T) {
	priv, _ := newTestKey(t)
	_, differentPub := newTestKey(t) // a different key — wrong public key

	jwtClaims := map[string]interface{}{"credential_issuer": "https://issuer.example.com"}
	token := signClaims(t, priv, jwtClaims)

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, differentPub), // wrong key
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	_, err := newTestResolver(t).Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for invalid signed_metadata signature, got nil")
	}
}

// TestResolve_SignedMetadata_NoJWKS verifies that when signed_metadata is
// present but the metadata has neither jwks nor jwks_uri, an error is returned.
func TestResolve_SignedMetadata_NoJWKS(t *testing.T) {
	priv, _ := newTestKey(t)
	token := signClaims(t, priv, map[string]interface{}{"credential_issuer": "https://issuer.example.com"})

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"signed_metadata":   token,
		// no jwks or jwks_uri, and no x5c in JWT header
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	_, err := newTestResolver(t).Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error when signed_metadata has no JWKS and no x5c header, got nil")
	}
}

// TestResolve_SignedMetadata_X5CFallback verifies that when signed_metadata is
// present and the outer metadata has no jwks/jwks_uri, the resolver falls back
// to extracting the signing key from the JWT's x5c header.
func TestResolve_SignedMetadata_X5CFallback(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"credential_configurations_supported": map[string]interface{}{
			"PID": map[string]interface{}{"format": "dc+sd-jwt"},
		},
	}
	// Sign with x5c in header and typ=JWT
	token := signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "JWT", jwtClaims)

	// Outer metadata has signed_metadata but no jwks or jwks_uri
	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	got, err := newFixtureResolver(t, server, Config{}).Resolve(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	// Authoritative claim comes from the JWT payload.
	if got["credential_issuer"] != "https://issuer.example.com" {
		t.Errorf("credential_issuer: got %v", got["credential_issuer"])
	}
	// signed_metadata is preserved.
	if got["signed_metadata"] != token {
		t.Errorf("signed_metadata not preserved")
	}
	// JWT payload claim is returned.
	if _, ok := got["credential_configurations_supported"]; !ok {
		t.Error("credential_configurations_supported not found in JWT payload claims")
	}
}

// TestResolve_SignedMetadata_KIDSelection verifies that when the JWT header
// carries a kid, only the matching key in the JWKS is used for verification
// (the JWKS may contain additional keys for other purposes).
func TestResolve_SignedMetadata_KIDSelection(t *testing.T) {
	priv, pub := newTestKey(t)
	pub.KeyID = "sig-2024"
	_, unrelatedPub := newTestKey(t) // an unrelated key in the JWKS
	unrelatedPub.KeyID = "enc-2024"

	// Build JWKS with both keys; sign with the specific kid.
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{unrelatedPub, pub}})
	if err != nil {
		t.Fatalf("marshaling JWKS: %v", err)
	}
	var jwksMap map[string]interface{}
	if err := json.Unmarshal(b, &jwksMap); err != nil {
		t.Fatalf("unmarshaling JWKS: %v", err)
	}

	// Sign with the private key carrying kid="sig-2024".
	signingKey := jose.SigningKey{Algorithm: jose.ES256, Key: &jose.JSONWebKey{Key: priv, KeyID: "sig-2024"}}
	signer, err := jose.NewSigner(signingKey, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	payload, err := json.Marshal(map[string]interface{}{"credential_issuer": "https://issuer.example.com"})
	if err != nil {
		t.Fatalf("marshaling payload: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing: %v", err)
	}

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              jwksMap,
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	got, err := newFixtureResolver(t, server, Config{}).Resolve(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if got["credential_issuer"] != "https://issuer.example.com" {
		t.Errorf("credential_issuer: got %v", got["credential_issuer"])
	}
	if got["signed_metadata"] != token {
		t.Errorf("signed_metadata not preserved: got %v", got["signed_metadata"])
	}
}

func TestResolve_Cached(t *testing.T) {
	calls := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": server.URL}) //nolint:errcheck
	}))
	defer server.Close()

	r := newTestResolver(t)

	if _, err := r.Resolve(context.Background(), server.URL); err != nil {
		t.Fatalf("first Resolve() error: %v", err)
	}
	if _, err := r.Resolve(context.Background(), server.URL); err != nil {
		t.Fatalf("second Resolve() error: %v", err)
	}
	if calls != 1 {
		t.Errorf("expected 1 HTTP request, got %d", calls)
	}
}

// candidateServer serves metadata per request path. status maps a path to an
// HTTP status (default 200); docIssuer maps a path to the credential_issuer it
// declares (default: the identifier given by want).
type candidateServer struct {
	*httptest.Server
	paths  []string
	status map[string]int
	claim  map[string]string
}

func newCandidateServer(t *testing.T) *candidateServer {
	t.Helper()
	cs := &candidateServer{status: map[string]int{}, claim: map[string]string{}}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.paths = append(cs.paths, r.URL.EscapedPath())
		if st, ok := cs.status[r.URL.EscapedPath()]; ok && st != 200 {
			w.WriteHeader(st)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": cs.claim[r.URL.EscapedPath()]}) //nolint:errcheck
	}))
	t.Cleanup(cs.Close)
	return cs
}

const wk = "/.well-known/openid-credential-issuer"

// Issue 505 (OIDF conformance suite): the identifier keeps its trailing slash
// in the first request (OpenID4VCI 1.0 section 12.2.2 literal), a 200 is used
// and there is no second request.
func TestResolve_Conformance505_LiteralFormFirstNoFallback(t *testing.T) {
	cs := newCandidateServer(t)
	id := cs.URL + "/test/a/siros-wallet-vci-test-tecca-1/"
	cs.claim[wk+"/test/a/siros-wallet-vci-test-tecca-1/"] = id
	if _, err := newTestResolver(t).Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cs.paths, []string{wk + "/test/a/siros-wallet-vci-test-tecca-1/"}) {
		t.Fatalf("requests = %v", cs.paths)
	}
}

// 404 on the literal form falls back to the 1.1 draft form; its document is
// checked exactly like any other.
func TestResolve_404FallsBackToStrippedForm(t *testing.T) {
	cs := newCandidateServer(t)
	id := cs.URL + "/tenant/"
	cs.status[wk+"/tenant/"] = 404
	cs.claim[wk+"/tenant"] = id
	if _, err := newTestResolver(t).Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cs.paths, []string{wk + "/tenant/", wk + "/tenant"}) {
		t.Fatalf("requests = %v", cs.paths)
	}
}

func TestResolve_404OnBothIsAnError(t *testing.T) {
	cs := newCandidateServer(t)
	id := cs.URL + "/tenant/"
	cs.status[wk+"/tenant/"] = 404
	cs.status[wk+"/tenant"] = 404
	_, err := newTestResolver(t).Resolve(context.Background(), id)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected HTTP 404 error, got %v", err)
	}
	if len(cs.paths) != 2 {
		t.Fatalf("requests = %v", cs.paths)
	}
}

// Only 404 falls back: 5xx and other statuses are terminal after one request.
func TestResolve_NoFallbackOnOtherStatuses(t *testing.T) {
	for _, st := range []int{500, 502, 503, 401, 403, 410} {
		cs := newCandidateServer(t)
		id := cs.URL + "/tenant/"
		cs.status[wk+"/tenant/"] = st
		cs.claim[wk+"/tenant"] = id
		if _, err := newTestResolver(t).Resolve(context.Background(), id); err == nil {
			t.Fatalf("status %d: expected error", st)
		}
		if len(cs.paths) != 1 {
			t.Fatalf("status %d: fallback must not happen, requests = %v", st, cs.paths)
		}
	}
}

// A document whose credential_issuer differs by the slash is refused, whichever
// candidate URL served it, and no other form is tried to find a match.
func TestResolve_CredentialIssuerMismatchRefusedForEitherURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		idSlash bool
		claim   func(id string) string
		serve   string // path served with 200; the literal form 404s when it is "stripped"
	}{
		{"literal form, id has slash, claim without", true, func(id string) string { return strings.TrimSuffix(id, "/") }, "literal"},
		{"literal form, id without slash, claim with", false, func(id string) string { return id + "/" }, "literal"},
		{"fallback form, claim differs from slashed id", true, func(id string) string { return id + "x" }, "stripped"},
		{"fallback form, claim without slash vs slashed id", true, func(id string) string { return strings.TrimSuffix(id, "/") }, "stripped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := newCandidateServer(t)
			id := cs.URL + "/tenant"
			if tc.idSlash {
				id += "/"
			}
			lit := wk + "/tenant"
			if tc.idSlash {
				lit += "/"
			}
			if tc.serve == "stripped" {
				cs.status[lit] = 404
				cs.claim[wk+"/tenant"] = tc.claim(id)
			} else {
				cs.claim[lit] = tc.claim(id)
			}
			_, err := newTestResolver(t).Resolve(context.Background(), id)
			if err == nil || !strings.Contains(err.Error(), "does not match") {
				t.Fatalf("expected credential_issuer mismatch, got %v", err)
			}
			want := 1
			if tc.serve == "stripped" {
				want = 2
			}
			if len(cs.paths) != want {
				t.Fatalf("a mismatch must not trigger another lookup: %v", cs.paths)
			}
		})
	}
}

func TestResolve_CandidatePaths(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		want       []string
	}{
		{"no path", "", []string{wk}},
		{"bare root slash", "/", []string{wk + "/", wk}},
		{"path", "/tenant", []string{wk + "/tenant"}},
		{"percent-encoded", "/a%2Fb/", []string{wk + "/a%2Fb/", wk + "/a%2Fb"}},
		{"repeated slash", "/t//", []string{wk + "/t//", wk + "/t/"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := newCandidateServer(t)
			for _, p := range tc.want {
				cs.status[p] = 404
			}
			// Every candidate 404s: the requests made are exactly the candidates, in order.
			_, _ = newTestResolver(t).Resolve(context.Background(), cs.URL+tc.path)
			if !reflect.DeepEqual(cs.paths, tc.want) {
				t.Fatalf("requests = %v, want %v", cs.paths, tc.want)
			}
		})
	}
}

// One cache entry per identifier as received, regardless of which URL served
// it; "x" and "x/" are different identifiers.
func TestResolve_CacheIsolationPathSpellings(t *testing.T) {
	cs := newCandidateServer(t)
	a, b := cs.URL+"/x", cs.URL+"/x/"
	cs.claim[wk+"/x"] = a
	cs.status[wk+"/x/"] = 404 // b falls back to wk/x, whose claim is a: refused for b
	res := newTestResolver(t)
	if _, err := res.Resolve(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if _, err := res.Resolve(context.Background(), b); err == nil {
		t.Fatal("b must not be served from a's cache entry or accept a's document")
	}
	r, err := res.ResolveWithInfo(context.Background(), a)
	if err != nil || !r.Cached {
		t.Fatalf("a should still be cached: %v", err)
	}
	// Fallback success is cached under the identifier as received.
	cs2 := newCandidateServer(t)
	id := cs2.URL + "/t/"
	cs2.status[wk+"/t/"] = 404
	cs2.claim[wk+"/t"] = id
	res2 := newTestResolver(t)
	for i := 0; i < 2; i++ {
		if _, err := res2.Resolve(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if len(cs2.paths) != 2 {
		t.Fatalf("second Resolve must be a cache hit: %v", cs2.paths)
	}
}

func TestResolve_RejectsHTTPByDefault(t *testing.T) {
	r, _ := New(Config{HTTPClient: testHTTPClient()}) // AllowHTTP = false
	_, err := r.Resolve(context.Background(), "http://issuer.example.com")
	if err == nil {
		t.Error("expected error for HTTP URL, got nil")
	}
}

func TestResolve_RejectsNonHTTPScheme(t *testing.T) {
	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), "ftp://issuer.example.com")
	if err == nil {
		t.Error("expected error for ftp:// URL, got nil")
	}
}

func TestResolve_RejectsMissingHost(t *testing.T) {
	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), "https://")
	if err == nil {
		t.Error("expected error for URL without host, got nil")
	}
}

func TestResolve_RejectsInvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("not json")) //nolint:errcheck
	}))
	defer server.Close()

	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for invalid JSON response")
	}
}

func TestResolve_RejectsNonOKStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	r := newTestResolver(t)
	_, err := r.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for HTTP 404 response")
	}
}

// TestResolve_SignedNotAcceptable_FallsBackToUnsignedJSON covers issuers that
// reject the application/jwt Accept with 406 instead of serving the acceptable
// JSON representation: the resolver retries once requesting unsigned JSON.
func TestResolve_SignedNotAcceptable_FallsBackToUnsignedJSON(t *testing.T) {
	var attempts int
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if strings.HasPrefix(r.Header.Get("Accept"), "application/jwt") {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": server.URL}) //nolint:errcheck
	}))
	defer server.Close()

	r := newTestResolverPreferSigned(t)
	res, err := r.ResolveWithInfo(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("expected unsigned fallback to succeed, got error: %v", err)
	}
	if attempts != 2 {
		t.Errorf("expected 2 requests (signed rejected, unsigned retry), got %d", attempts)
	}
	if res.Signed {
		t.Error("fallback result must be reported as unsigned")
	}
	if res.Metadata["credential_issuer"] != server.URL {
		t.Errorf("unexpected metadata: %v", res.Metadata)
	}
}

// TestResolve_SignedNotAcceptable_BothFail verifies the unsigned retry is not
// infinite: when the issuer 406s both representations, the error surfaces.
func TestResolve_SignedNotAcceptable_BothFail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotAcceptable)
	}))
	defer server.Close()

	r := newTestResolverPreferSigned(t)
	if _, err := r.Resolve(context.Background(), server.URL); err == nil {
		t.Error("expected error when both signed and unsigned requests return 406")
	}
}

// TestResolve_PreferUnsigned_RetriesSignedOn406 verifies that when unsigned
// metadata is preferred and the issuer 406s the JSON request, the resolver
// retries once with application/jwt before surfacing the error.
func TestResolve_PreferUnsigned_RetriesSignedOn406(t *testing.T) {
	var accepts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepts = append(accepts, r.Header.Get("Accept"))
		w.WriteHeader(http.StatusNotAcceptable)
	}))
	defer server.Close()

	r, err := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true, MetadataType: MetadataTypePreferUnsigned})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := r.Resolve(context.Background(), server.URL); err == nil {
		t.Error("expected error when both representations return 406")
	}
	if len(accepts) != 2 {
		t.Fatalf("expected 2 requests (json then signed retry), got %d: %v", len(accepts), accepts)
	}
	if accepts[0] != "application/json" || accepts[1] != "application/jwt" {
		t.Errorf("unexpected Accept sequence: %v", accepts)
	}
}

// TestResolve_NotAcceptable_RetriesOtherRepresentation verifies that with the
// fallback on, a 406 on the preferred representation triggers exactly one retry
// with the other media type (#371).
func TestResolve_NotAcceptable_RetriesOtherRepresentation(t *testing.T) {
	var accepts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepts = append(accepts, r.Header.Get("Accept"))
		w.WriteHeader(http.StatusNotAcceptable)
	}))
	defer server.Close()

	r := newTestResolverPreferSigned(t)
	if _, err := r.Resolve(context.Background(), server.URL); err == nil {
		t.Error("expected error for 406 on both representations")
	}
	if len(accepts) != 2 || accepts[0] != "application/jwt" || accepts[1] != "application/json" {
		t.Errorf("a 406 must trigger exactly one retry with the other media type; got %v", accepts)
	}
}

// TestResolve_TerminalStatuses_NoRetry verifies statuses that are not a
// 406 are terminal even with the fallback on: other 4xx (400, 401, 403, 404,
// 415, 451), 429 (a retry only adds load), redirects without a Location, and 5xx.
func TestResolve_TerminalStatuses_NoRetry(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 415, 429, 451, 500, 502, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var attempts int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				w.WriteHeader(status)
			}))
			defer server.Close()

			r := newTestResolverPreferSigned(t)
			if _, err := r.Resolve(context.Background(), server.URL); err == nil {
				t.Errorf("expected error for %d", status)
			}
			if attempts != 1 {
				t.Errorf("%d must not trigger a retry; got %d requests", status, attempts)
			}
		})
	}
}

// TestResolve_ClientErrorThenOK_Succeeds verifies the point of the fallback: a
// 406 on the first representation followed by 200 on the second resolves.
func TestResolve_NotAcceptableThenOK_Succeeds(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Header.Get("Accept") == "application/jwt" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"credential_issuer":"` + "http://" + r.Host + `","credential_endpoint":"http://x/c"}`))
	}))
	defer server.Close()

	r := newTestResolverPreferSigned(t)
	if _, err := r.Resolve(context.Background(), server.URL); err != nil {
		t.Fatalf("expected the unsigned retry to succeed, got %v", err)
	}
	if attempts != 2 {
		t.Errorf("expected 2 requests, got %d", attempts)
	}
}

func TestResolve_CacheTTLExpiry(t *testing.T) {
	calls := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{ //nolint:errcheck
			"credential_issuer": server.URL,
			"call":              calls,
		})
	}))
	defer server.Close()

	r, _ := New(Config{HTTPClient: testHTTPClient(),
		CacheTTL:  1 * time.Millisecond, // very short TTL
		AllowHTTP: true,
	})

	if _, err := r.Resolve(context.Background(), server.URL); err != nil {
		t.Fatalf("first Resolve() error: %v", err)
	}

	time.Sleep(5 * time.Millisecond) // let TTL expire

	if _, err := r.Resolve(context.Background(), server.URL); err != nil {
		t.Fatalf("second Resolve() error: %v", err)
	}

	if calls != 2 {
		t.Errorf("expected 2 HTTP requests after TTL expiry, got %d", calls)
	}
}

// mockTrustEvaluator implements TrustEvaluator for testing.
type mockTrustEvaluator struct {
	decision bool
	err      error
	requests []*authzen.EvaluationRequest
}

func (m *mockTrustEvaluator) Evaluate(_ context.Context, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	m.requests = append(m.requests, req)
	if m.err != nil {
		return nil, m.err
	}
	resp := &authzen.EvaluationResponse{Decision: m.decision}
	if !m.decision {
		resp.Context = &authzen.EvaluationResponseContext{
			Reason: map[string]interface{}{"error": "not trusted"},
		}
	}
	return resp, nil
}

// newTestCert creates a self-signed X.509 certificate for the given key.
func newTestCert(t *testing.T, priv *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("creating test certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parsing test certificate: %v", err)
	}
	return cert
}

// signClaimsWithX5C signs claims as a compact JWS with x5c header.
func signClaimsWithX5C(t *testing.T, priv *ecdsa.PrivateKey, certs []*x509.Certificate, typ string, claims map[string]interface{}) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	// Add x5c header
	b64Certs := make([]interface{}, len(certs))
	for i, cert := range certs {
		b64Certs[i] = base64.StdEncoding.EncodeToString(cert.Raw)
	}
	opts = opts.WithHeader("x5c", b64Certs)

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		opts,
	)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshaling claims: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWS: %v", err)
	}
	return compact
}

// TestResolveWithInfo_Validated_SignedMetadata verifies that ResolveWithInfo
// reports Validated=true when signed_metadata is present, valid, and a
// TrustEvaluator is configured that approves the signer.
func TestResolveWithInfo_Validated_SignedMetadata(t *testing.T) {
	priv, pub := newTestKey(t)
	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	}
	token := signClaims(t, priv, jwtClaims)

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	evaluator := &mockTrustEvaluator{decision: true}
	resolver, _ := New(Config{HTTPClient: fixtureClient(server),
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})
	result, err := resolver.ResolveWithInfo(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("ResolveWithInfo() error: %v", err)
	}
	if !result.Validated {
		t.Error("expected Validated=true for signed_metadata response with TrustEvaluator")
	}
}

// TestResolveWithInfo_NotValidated_SignedWithoutEvaluator verifies that
// Validated=false when signed_metadata is present but no TrustEvaluator is configured.
func TestResolveWithInfo_NotValidated_SignedWithoutEvaluator(t *testing.T) {
	priv, pub := newTestKey(t)
	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	}
	token := signClaims(t, priv, jwtClaims)

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	result, err := newFixtureResolver(t, server, Config{}).ResolveWithInfo(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("ResolveWithInfo() error: %v", err)
	}
	if result.Validated {
		t.Error("expected Validated=false for signed_metadata without TrustEvaluator")
	}
}

// TestResolveWithInfo_NotValidated_UnsignedJSON verifies that ResolveWithInfo
// reports Validated=false for plain unsigned JSON.
func TestResolveWithInfo_NotValidated_UnsignedJSON(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": server.URL}) //nolint:errcheck
	}))
	defer server.Close()

	result, err := newTestResolver(t).ResolveWithInfo(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("ResolveWithInfo() error: %v", err)
	}
	if result.Validated {
		t.Error("expected Validated=false for unsigned JSON response")
	}
}

// TestResolve_ApplicationJWT_WithX5C tests the application/jwt Content-Type
// response path with x5c certificate chain in the JOSE header.
func TestResolve_ApplicationJWT_WithX5C(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	evaluator := &mockTrustEvaluator{decision: true}

	// We need the server URL for the sub claim, so create server first with a handler
	// that will be set after we know the URL.
	var token string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	// Now create the token with sub matching the test server URL
	claims := map[string]interface{}{
		"credential_issuer": server.URL,
		"sub":               server.URL,
		"iat":               time.Now().Unix(),
	}
	token = signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", claims)

	resolver, err := New(Config{HTTPClient: testHTTPClient(),
		CacheTTL:       5 * time.Minute,
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	result, err := resolver.ResolveWithInfo(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("ResolveWithInfo() error: %v", err)
	}
	if !result.Validated {
		t.Error("expected Validated=true for application/jwt response")
	}
	if result.Metadata["sub"] != server.URL {
		t.Errorf("expected sub=%q, got %v", server.URL, result.Metadata["sub"])
	}

	// Verify trust evaluator was called with x5c
	if len(evaluator.requests) != 1 {
		t.Fatalf("expected 1 trust evaluation request, got %d", len(evaluator.requests))
	}
	req := evaluator.requests[0]
	if req.Resource.Type != "x5c" {
		t.Errorf("expected resource.type=x5c, got %q", req.Resource.Type)
	}
	if req.Action == nil || req.Action.Name != "credential-issuer" {
		t.Error("expected action.name=credential-issuer")
	}
}

// TestResolve_ApplicationJWT_TrustEvaluatorRejects tests that when the trust
// evaluator rejects the signer, the metadata is not returned.
func TestResolve_ApplicationJWT_TrustEvaluatorRejects(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	evaluator := &mockTrustEvaluator{decision: false}

	var token string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	claims := map[string]interface{}{
		"credential_issuer": server.URL,
		"sub":               server.URL,
		"iat":               time.Now().Unix(),
	}
	token = signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", claims)

	resolver, _ := New(Config{HTTPClient: testHTTPClient(),
		CacheTTL:       5 * time.Minute,
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})

	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error when trust evaluator rejects signer")
	}
	if !strings.Contains(err.Error(), "not trusted") {
		t.Errorf("expected 'not trusted' in error, got: %v", err)
	}
}

// TestResolve_ApplicationJWT_WrongTyp tests that a JWT with wrong typ header is rejected.
func TestResolve_ApplicationJWT_WrongTyp(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	issuerURL := "https://issuer.example.com"
	claims := map[string]interface{}{
		"credential_issuer": issuerURL,
		"sub":               issuerURL,
		"iat":               time.Now().Unix(),
	}
	// Wrong typ
	token := signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "JWT", claims)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(),
		AllowHTTP: true,
	})

	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for wrong typ header")
	}
	if !strings.Contains(err.Error(), "openidvci-issuer-metadata+jwt") {
		t.Errorf("expected typ error message, got: %v", err)
	}
}

// TestResolve_ApplicationJWT_MissingSub tests that a JWT without sub claim is rejected.
func TestResolve_ApplicationJWT_MissingSub(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	claims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		// missing "sub"
		"iat": time.Now().Unix(),
	}
	token := signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", claims)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for missing sub claim")
	}
}

// TestResolve_ApplicationJWT_SubMismatch tests that a JWT with sub not matching issuer URL is rejected.
func TestResolve_ApplicationJWT_SubMismatch(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	claims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"sub":               "https://different.example.com",
		"iat":               time.Now().Unix(),
	}
	token := signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", claims)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for sub mismatch")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Errorf("expected sub mismatch error, got: %v", err)
	}
}

// TestResolve_ApplicationJWT_MissingIat tests that a JWT without iat claim is rejected.
func TestResolve_ApplicationJWT_MissingIat(t *testing.T) {
	priv, _ := newTestKey(t)
	cert := newTestCert(t, priv)

	claims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"sub":               "https://issuer.example.com",
		// missing "iat"
	}
	token := signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", claims)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for missing iat claim")
	}
}

// TestResolve_SignedMetadata_TrustEvaluatorCalled verifies that the trust evaluator
// is called for the legacy signed_metadata field in JSON responses.
func TestResolve_SignedMetadata_TrustEvaluatorCalled(t *testing.T) {
	priv, pub := newTestKey(t)
	jwtClaims := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	}
	token := signClaims(t, priv, jwtClaims)

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	evaluator := &mockTrustEvaluator{decision: true}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: fixtureClient(server),
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})

	_, err := resolver.Resolve(context.Background(), signedFixtureID)
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	// Trust evaluator should have been called with jwk type
	// (legacy signed_metadata uses JWKS keys, not x5c)
	if len(evaluator.requests) != 1 {
		t.Fatalf("expected 1 trust evaluation request, got %d", len(evaluator.requests))
	}
	req := evaluator.requests[0]
	if req.Resource.Type != "jwk" {
		t.Errorf("expected resource.type=jwk, got %q", req.Resource.Type)
	}
}

// TestResolve_SignedMetadata_TrustEvaluatorRejects verifies that when the trust
// evaluator rejects the signer of signed_metadata, an error is returned.
func TestResolve_SignedMetadata_TrustEvaluatorRejects(t *testing.T) {
	priv, pub := newTestKey(t)
	token := signClaims(t, priv, map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	})

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	evaluator := &mockTrustEvaluator{decision: false}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(),
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})

	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error when trust evaluator rejects signer")
	}
}

// TestResolve_AcceptHeader verifies the Accept header is sent correctly.
func TestResolve_AcceptHeader(t *testing.T) {
	var acceptHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acceptHeader = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": "https://test.com"}) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	resolver.Resolve(context.Background(), server.URL) //nolint:errcheck

	// Default is prefer-signed: the first request advertises only
	// application/jwt. Unsigned JSON is requested separately, only after a 406.
	if acceptHeader != "application/jwt" {
		t.Errorf("expected preferred Accept header application/jwt, got %q", acceptHeader)
	}
}

// TestResolve_UnsupportedContentType verifies that unsupported Content-Types are rejected.
func TestResolve_UnsupportedContentType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>not metadata</html>")
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error for unsupported Content-Type")
	}
	if !strings.Contains(err.Error(), "unsupported Content-Type") {
		t.Errorf("expected Content-Type error, got: %v", err)
	}
}

// TestResolve_TrustEvaluatorError verifies that trust evaluator errors propagate.
func TestResolve_TrustEvaluatorError(t *testing.T) {
	priv, pub := newTestKey(t)
	token := signClaims(t, priv, map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
	})

	outer := map[string]interface{}{
		"credential_issuer": "https://issuer.example.com",
		"jwks":              inlineJWKS(t, pub),
		"signed_metadata":   token,
	}

	evaluator := &mockTrustEvaluator{err: fmt.Errorf("trust engine unavailable")}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()

	resolver, _ := New(Config{HTTPClient: testHTTPClient(),
		AllowHTTP:      true,
		TrustEvaluator: evaluator,
	})

	_, err := resolver.Resolve(context.Background(), server.URL)
	if err == nil {
		t.Error("expected error when trust evaluator returns error")
	}
	if !strings.Contains(err.Error(), "trust engine unavailable") {
		t.Errorf("expected propagated error, got: %v", err)
	}
}

// The fallback is on by default (#371): a resolver built without saying so
// retries the other media type after a 406.
func TestResolve_FallbackOnByDefault(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusNotAcceptable)
	}))
	defer server.Close()

	r, err := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Resolve(context.Background(), server.URL)
	if attempts != 2 {
		t.Errorf("default must retry once after a 406; got %d requests", attempts)
	}
}

// OpenID4VCI 1.0 section 12.2.4: credential_issuer MUST be identical to the
// Credential Issuer Identifier, simple string comparison, no normalisation.
// A root slash on either side is therefore a mismatch, in both directions.
func TestResolve_CredentialIssuerExactComparison(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reqSlash  bool
		declSlash bool
		ok        bool
	}{
		{"neither slash", false, false, true},
		{"both slash", true, true, true},
		{"requested only", true, false, false},
		{"declared only", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := server.URL
				if tc.declSlash {
					id += "/"
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"credential_issuer": id}) //nolint:errcheck
			}))
			defer server.Close()
			req := server.URL
			if tc.reqSlash {
				req += "/"
			}
			_, err := newTestResolver(t).Resolve(context.Background(), req)
			if tc.ok && err != nil {
				t.Fatalf("Resolve(%q) error: %v", req, err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "does not match")) {
				t.Fatalf("Resolve(%q) must refuse a differing slash, got %v", req, err)
			}
		})
	}
}

func TestResolve_CredentialIssuerPathSlashExact(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": server.URL + "/tenant"}) //nolint:errcheck
	}))
	defer server.Close()
	_, err := newTestResolver(t).Resolve(context.Background(), server.URL+"/tenant/")
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected mismatch for differing path slash, got %v", err)
	}
}

// credential_issuer and the signed-metadata sub are compared exactly.
func TestValidateIssuerClaims_Exact(t *testing.T) {
	cases := []struct {
		claim, issuer string
		ok            bool
	}{
		{"https://i.example.com", "https://i.example.com", true},
		{"https://i.example.com/", "https://i.example.com/", true},
		{"https://i.example.com/", "https://i.example.com", false},
		{"https://i.example.com", "https://i.example.com/", false},
		{"https://i.example.com/t", "https://i.example.com/t/", false},
		{"https://i.example.com/t/", "https://i.example.com/t", false},
		{"HTTPS://i.example.com", "https://i.example.com", false},
	}
	for _, c := range cases {
		if got := validateCredentialIssuerClaim(map[string]interface{}{"credential_issuer": c.claim}, c.issuer) == nil; got != c.ok {
			t.Errorf("credential_issuer %q vs %q: ok=%v want %v", c.claim, c.issuer, got, c.ok)
		}
		if got := validateJWTClaims(map[string]interface{}{"sub": c.claim, "iat": 1}, c.issuer) == nil; got != c.ok {
			t.Errorf("sub %q vs %q: ok=%v want %v", c.claim, c.issuer, got, c.ok)
		}
	}
}

// The two spellings of a root identifier are different identifiers and must not
// share a cache entry: metadata validated for one is never served for the other.
func TestResolve_CacheIsolatedBetweenSlashSpellings(t *testing.T) {
	var hits atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"credential_issuer": server.URL}) //nolint:errcheck
	}))
	defer server.Close()
	res := newTestResolver(t)
	if _, err := res.Resolve(context.Background(), server.URL); err != nil {
		t.Fatal(err)
	}
	// Cached for the bare spelling; the slash spelling must not be served from it.
	if _, err := res.Resolve(context.Background(), server.URL+"/"); err == nil {
		t.Fatal("slash spelling must not be answered from the bare spelling's cache entry")
	}
	if hits.Load() != 2 {
		t.Fatalf("slash spelling must be fetched and validated itself; got %d fetches", hits.Load())
	}
	// Still cached under its own key.
	r1, err := res.ResolveWithInfo(context.Background(), server.URL)
	if err != nil || !r1.Cached {
		t.Fatalf("bare spelling should stay cached: %v cached=%v", err, r1 != nil && r1.Cached)
	}
}

// Signed metadata: sub is compared exactly too (checked at the claim level in
// TestValidateIssuerClaims_Exact).
// testHTTPClient is an unguarded client for tests that fetch from loopback
// httptest servers. Production code passes a client from
// config.HTTPClientConfig.NewHTTPClient; the SSRF behaviour of that client is
// tested in pkg/config and, through the resolver, in internal/server.
func testHTTPClient() *http.Client { return &http.Client{Timeout: 10 * time.Second} }

// There is no default client: New must refuse to build a resolver that would
// fall back to http.DefaultClient (private, loopback and metadata addresses
// reachable), and must use the caller's client when one is given.
func TestNew_HTTPClientRequired(t *testing.T) {
	for _, cfg := range []Config{{}, {AllowHTTP: true}, {HTTPClient: nil, CacheTTL: time.Minute}} {
		if r, err := New(cfg); !errors.Is(err, ErrHTTPClientRequired) || r != nil {
			t.Fatalf("New(%+v) = (%v, %v), want ErrHTTPClientRequired", cfg, r, err)
		}
	}
	c := &http.Client{}
	r, err := New(Config{HTTPClient: c})
	if err != nil {
		t.Fatalf("New with a client: %v", err)
	}
	if r.httpClient != c {
		t.Fatal("resolver must use the caller's client")
	}
}

// A guarded client supplied by the caller is what stops a loopback issuer; the
// resolver does not bypass it.
func TestResolve_UsesCallerSuppliedGuardedClient(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	refuse := &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("refused by guard")
	})}
	r, err := New(Config{HTTPClient: refuse, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "refused by guard") {
		t.Fatalf("expected the caller's client to refuse, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("server was reached despite the guard")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Legacy JSON-wrapped signed_metadata is bound to the identifier exactly, also
// when it is served by the fallback URL after a 404 on the literal one.
func TestResolve_SignedMetadataIdentityExact_Fallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]interface{}
		ok     bool
	}{
		{"credential_issuer other spelling", map[string]interface{}{"credential_issuer": "https://issuer.example.com/tenant"}, false},
		{"sub other spelling", map[string]interface{}{"sub": "https://issuer.example.com/tenant", "credential_issuer": "https://issuer.example.com/tenant/"}, false},
		{"no identity claim", map[string]interface{}{"x": "y"}, false},
		{"exact", map[string]interface{}{"credential_issuer": "https://issuer.example.com/tenant/"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, pub := newTestKey(t)
			token := signClaims(t, priv, tc.claims)
			outer := map[string]interface{}{"jwks": inlineJWKS(t, pub), "signed_metadata": token}
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.URL.Path == "/.well-known/openid-credential-issuer/tenant/" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(outer) //nolint:errcheck
			}))
			defer server.Close()
			_, err := newFixtureResolver(t, server, Config{}).Resolve(context.Background(), signedFixtureID+"/tenant/")
			if tc.ok != (err == nil) {
				t.Fatalf("ok=%v err=%v", tc.ok, err)
			}
			if len(paths) != 2 {
				t.Fatalf("requests = %v", paths)
			}
		})
	}
}

// Identifier spellings from the preserve-only draft: each is requested at the
// literal path first and, with a matching credential_issuer, accepted as is.
func TestResolve_LiteralPathSpellingsAccepted(t *testing.T) {
	for _, path := range []string{"", "/", "/test/a/issuer", "/test/a/issuer/", "/test/a/issuer//", "/path%2Fissuer/"} {
		t.Run("path="+path, func(t *testing.T) {
			cs := newCandidateServer(t)
			id := cs.URL + path
			cs.claim[wk+path] = id
			if _, err := newTestResolver(t).Resolve(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cs.paths, []string{wk + path}) {
				t.Fatalf("requests = %v", cs.paths)
			}
		})
	}
}

// An application/jwt payload with an exact sub but another credential_issuer
// (or a non-string one) is refused; so is a non-string sub in signed_metadata.
func TestValidateClaims_NonStringAndMixedIdentity(t *testing.T) {
	id := "https://i.example"
	if err := validateJWTClaims(map[string]interface{}{"sub": id, "iat": 1, "credential_issuer": "https://other.example"}, id); err == nil {
		t.Error("JWT with other credential_issuer must be refused")
	}
	if err := validateJWTClaims(map[string]interface{}{"sub": id, "iat": 1, "credential_issuer": 5}, id); err == nil {
		t.Error("JWT with non-string credential_issuer must be refused")
	}
	if err := validateJWTClaims(map[string]interface{}{"sub": id, "iat": 1, "credential_issuer": id}, id); err != nil {
		t.Errorf("matching claims must pass: %v", err)
	}
	if err := validateSignedMetadataIdentity(map[string]interface{}{"sub": 5, "credential_issuer": id}, id); err == nil {
		t.Error("non-string sub must be refused")
	}
	if err := validateSignedMetadataIdentity(map[string]interface{}{"credential_issuer": []string{id}}, id); err == nil {
		t.Error("non-string credential_issuer must be refused")
	}
}

// Config.Algorithms governs signed metadata on both verification paths: the
// signed_metadata field verified against the issuer's JWKS, and the
// application/jwt response verified against its x5c leaf.
func TestResolve_SignedMetadata_AlgorithmList(t *testing.T) {
	set := func(names ...string) *sigalg.Set { s := sigalg.MustSet(names...); return &s }
	cases := []struct {
		name string
		algs *sigalg.Set
		ok   bool
	}{
		{"default", nil, true},
		{"ES256 listed", set("ES256"), true},
		{"ES256 not listed", set("ES384", "Ed25519"), false},
		{"empty list", &sigalg.Set{}, false},
	}

	t.Run("signed_metadata with JWKS", func(t *testing.T) {
		priv, pub := newTestKey(t)
		outer := map[string]interface{}{
			"credential_issuer": "https://issuer.example.com",
			"jwks":              inlineJWKS(t, pub),
			"signed_metadata":   signClaims(t, priv, map[string]interface{}{"credential_issuer": "https://issuer.example.com"}),
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(outer) //nolint:errcheck
		}))
		defer server.Close()
		for _, tc := range cases {
			resolver, err := New(Config{HTTPClient: fixtureClient(server), AllowHTTP: true, MetadataType: MetadataTypeAny, Algorithms: tc.algs})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolver.Resolve(context.Background(), signedFixtureID)
			if (err == nil) != tc.ok {
				t.Errorf("%s: err = %v", tc.name, err)
			}
		}
	})

	t.Run("application/jwt with x5c", func(t *testing.T) {
		priv, _ := newTestKey(t)
		cert := newTestCert(t, priv)
		var token string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/jwt")
			w.Write([]byte(token)) //nolint:errcheck
		}))
		defer server.Close()
		token = signClaimsWithX5C(t, priv, []*x509.Certificate{cert}, "openidvci-issuer-metadata+jwt", map[string]interface{}{
			"credential_issuer": server.URL, "sub": server.URL, "iat": time.Now().Unix(),
		})
		for _, tc := range cases {
			resolver, err := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true, CacheDisabled: true, Algorithms: tc.algs})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolver.Resolve(context.Background(), server.URL)
			if (err == nil) != tc.ok {
				t.Errorf("%s: err = %v", tc.name, err)
			}
		}
	})
}
