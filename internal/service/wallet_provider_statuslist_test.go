package service

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/signing"
)

func TestRegisterWalletProviderStatusListRoute_NoOpWithoutSigner(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterWalletProviderStatusListRoute(router, nil)
	RegisterWalletProviderStatusListRoute(router, &WalletProviderService{})

	req := httptest.NewRequest(http.MethodGet, "/wallet-provider/status-list", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 (route should not be registered)", rec.Code)
	}
}

// TestRegisterWalletProviderStatusListRoute_NoOpWhenNilConfig is a
// regression test: a WalletProviderService with a real jwtSigner but nil
// cfg (e.g. constructed directly, bypassing NewWalletProviderService) must
// no-op rather than panic on the Server.BaseURL access below.
func TestRegisterWalletProviderStatusListRoute_NoOpWhenNilConfig(t *testing.T) {
	svc := newTestWalletProviderService(t)
	svc.cfg = nil

	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterWalletProviderStatusListRoute(router, svc)

	req := httptest.NewRequest(http.MethodGet, "/wallet-provider/status-list", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 (route should not be registered)", rec.Code)
	}
}

// TestRegisterWalletProviderStatusListRoute_ServesAllValidList verifies the
// endpoint serves a well-formed, always-empty (all-VALID) Token Status List
// JWT — see RegisterWalletProviderStatusListRoute's doc comment: nothing this
// wallet provider issues references it, this is interop completeness only.
func TestRegisterWalletProviderStatusListRoute_ServesAllValidList(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwtSigner, err := signing.NewCryptoSignerES256(privKey)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Server.BaseURL = "https://wp.example.com"
	wp := &WalletProviderService{cfg: cfg, jwtSigner: jwtSigner}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterWalletProviderStatusListRoute(router, wp)

	req := httptest.NewRequest(http.MethodGet, "/wallet-provider/status-list", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/statuslist+jwt" {
		t.Errorf("Content-Type = %q, want application/statuslist+jwt", ct)
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(rec.Body.String(), jwt.MapClaims{})
	if err != nil {
		t.Fatalf("response is not a parseable JWT: %v", err)
	}
	if token.Header["typ"] != "statuslist+jwt" {
		t.Errorf("typ = %v, want statuslist+jwt", token.Header["typ"])
	}
	// Regression: no x5c configured means a verifier can only select this
	// key via /.well-known/jwks.json (RegisterWalletProviderJWKSRoute),
	// which requires kid to match.
	if token.Header["kid"] != "wallet-provider" {
		t.Errorf("kid = %v, want wallet-provider (required to resolve trust via JWKS when no x5c is configured)", token.Header["kid"])
	}
	if token.Header["x5c"] != nil {
		t.Error("x5c should not be present when no certificate chain is configured")
	}

	claims := token.Claims.(jwt.MapClaims)
	if claims["iss"] != "https://wp.example.com" {
		t.Errorf("iss = %v, want https://wp.example.com", claims["iss"])
	}
	if claims["sub"] != "https://wp.example.com/wallet-provider/status-list" {
		t.Errorf("sub = %v, want https://wp.example.com/wallet-provider/status-list", claims["sub"])
	}

	sl, ok := claims["status_list"].(map[string]interface{})
	if !ok {
		t.Fatal("status_list claim missing")
	}
	lstStr, ok := sl["lst"].(string)
	if !ok {
		t.Fatal("status_list.lst missing or not a string")
	}

	compressed, err := base64.RawURLEncoding.DecodeString(lstStr)
	if err != nil {
		t.Fatalf("lst is not valid base64url: %v", err)
	}
	r, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("lst is not a zlib stream: %v", err)
	}
	defer r.Close()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("lst does not decompress: %v", err)
	}
	for i, b := range raw {
		if b != 0 {
			t.Errorf("byte %d = %#x, want 0 (every status must be VALID)", i, b)
		}
	}
}

// TestRegisterWalletProviderStatusListRoute_TrailingSlashBaseURL is a
// regression test: a configured BaseURL with a trailing slash must not
// produce a double slash in sub ("https://host//wallet-provider/..."),
// which strict verifiers reject.
func TestRegisterWalletProviderStatusListRoute_TrailingSlashBaseURL(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwtSigner, err := signing.NewCryptoSignerES256(privKey)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Server.BaseURL = "https://wp.example.com/"
	wp := &WalletProviderService{cfg: cfg, jwtSigner: jwtSigner}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterWalletProviderStatusListRoute(router, wp)

	req := httptest.NewRequest(http.MethodGet, "/wallet-provider/status-list", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(rec.Body.String(), jwt.MapClaims{})
	if err != nil {
		t.Fatalf("response is not a parseable JWT: %v", err)
	}
	claims := token.Claims.(jwt.MapClaims)
	if claims["iss"] != "https://wp.example.com" {
		t.Errorf("iss = %v, want https://wp.example.com (trailing slash trimmed)", claims["iss"])
	}
	if claims["sub"] != "https://wp.example.com/wallet-provider/status-list" {
		t.Errorf("sub = %v, want no double slash", claims["sub"])
	}
}

// TestRegisterWalletProviderStatusListRoute_WithCertChain verifies the x5c
// path: when a certificate chain is configured, it's used instead of kid.
func TestRegisterWalletProviderStatusListRoute_WithCertChain(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwtSigner, err := signing.NewCryptoSignerES256(privKey)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Server.BaseURL = "https://wp.example.com"
	wp := &WalletProviderService{cfg: cfg, jwtSigner: jwtSigner, certChain: []string{"deadbeef"}}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterWalletProviderStatusListRoute(router, wp)

	req := httptest.NewRequest(http.MethodGet, "/wallet-provider/status-list", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(rec.Body.String(), jwt.MapClaims{})
	if err != nil {
		t.Fatalf("response is not a parseable JWT: %v", err)
	}
	if token.Header["kid"] != nil {
		t.Errorf("kid = %v, want absent when x5c is configured", token.Header["kid"])
	}
	x5c, ok := token.Header["x5c"].([]interface{})
	if !ok || len(x5c) != 1 || x5c[0] != "deadbeef" {
		t.Errorf("x5c = %v, want [deadbeef]", token.Header["x5c"])
	}
}

// countingSigner is a crypto.Signer that counts Sign calls and fails them
// while fail is set.
type countingSigner struct {
	crypto.Signer
	calls atomic.Int64
	fail  atomic.Bool
}

func (s *countingSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	if s.fail.Load() {
		return nil, errors.New("signer unavailable")
	}
	return s.Signer.Sign(rnd, digest, opts)
}

// fakeClock is a settable clock for the status list route.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newCachedStatusListRoute registers the status list route with a counting
// signer and a fake clock.
func newCachedStatusListRoute(t *testing.T, certChain []string) (*gin.Engine, *countingSigner, *fakeClock) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := &countingSigner{Signer: privKey}
	jwtSigner, err := signing.NewCryptoSignerES256(signer)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Server.BaseURL = "https://wp.example.com"
	wp := &WalletProviderService{cfg: cfg, jwtSigner: jwtSigner, certChain: certChain}

	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	registerWalletProviderStatusListRoute(router, wp, clock.now)
	return router, signer, clock
}

func getStatusList(router http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, StatusListPath, nil))
	return rec
}

// statusListIat verifies the served token's signature against pub and
// returns its iat.
func statusListIat(t *testing.T, body string, pub crypto.PublicKey) (*jwt.Token, int64) {
	t.Helper()
	token, err := jwt.Parse(body, func(*jwt.Token) (interface{}, error) { return pub, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithoutClaimsValidation())
	if err != nil {
		t.Fatalf("served token does not verify: %v", err)
	}
	iat, ok := token.Claims.(jwt.MapClaims)["iat"].(float64)
	if !ok {
		t.Fatalf("iat = %v, want a number", token.Claims.(jwt.MapClaims)["iat"])
	}
	return token, int64(iat)
}

// TestRegisterWalletProviderStatusListRoute_SignsOncePerWindow verifies that
// concurrent and sequential requests inside one lifetime window share a
// single signing, and that the first request after the window signs again
// with a later iat.
func TestRegisterWalletProviderStatusListRoute_SignsOncePerWindow(t *testing.T) {
	router, signer, clock := newCachedStatusListRoute(t, nil)
	start := clock.now().Unix()

	// Concurrent requests against a cold cache.
	const n = 50
	bodies := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := getStatusList(router)
			if rec.Code == http.StatusOK {
				bodies[i] = rec.Body.String()
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		rec := getStatusList(router)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
			t.Errorf("Cache-Control = %q, want public, max-age=300", cc)
		}
		if bodies[i] != rec.Body.String() {
			t.Fatalf("request %d: concurrent and sequential responses differ within one window", i)
		}
	}
	if got := signer.calls.Load(); got != 1 {
		t.Fatalf("signings after %d requests in one window = %d, want 1", 2*n, got)
	}

	first := bodies[0]
	_, iat := statusListIat(t, first, signer.Public())
	if iat != start {
		t.Errorf("iat = %d, want the signing time %d", iat, start)
	}

	// The last second of the window still serves the cached token.
	// Cache-Control carries what is left of the token's lifetime.
	clock.advance(statusListTokenLifetime - time.Second)
	last := getStatusList(router)
	if body := last.Body.String(); body != first {
		t.Error("token changed before the window elapsed")
	}
	if cc := last.Header().Get("Cache-Control"); cc != "public, max-age=1" {
		t.Errorf("Cache-Control one second before the window ends = %q, want public, max-age=1", cc)
	}
	if got := signer.calls.Load(); got != 1 {
		t.Fatalf("signings before the window elapsed = %d, want 1", got)
	}

	// The window has elapsed: one new signing, iat moves to the new time.
	clock.advance(time.Second)
	renewed := getStatusList(router)
	if cc := renewed.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Errorf("Cache-Control of a new token = %q, want public, max-age=300", cc)
	}
	_, iat = statusListIat(t, renewed.Body.String(), signer.Public())
	if want := start + int64(statusListTokenLifetime/time.Second); iat != want {
		t.Errorf("iat after the window = %d, want %d", iat, want)
	}
	getStatusList(router)
	if got := signer.calls.Load(); got != 2 {
		t.Fatalf("signings after the window elapsed = %d, want 2", got)
	}
}

// TestRegisterWalletProviderStatusListRoute_SigningErrorNotCached verifies
// that a signing failure returns the 500 body and is retried by the next
// request, and that a cached token is served until its window ends even
// while the signer fails.
func TestRegisterWalletProviderStatusListRoute_SigningErrorNotCached(t *testing.T) {
	router, signer, clock := newCachedStatusListRoute(t, nil)

	signer.fail.Store(true)
	for want := int64(1); want <= 2; want++ {
		rec := getStatusList(router)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if body := rec.Body.String(); body != `{"error":"STATUS_LIST_SIGNING_FAILED"}` {
			t.Errorf("body = %s, want the STATUS_LIST_SIGNING_FAILED error", body)
		}
		if got := signer.calls.Load(); got != want {
			t.Fatalf("signings = %d, want %d (a failure is retried, not cached)", got, want)
		}
	}

	signer.fail.Store(false)
	rec := getStatusList(router)
	if rec.Code != http.StatusOK {
		t.Fatalf("status after signer recovery = %d, want 200", rec.Code)
	}
	good := rec.Body.String()
	statusListIat(t, good, signer.Public())

	// A failing signer is not consulted while the cached token is fresh.
	signer.fail.Store(true)
	clock.advance(statusListTokenLifetime - time.Second)
	if rec := getStatusList(router); rec.Code != http.StatusOK || rec.Body.String() != good {
		t.Errorf("status = %d, want 200 with the cached token", rec.Code)
	}
	if got := signer.calls.Load(); got != 3 {
		t.Fatalf("signings = %d, want 3", got)
	}

	// Once the window ends the failure surfaces, and recovery signs afresh.
	clock.advance(time.Second)
	if rec := getStatusList(router); rec.Code != http.StatusInternalServerError {
		t.Errorf("status after the window with a failing signer = %d, want 500", rec.Code)
	}
	signer.fail.Store(false)
	if rec := getStatusList(router); rec.Code != http.StatusOK || rec.Body.String() == good {
		t.Errorf("status = %d, want 200 with a newly signed token", rec.Code)
	}
	if got := signer.calls.Load(); got != 5 {
		t.Fatalf("signings = %d, want 5", got)
	}
}

// TestRegisterWalletProviderStatusListRoute_CachedTokenShape verifies that a
// token served from the cache verifies against the signing key and carries
// the same header and claims as a freshly signed one, in both the kid and
// the x5c configuration.
func TestRegisterWalletProviderStatusListRoute_CachedTokenShape(t *testing.T) {
	for _, tc := range []struct {
		name      string
		certChain []string
	}{{"kid", nil}, {"x5c", []string{"deadbeef"}}} {
		t.Run(tc.name, func(t *testing.T) {
			router, signer, clock := newCachedStatusListRoute(t, tc.certChain)
			getStatusList(router)
			clock.advance(time.Minute)
			rec := getStatusList(router)
			if got := signer.calls.Load(); got != 1 {
				t.Fatalf("signings = %d, want 1 (second response comes from the cache)", got)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/statuslist+jwt" {
				t.Errorf("Content-Type = %q, want application/statuslist+jwt", ct)
			}

			token, _ := statusListIat(t, rec.Body.String(), signer.Public())
			if token.Header["typ"] != "statuslist+jwt" || token.Header["alg"] != "ES256" {
				t.Errorf("header = %v, want typ statuslist+jwt and alg ES256", token.Header)
			}
			if tc.certChain == nil {
				if token.Header["kid"] != "wallet-provider" || token.Header["x5c"] != nil {
					t.Errorf("header = %v, want kid wallet-provider and no x5c", token.Header)
				}
			} else {
				x5c, ok := token.Header["x5c"].([]interface{})
				if !ok || len(x5c) != 1 || x5c[0] != "deadbeef" || token.Header["kid"] != nil {
					t.Errorf("header = %v, want x5c [deadbeef] and no kid", token.Header)
				}
			}

			claims := token.Claims.(jwt.MapClaims)
			if len(claims) != 4 {
				t.Errorf("claims = %v, want exactly iat, iss, sub and status_list", claims)
			}
			if claims["iss"] != "https://wp.example.com" || claims["sub"] != "https://wp.example.com"+StatusListPath {
				t.Errorf("iss = %v, sub = %v", claims["iss"], claims["sub"])
			}
			sl, ok := claims["status_list"].(map[string]interface{})
			if !ok || sl["bits"] != float64(1) || sl["lst"] == "" || len(sl) != 2 {
				t.Errorf("status_list = %v, want bits 1 and a non-empty lst", claims["status_list"])
			}
		})
	}
}
