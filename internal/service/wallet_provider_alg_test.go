package service

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	jwkpkg "github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// Everything the wallet provider signs or publishes takes its algorithm from
// the provider key: the WIA, the key attestation, the status list, and the
// published key. This holds for every algorithm, while the instance key in the
// same request stays on P-256: the two uses are independent.
func TestWalletProvider_AlgorithmFollowsKey(t *testing.T) {
	// The x5c entry is carried, not verified, here; one certificate serves.
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatal(err)
	}
	certChain := []string{base64.StdEncoding.EncodeToString(certDER)}

	for _, a := range sigalg.All() {
		t.Run(a.Name, func(t *testing.T) {
			key := sigalgtest.GenerateKey(t, a.Name)
			cfg := &config.Config{}
			cfg.Server.BaseURL = "https://wp.example.com"
			cfg.WalletProvider.SigningAlgorithms = []string{a.Name}
			cfg.WalletProvider.WIA = config.WIAConfig{
				Enabled: true, WalletName: "Test Wallet", MaxExpirySeconds: 86400, ChallengeTTLSeconds: 300,
				// The instance key's list is separate: P-256 only here.
				PopAlgorithms: []string{"ES256"},
			}
			cfg.WalletProvider.Attestation = config.AttestationConfig{LifetimeSeconds: 3600}

			wp := &WalletProviderService{cfg: cfg, logger: zap.NewNop(), signer: key, certChain: certChain}
			jwtSigner, err := wp.newJWTSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			wp.jwtSigner = jwtSigner

			// verify parses tok with the provider key, accepting its algorithm only.
			verify := func(what, tok string) {
				t.Helper()
				parsed, err := jwt.Parse(tok, func(*jwt.Token) (interface{}, error) {
					return key.Public(), nil
				}, jwt.WithValidMethods([]string{a.JWS}), jwt.WithoutClaimsValidation())
				if err != nil {
					t.Fatalf("%s does not verify as %s: %v", what, a.JWS, err)
				}
				if parsed.Header["alg"] != a.JWS {
					t.Fatalf("%s alg = %v, want %s", what, parsed.Header["alg"], a.JWS)
				}
			}

			wia := NewWIAService(cfg, zap.NewNop(), jwtSigner, certChain, nil, nil, nil)
			challenge, _, err := wia.CreateChallenge(context.Background(), domain.DefaultTenantID)
			if err != nil {
				t.Fatal(err)
			}
			pop, _ := createTestPop(t, challenge) // a P-256 instance key
			wiaJWT, err := wia.GenerateWIA(context.Background(), domain.DefaultTenantID, nil, &WIARequest{Pop: pop, Challenge: challenge})
			if err != nil {
				t.Fatalf("GenerateWIA: %v", err)
			}
			verify("WIA", wiaJWT)

			gin.SetMode(gin.TestMode)
			router := gin.New()
			RegisterWalletProviderStatusListRoute(router, wp)
			RegisterWalletProviderJWKSRoute(router, wp)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, StatusListPath, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status list: %d %s", rec.Code, rec.Body.String())
			}
			verify("status list", rec.Body.String())

			ka, err := wp.GenerateKeyAttestation(context.Background(),
				[]map[string]interface{}{{"kty": "EC", "crv": "P-256", "x": "abc", "y": "def"}}, "test-nonce", nil, "", "")
			if err != nil {
				t.Fatalf("GenerateKeyAttestation: %v", err)
			}
			verify("key attestation", ka)

			rec = httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
			var jwks struct {
				Keys []map[string]interface{} `json:"keys"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
				t.Fatalf("jwks: %v %s", err, rec.Body.String())
			}
			entry := jwks.Keys[0]
			if entry["alg"] != a.JWS || entry["kid"] != "wallet-provider" || entry["use"] != "sig" {
				t.Fatalf("published key = %v, want alg %s", entry, a.JWS)
			}
			pub, err := jwkpkg.ParsePublicKey(entry)
			if err != nil {
				t.Fatalf("published key does not parse: %v", err)
			}
			if !pub.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.Public()) {
				t.Fatal("published key is not the provider key")
			}
		})
	}
}

// wallet_provider.signing_algorithms is the provider key's own list: a key
// whose algorithm is not on it is refused, and an unset list means the
// registered algorithms.
func TestWalletProvider_SigningAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		list []string
		key  string
		ok   bool
	}{
		{nil, "ES256", true},
		{nil, "ML-DSA-87", true},
		{nil, "BP384R1", false},
		{[]string{"ML-DSA-65"}, "ML-DSA-65", true},
		{[]string{"ML-DSA-65"}, "ES256", false},
		{[]string{"BP384R1"}, "BP384R1", true},
		{[]string{"nope"}, "ES256", false},
	} {
		cfg := &config.Config{}
		cfg.WalletProvider.SigningAlgorithms = tc.list
		wp := &WalletProviderService{cfg: cfg, logger: zap.NewNop()}
		if _, err := wp.newJWTSigner(sigalgtest.GenerateKey(t, tc.key)); (err == nil) != tc.ok {
			t.Errorf("list %v, %s key: err = %v", tc.list, tc.key, err)
		}
	}
}

// The key file loader takes any PKCS #8 key the standard library parses, and
// a SEC 1 EC key.
func TestWalletProvider_LoadKeys_KeyKinds(t *testing.T) {
	for _, name := range []string{"ES256", "ES384", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			key := sigalgtest.GenerateKey(t, name)
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			path := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.WalletProvider.PrivateKeyPath = path
			wp := &WalletProviderService{cfg: cfg, logger: zap.NewNop()}
			if err := wp.loadKeys(); err != nil {
				t.Fatalf("loadKeys: %v", err)
			}
			if wp.jwtSigner == nil || wp.jwtSigner.Algorithm().Name != name {
				t.Fatalf("loaded signer algorithm = %v, want %s", wp.jwtSigner, name)
			}

			// The same key is refused when the list does not name it.
			cfg.WalletProvider.SigningAlgorithms = []string{"Ed448"}
			wp = &WalletProviderService{cfg: cfg, logger: zap.NewNop()}
			if err := wp.loadKeys(); err == nil || wp.jwtSigner != nil {
				t.Fatalf("a %s key was loaded under a list without it (err %v)", name, err)
			}
		})
	}
}
