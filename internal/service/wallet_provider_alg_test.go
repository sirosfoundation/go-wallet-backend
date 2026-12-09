package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/signing"
)

// Everything the wallet provider signs or publishes takes its algorithm from
// the provider key: the WIA, the key attestation, the status list, and the alg
// of the published key. A P-256 key keeps ES256; a P-384 key gives ES384.
func TestWalletProvider_AlgorithmFollowsKey(t *testing.T) {
	for alg, curve := range map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384()} {
		t.Run(alg, func(t *testing.T) {
			privKey, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)},
				&x509.Certificate{SerialNumber: big.NewInt(1)}, &privKey.PublicKey, privKey)
			if err != nil {
				t.Fatal(err)
			}
			certChain := []string{base64.StdEncoding.EncodeToString(certDER)}
			jwtSigner, err := signing.NewCryptoSigner(privKey)
			if err != nil {
				t.Fatal(err)
			}

			cfg := &config.Config{}
			cfg.Server.BaseURL = "https://wp.example.com"
			cfg.WalletProvider.WIA = config.WIAConfig{
				Enabled: true, WalletName: "Test Wallet", MaxExpirySeconds: 86400, ChallengeTTLSeconds: 300,
			}
			cfg.WalletProvider.Attestation = config.AttestationConfig{LifetimeSeconds: 3600}

			// verify parses tok with the provider key, accepting alg only.
			verify := func(what, tok string) {
				t.Helper()
				parsed, err := jwt.Parse(tok, func(*jwt.Token) (interface{}, error) {
					return &privKey.PublicKey, nil
				}, jwt.WithValidMethods([]string{alg}), jwt.WithoutClaimsValidation())
				if err != nil {
					t.Fatalf("%s does not verify as %s: %v", what, alg, err)
				}
				if parsed.Header["alg"] != alg {
					t.Fatalf("%s alg = %v, want %s", what, parsed.Header["alg"], alg)
				}
			}

			wia := NewWIAService(cfg, zap.NewNop(), jwtSigner, certChain, nil, nil, nil)
			challenge, _, err := wia.CreateChallenge(context.Background(), domain.DefaultTenantID)
			if err != nil {
				t.Fatal(err)
			}
			pop, _ := createTestPop(t, challenge)
			wiaJWT, err := wia.GenerateWIA(context.Background(), domain.DefaultTenantID, nil, &WIARequest{Pop: pop, Challenge: challenge})
			if err != nil {
				t.Fatalf("GenerateWIA: %v", err)
			}
			verify("WIA", wiaJWT)

			wp := &WalletProviderService{cfg: cfg, logger: zap.NewNop(), signer: privKey, jwtSigner: jwtSigner, certChain: certChain}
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
			var jwks jose.JSONWebKeySet
			if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
				t.Fatalf("jwks: %v", err)
			}
			if len(jwks.Keys) != 1 || jwks.Keys[0].Algorithm != alg {
				t.Fatalf("published key alg = %+v, want %s", jwks.Keys, alg)
			}
			if pub, ok := jwks.Keys[0].Key.(*ecdsa.PublicKey); !ok || !pub.Equal(&privKey.PublicKey) {
				t.Fatal("published key is not the provider key")
			}
		})
	}
}
