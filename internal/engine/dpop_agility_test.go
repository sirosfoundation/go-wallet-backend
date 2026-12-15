package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
)

func TestGenerateDPoPKeyFor(t *testing.T) {
	for name, tc := range map[string]struct {
		supported []string
		curve     elliptic.Curve
	}{
		"AS declares none":       {nil, elliptic.P256()},
		"declared empty list":    {[]string{}, nil},
		"both, ES256 preferred":  {[]string{"ES384", "ES256"}, elliptic.P256()},
		"ES256 among others":     {[]string{"RS256", "ES256"}, elliptic.P256()},
		"ES384 only":             {[]string{"ES384"}, elliptic.P384()},
		"ES384 among unsigned":   {[]string{"EdDSA", "ES384", "ES512"}, elliptic.P384()},
		"nothing the engine has": {[]string{"EdDSA", "ES512", "es256"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := generateDPoPKeyFor(tc.supported)
			if tc.curve == nil {
				require.ErrorIs(t, err, errNoDPoPAlgorithm)
				assert.Nil(t, key)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.curve, key.Curve)
		})
	}
}

// dpopProofParts verifies a DPoP proof with the key in its own header and
// returns the header.
func dpopProofParts(t *testing.T, proof string) map[string]interface{} {
	t.Helper()
	tok, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		fields, ok := tok.Header["jwk"].(map[string]interface{})
		require.True(t, ok, "proof header carries the public JWK")
		return jwk.ParseECPublicKey(fields)
	}, jwt.WithValidMethods([]string{"ES256", "ES384"}))
	require.NoError(t, err, "the proof verifies with its own header key")
	return tok.Header
}

func TestCreateDPoPProof_AlgorithmFollowsKeyCurve(t *testing.T) {
	for alg, tc := range map[string]struct {
		curve elliptic.Curve
		crv   string
		size  int
	}{
		"ES256": {elliptic.P256(), "P-256", 32},
		"ES384": {elliptic.P384(), "P-384", 48},
	} {
		t.Run(alg, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)
			proof, err := createDPoPProof(key, "POST", "https://as.example.com/token", "", "")
			require.NoError(t, err)

			header := dpopProofParts(t, proof)
			assert.Equal(t, alg, header["alg"])
			assert.Equal(t, "dpop+jwt", header["typ"])
			fields := header["jwk"].(map[string]interface{})
			assert.Equal(t, tc.crv, fields["crv"])
			assert.NotContains(t, fields, "d")
			for _, member := range []string{"x", "y"} {
				raw, err := base64.RawURLEncoding.DecodeString(fields[member].(string))
				require.NoError(t, err)
				assert.Len(t, raw, tc.size, member)
			}
			sig, err := base64.RawURLEncoding.DecodeString(proof[strings.LastIndex(proof, ".")+1:])
			require.NoError(t, err)
			assert.Len(t, sig, 2*tc.size, "raw r||s of the curve's width")
		})
	}

	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, err = createDPoPProof(p521, "POST", "https://as.example.com/token", "", "")
	assert.ErrorContains(t, err, "unsupported DPoP key curve")
	_, err = ecPublicKeyJWK(&p521.PublicKey)
	assert.ErrorContains(t, err, "unsupported DPoP key curve")
	_, err = ecPublicKeyJWK(nil)
	assert.Error(t, err)
}

// A renewal presents the key its refresh token is bound to: a P-384 key
// survives the export and import.
func TestDPoPPrivateKeyJWK_RoundTripP384(t *testing.T) {
	key, err := generateDPoPKeyFor([]string{"ES384"})
	require.NoError(t, err)
	doc, err := dpopPrivateKeyJWK(key)
	require.NoError(t, err)
	assert.Contains(t, doc, `"crv":"P-384"`)

	parsed, err := parseDPoPPrivateKeyJWK(doc)
	require.NoError(t, err)
	assert.True(t, key.Equal(parsed))

	proof, err := createDPoPProof(parsed, "POST", "https://as.example.com/token", "", "")
	require.NoError(t, err)
	assert.Equal(t, "ES384", dpopProofParts(t, proof)["alg"])
}

// dpopAlgsAS is an AS whose metadata carries the given
// dpop_signing_alg_values_supported member (raw JSON; "" leaves it out). It
// records the DPoP header of each token request.
type dpopAlgsAS struct {
	*httptest.Server
	mu     sync.Mutex
	proofs []string
}

func newDPoPAlgsAS(t *testing.T, algs string) *dpopAlgsAS {
	t.Helper()
	as := &dpopAlgsAS{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		member := ""
		if algs != "" {
			member = `,"dpop_signing_alg_values_supported":` + algs
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + as.URL + `","token_endpoint":"` + as.URL + `/token"` + member + `}`))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		as.mu.Lock()
		as.proofs = append(as.proofs, r.Header.Get("DPoP"))
		as.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"DPoP","refresh_token":"rt"}`))
	})
	as.Server = httptest.NewServer(mux)
	t.Cleanup(as.Close)
	return as
}

// The engine-held DPoP key is for an algorithm the AS metadata names
// (issue 614).
func TestEngineHeldDPoPKey_FollowsASMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		algs string
		alg  string
		crv  string
	}{
		"member absent":   {"", "ES256", "P-256"},
		"names both":      {`["ES256","ES384"]`, "ES256", "P-256"},
		"names ES384":     {`["ES384"]`, "ES384", "P-384"},
		"names neither":   {`["EdDSA"]`, "", ""},
		"empty list":      {`[]`, "", ""},
		"null is no list": {`null`, "ES256", "P-256"},
	} {
		t.Run(name, func(t *testing.T) {
			as := newDPoPAlgsAS(t, tc.algs)
			// A client that holds no key: the engine generates one.
			client := &clientAuthClient{}
			h, _, cleanup := newClientAuthHandler(t, as.Client(), client)
			defer cleanup()

			metadata := &IssuerMetadata{CredentialIssuer: as.URL, TokenEndpoint: as.URL + "/token"}
			token, err := h.exchangePreAuthCode(context.Background(), metadata, "code", "")
			if tc.alg == "" {
				require.ErrorIs(t, err, errNoDPoPAlgorithm)
				assert.Empty(t, as.proofs, "no token request without a usable DPoP key")
				assert.Nil(t, h.dpopKey)
				// The client is told, once, why the flow ended.
				require.Eventually(t, func() bool { return len(client.seenFlowErrors()) > 0 }, 2*time.Second, 10*time.Millisecond)
				time.Sleep(50 * time.Millisecond)
				errs := client.seenFlowErrors()
				require.Len(t, errs, 1)
				assert.Contains(t, errs[0], string(ErrCodeTokenError))
				assert.Contains(t, errs[0], "DPoP signing algorithm")
				return
			}
			require.NoError(t, err)
			assert.Empty(t, client.seenFlowErrors())
			require.Len(t, as.proofs, 1)
			header := dpopProofParts(t, as.proofs[0])
			assert.Equal(t, tc.alg, header["alg"])
			assert.Equal(t, tc.crv, header["jwk"].(map[string]interface{})["crv"])

			// The key relayed for a later renewal is the one that signed.
			relayed, err := parseDPoPPrivateKeyJWK(h.dpopJWKForRefreshToken(token))
			require.NoError(t, err)
			assert.True(t, h.dpopKey.Equal(relayed))
		})
	}
}

// A client that supplies its attestation up front settles legacy mode before
// AS discovery; its DPoP key still follows the AS metadata.
func TestEngineHeldDPoPKey_UpFrontAttestationFollowsASMetadata(t *testing.T) {
	for name, tc := range map[string]struct{ algs, alg string }{
		"names ES384":   {`["ES384"]`, "ES384"},
		"member absent": {"", "ES256"},
		"names neither": {`["EdDSA"]`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			as := newDPoPAlgsAS(t, tc.algs)
			client := &clientAuthClient{}
			h, _, cleanup := newClientAuthHandler(t, as.Client(), client)
			defer cleanup()
			// What Execute does for FlowStartMessage{ClientAttestation, ClientAttestationPoP}.
			h.useSuppliedAttestation("wia.jwt", "pop.jwt")
			assert.Nil(t, h.dpopKey, "no key before AS discovery")

			// A pushed authorization request needs no DPoP proof and makes no key.
			_, err := h.parClientAuth(context.Background())
			require.NoError(t, err)
			assert.Nil(t, h.dpopKey)

			metadata := &IssuerMetadata{CredentialIssuer: as.URL, TokenEndpoint: as.URL + "/token"}
			_, err = h.exchangePreAuthCode(context.Background(), metadata, "code", "")
			if tc.alg == "" {
				require.ErrorIs(t, err, errNoDPoPAlgorithm)
				assert.Empty(t, as.proofs)
				return
			}
			require.NoError(t, err)
			require.Len(t, as.proofs, 1)
			assert.Equal(t, tc.alg, dpopProofParts(t, as.proofs[0])["alg"])
			assert.False(t, h.dpopKeyDeferred)
			assert.Empty(t, client.seen(), "the client is not probed")
		})
	}
}

func TestClientResponseEncryptionJWK_Curves(t *testing.T) {
	for crv, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()} {
		t.Run(crv, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			out, err := clientResponseEncryptionJWK(mustJWK(t, key), "ECDH-ES")
			require.NoError(t, err)

			var forwarded jose.JSONWebKey
			require.NoError(t, json.Unmarshal(out, &forwarded))
			pub, ok := forwarded.Key.(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.True(t, key.PublicKey.Equal(pub), "the issuer receives the client's key")
			assert.Equal(t, "enc", forwarded.Use)
			assert.Equal(t, "ECDH-ES", forwarded.Algorithm)

			// An issuer can encrypt to the forwarded key and the client decrypts.
			enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: pub}, nil)
			require.NoError(t, err)
			jwe, err := enc.Encrypt([]byte("response"))
			require.NoError(t, err)
			plain, err := jwe.Decrypt(key)
			require.NoError(t, err)
			assert.Equal(t, "response", string(plain))
		})
	}

	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, err = clientResponseEncryptionJWK(mustJWK(t, p521), "ECDH-ES")
	assert.ErrorContains(t, err, "not a P-256 or P-384 EC key")
}
