package issuermetadata

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

func algSet(names ...string) *sigalg.Set { s := sigalg.MustSet(names...); return &s }

// resolveSignedMetadataField serves a JSON document with the given jwks and
// signed_metadata and resolves it under algs.
func resolveSignedMetadataField(t *testing.T, algs *sigalg.Set, jwks interface{}, token string) (map[string]interface{}, error) {
	t.Helper()
	outer := map[string]interface{}{"credential_issuer": signedFixtureID, "jwks": jwks, "signed_metadata": token}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()
	resolver, err := New(Config{HTTPClient: fixtureClient(server), AllowHTTP: true, CacheDisabled: true, MetadataType: MetadataTypeAny, Algorithms: algs})
	if err != nil {
		t.Fatal(err)
	}
	return resolver.Resolve(context.Background(), signedFixtureID)
}

// resolveJWTBody serves token as an application/jwt response made by mint
// for the server's own URL, and resolves it under algs.
func resolveJWTBody(t *testing.T, algs *sigalg.Set, mint func(issuer string) string) error {
	t.Helper()
	var token string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.Write([]byte(token)) //nolint:errcheck
	}))
	defer server.Close()
	token = mint(server.URL)
	resolver, err := New(Config{HTTPClient: testHTTPClient(), AllowHTTP: true, CacheDisabled: true, Algorithms: algs})
	if err != nil {
		t.Fatal(err)
	}
	_, err = resolver.Resolve(context.Background(), server.URL)
	return err
}

func publicJWK(t *testing.T, pub crypto.PublicKey, kid string) map[string]interface{} {
	t.Helper()
	m, err := jwk.FromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	m["kid"] = kid
	return m
}

func fieldClaims(t *testing.T) []byte {
	t.Helper()
	b, _ := json.Marshal(map[string]interface{}{"credential_issuer": signedFixtureID, "marker": "signed"})
	return b
}

// Signed metadata verifies under every algorithm of the table when the list
// names it, and is refused when the list does not. With no list, the
// algorithms with a registered JWS name verify.
func TestResolve_SignedMetadata_EveryAlgorithm(t *testing.T) {
	for _, name := range sigalgtest.AllNames() {
		t.Run(name, func(t *testing.T) {
			alg, _ := sigalg.ByName(name)
			key := sigalgtest.GenerateKey(t, name)
			jwks := map[string]interface{}{"keys": []interface{}{publicJWK(t, key.Public(), "k1")}}
			token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))

			got, err := resolveSignedMetadataField(t, algSet(name), jwks, token)
			if err != nil {
				t.Fatalf("listed: %v", err)
			}
			if got["marker"] != "signed" {
				t.Errorf("the signed payload is not the result: %v", got)
			}

			other := "ES256"
			if name == "ES256" {
				other = "ES384"
			}
			if _, err := resolveSignedMetadataField(t, algSet(other), jwks, token); err == nil {
				t.Error("verified with a list that does not name the algorithm")
			}

			_, err = resolveSignedMetadataField(t, nil, jwks, token)
			if byDefault := sigalg.DefaultSet().Has(alg); (err == nil) != byDefault {
				t.Errorf("no list: err = %v, in the default list = %v", err, byDefault)
			}

			// A signature that does not verify is refused.
			bad := token[:len(token)-4] + flip(token[len(token)-4:])
			if _, err := resolveSignedMetadataField(t, algSet(name), jwks, bad); err == nil {
				t.Error("a changed signature verified")
			}
		})
	}
}

func flip(s string) string {
	if strings.HasPrefix(s, "AAAA") {
		return "BBBB"
	}
	return "AAAA"
}

// An entry of the key set this package cannot read does not make the other
// keys unusable, with or without a kid in the header.
func TestResolve_SignedMetadata_UnreadableKeysArePassedOver(t *testing.T) {
	key := sigalgtest.GenerateKey(t, "ES384")
	good := publicJWK(t, key.Public(), "k1")
	jwks := map[string]interface{}{"keys": []interface{}{
		map[string]interface{}{"kty": "FUTURE", "kid": "f1", "pub": "AAAA"},
		map[string]interface{}{"kty": "EC", "kid": "k1", "crv": "P-384", "x": "AAAA"},
		"not an object",
		good,
	}}
	for _, header := range []map[string]any{{"kid": "k1"}, {}} {
		token := sigalgtest.SignJWT(t, key, header, fieldClaims(t))
		if _, err := resolveSignedMetadataField(t, nil, jwks, token); err != nil {
			t.Errorf("header %v: %v", header, err)
		}
	}
	// Without the good key the same token is refused.
	token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))
	jwks["keys"] = jwks["keys"].([]interface{})[:3]
	if _, err := resolveSignedMetadataField(t, nil, jwks, token); err == nil {
		t.Error("verified with no usable key")
	}
}

// RSA keys are outside the list and verify under the RSA algorithms only.
func TestResolve_SignedMetadata_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	entry := map[string]interface{}{"kty": "RSA", "kid": "r1", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}
	jwks := map[string]interface{}{"keys": []interface{}{entry}}
	sign := func(method jwt.SigningMethod) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{"credential_issuer": signedFixtureID})
		tok.Header["kid"] = "r1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, m := range []jwt.SigningMethod{jwt.SigningMethodRS256, jwt.SigningMethodPS384} {
		token := sign(m)
		if _, err := resolveSignedMetadataField(t, &sigalg.Set{}, jwks, token); err != nil {
			t.Errorf("%s: %v", m.Alg(), err)
		}
		if _, err := resolveSignedMetadataField(t, nil, jwks, token[:len(token)-4]+flip(token[len(token)-4:])); err == nil {
			t.Errorf("%s: a changed signature verified", m.Alg())
		}
	}

	// A token that claims an HMAC algorithm keyed with the RSA public key,
	// or an EC algorithm, does not verify with the RSA key.
	parts := strings.Split(sign(jwt.SigningMethodRS256), ".")
	for _, alg := range []string{"HS256", "ES256", "none", "Ed448"} {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `","kid":"r1"}`))
		if _, err := resolveSignedMetadataField(t, algSet(sigalgtest.AllNames()...), jwks, header+"."+parts[1]+"."+parts[2]); err == nil {
			t.Errorf("alg %s verified with an RSA key", alg)
		}
	}
}

// A compact JWS is refused before any key is tried when it is malformed,
// names an algorithm no key here could verify, or has a crit header.
func TestParseSignedJWT(t *testing.T) {
	key := sigalgtest.GenerateKey(t, "ES256")
	good := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k", "typ": "x"}, []byte(`{}`))
	j, err := parseSignedJWT(good, sigalg.DefaultSet())
	if err != nil || j.alg != "ES256" || j.kid != "k" || j.typ != "x" || string(j.payload) != "{}" {
		t.Fatalf("good token: %+v, %v", j, err)
	}
	parts := strings.Split(good, ".")
	header := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s)) + "." + parts[1] + "." + parts[2]
	}
	for name, token := range map[string]string{
		"two parts":         parts[0] + "." + parts[1],
		"four parts":        good + ".x",
		"padded header":     parts[0] + "=." + parts[1] + "." + parts[2],
		"header not JSON":   header(`nope`),
		"alg none":          header(`{"alg":"none"}`),
		"alg HS256":         header(`{"alg":"HS256"}`),
		"alg missing":       header(`{"kid":"k"}`),
		"alg not a string":  header(`{"alg":7}`),
		"alg off the list":  header(`{"alg":"BP384R1"}`),
		"kid not a string":  header(`{"alg":"ES256","kid":7}`),
		"crit":              header(`{"alg":"ES256","crit":["exp"],"exp":1}`),
		"crit null":         header(`{"alg":"ES256","crit":null}`),
		"payload not b64":   parts[0] + ".!!." + parts[2],
		"signature not b64": parts[0] + "." + parts[1] + ".!!",
	} {
		if _, err := parseSignedJWT(token, sigalg.DefaultSet()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseSignedJWT(header(`{"alg":"BP384R1"}`), sigalg.MustSet("BP384R1")); err != nil {
		t.Errorf("BP384R1 with a list that names it: %v", err)
	}
}

// The application/jwt response verifies against its x5c leaf for the kinds
// of key a certificate here can carry: ECDSA, ML-DSA and Ed448.
func TestResolve_JWTResponse_X5CAlgorithms(t *testing.T) {
	selfSigned := func(t *testing.T, key crypto.Signer) []byte {
		t.Helper()
		if k, ok := key.(ed448.PrivateKey); ok {
			return sigalgtest.Ed448Certificate(t, k)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, name := range []string{"ES384", "ML-DSA-65", "Ed448"} {
		t.Run(name, func(t *testing.T) {
			key := sigalgtest.GenerateKey(t, name)
			x5c := []string{base64.StdEncoding.EncodeToString(selfSigned(t, key))}
			mint := func(signer crypto.Signer) func(string) string {
				return func(issuer string) string {
					claims, _ := json.Marshal(map[string]interface{}{"credential_issuer": issuer, "sub": issuer, "iat": time.Now().Unix()})
					return sigalgtest.SignJWT(t, signer, map[string]any{"typ": "openidvci-issuer-metadata+jwt", "x5c": x5c}, claims)
				}
			}
			if err := resolveJWTBody(t, algSet(name), mint(key)); err != nil {
				t.Errorf("listed: %v", err)
			}
			if err := resolveJWTBody(t, algSet("ES256"), mint(key)); err == nil {
				t.Error("verified with a list that does not name the algorithm")
			}
			// Signed by another key of the same algorithm than the leaf's.
			if err := resolveJWTBody(t, algSet(name), mint(sigalgtest.GenerateKey(t, name))); err == nil {
				t.Error("verified with a key that is not the leaf's")
			}
		})
	}
}
