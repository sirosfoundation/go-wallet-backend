package issuermetadata

import (
	"bytes"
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
	return resolveSignedMetadataFieldWith(t, algs, nil, jwks, token)
}

func resolveSignedMetadataFieldWith(t *testing.T, algs *sigalg.Set, evaluator TrustEvaluator, jwks interface{}, token string) (map[string]interface{}, error) {
	t.Helper()
	outer := map[string]interface{}{"credential_issuer": signedFixtureID, "jwks": jwks, "signed_metadata": token}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(outer) //nolint:errcheck
	}))
	defer server.Close()
	resolver, err := New(Config{HTTPClient: fixtureClient(server), AllowHTTP: true, CacheDisabled: true, MetadataType: MetadataTypeAny, Algorithms: algs, TrustEvaluator: evaluator})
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
		"b64 false":         header(`{"alg":"ES256","b64":false}`),
		"b64 not a boolean": header(`{"alg":"ES256","b64":"false"}`),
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

// The JWK submitted for trust evaluation is the verified key in its canonical
// encoding, without private members: an EC coordinate published without its
// leading zero byte is submitted at full width.
func TestResolve_SignedMetadata_SubmitsTheCanonicalJWK(t *testing.T) {
	// A P-256 key whose x coordinate starts with a zero byte.
	// One key in 256 has one; 20000 tries leave none with a chance of 1e-34.
	var key crypto.Signer
	var canonical map[string]interface{}
	var x []byte
	for i := 0; len(x) == 0 || x[0] != 0; i++ {
		if i == 20000 {
			t.Fatal("no key with a leading zero byte found")
		}
		key = sigalgtest.GenerateKey(t, "ES256")
		canonical = publicJWK(t, key.Public(), "k1")
		var err error
		if x, err = base64.RawURLEncoding.DecodeString(canonical["x"].(string)); err != nil {
			t.Fatal(err)
		}
	}
	short := map[string]interface{}{}
	for k, v := range canonical {
		short[k] = v
	}
	short["x"] = base64.RawURLEncoding.EncodeToString(x[1:])
	short["d"] = "c2VjcmV0"
	short["use"] = "sig"

	evaluator := &mockTrustEvaluator{decision: true}
	token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))
	if _, err := resolveSignedMetadataFieldWith(t, nil, evaluator, map[string]interface{}{"keys": []interface{}{short}}, token); err != nil {
		t.Fatal(err)
	}
	if len(evaluator.requests) != 1 || evaluator.requests[0].Resource.Type != "jwk" {
		t.Fatalf("requests = %+v", evaluator.requests)
	}
	got, _ := evaluator.requests[0].Resource.Key[0].(map[string]interface{})
	if got["x"] != canonical["x"] || got["y"] != canonical["y"] || got["kid"] != "k1" || got["use"] != "sig" {
		t.Errorf("submitted JWK = %v, want x %v", got, canonical["x"])
	}
	if _, has := got["d"]; has {
		t.Error("the submitted JWK carries the private member d")
	}
}

// A JWK's x5c must be a chain whose leaf carries the JWK's own key; an entry
// where it is not is passed over, so a certificate never vouches for a key
// that is not its leaf's.
func TestResolve_SignedMetadata_JWKX5CMustMatchTheKey(t *testing.T) {
	cert := func(t *testing.T, key crypto.Signer) string {
		t.Helper()
		if k, ok := key.(ed448.PrivateKey); ok {
			return base64.StdEncoding.EncodeToString(sigalgtest.Ed448Certificate(t, k))
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	for _, name := range []string{"ES256", "Ed448", "ML-DSA-44"} {
		t.Run(name, func(t *testing.T) {
			key, other := sigalgtest.GenerateKey(t, name), sigalgtest.GenerateKey(t, name)
			token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))
			resolve := func(x5c interface{}) (*mockTrustEvaluator, error) {
				entry := publicJWK(t, key.Public(), "k1")
				entry["x5c"] = x5c
				evaluator := &mockTrustEvaluator{decision: true}
				_, err := resolveSignedMetadataFieldWith(t, algSet(name), evaluator, map[string]interface{}{"keys": []interface{}{entry}}, token)
				return evaluator, err
			}
			evaluator, err := resolve([]interface{}{cert(t, key)})
			if err != nil {
				t.Fatalf("x5c of the key itself: %v", err)
			}
			if submitted, _ := evaluator.requests[0].Resource.Key[0].(map[string]interface{}); submitted["x5c"] == nil {
				t.Error("the matching x5c is not submitted with the JWK")
			}
			for what, x5c := range map[string]interface{}{
				"another key's certificate": []interface{}{cert(t, other)},
				"another key's leaf first":  []interface{}{cert(t, other), cert(t, key)},
				"an empty list":             []interface{}{},
				"a string":                  cert(t, key),
				"a list of numbers":         []interface{}{7},
				"not base64":                []interface{}{"!!"},
				"not a certificate":         []interface{}{"AAAA"},
			} {
				evaluator, err := resolve(x5c)
				if err == nil {
					t.Errorf("%s: verified", what)
				}
				if len(evaluator.requests) != 0 {
					t.Errorf("%s: submitted for trust evaluation", what)
				}
			}
		})
	}

	// RSA: go-jose makes the same check.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"credential_issuer": signedFixtureID})
	token, err := tok.SignedString(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	for what, certKey := range map[string]*rsa.PrivateKey{"own": rsaKey, "other": otherRSA} {
		entry := map[string]interface{}{"kty": "RSA", "n": b64(rsaKey.N.Bytes()), "e": b64(big.NewInt(int64(rsaKey.E)).Bytes()), "x5c": []interface{}{cert(t, certKey)}}
		evaluator := &mockTrustEvaluator{decision: true}
		_, err := resolveSignedMetadataFieldWith(t, nil, evaluator, map[string]interface{}{"keys": []interface{}{entry}}, token)
		if (err == nil) != (what == "own") {
			t.Errorf("RSA entry with its %s certificate: err = %v", what, err)
		}
	}
}

// The key set named by jwks_uri is read entry by entry too, and a response
// that is not a usable key set fails the verification.
func TestResolve_SignedMetadata_JWKSURIEntries(t *testing.T) {
	key := sigalgtest.GenerateKey(t, "Ed448")
	token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))
	good, _ := json.Marshal(map[string]interface{}{"keys": []interface{}{map[string]interface{}{"kty": "FUTURE"}, publicJWK(t, key.Public(), "k1")}})
	for name, tc := range map[string]struct {
		status int
		body   string
		ok     bool
	}{
		"a key set":       {200, string(good), true},
		"no usable entry": {200, `{"keys":["x",7]}`, false},
		"no keys":         {200, `{"keys":[]}`, false},
		"not JSON":        {200, `nope`, false},
		"not found":       {404, string(good), false},
	} {
		t.Run(name, func(t *testing.T) {
			keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body)) //nolint:errcheck
			}))
			defer keys.Close()
			outer := map[string]interface{}{"credential_issuer": signedFixtureID, "jwks_uri": keys.URL, "signed_metadata": token}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(outer) //nolint:errcheck
			}))
			defer server.Close()
			resolver, err := New(Config{HTTPClient: fixtureClient(server), AllowHTTP: true, CacheDisabled: true, MetadataType: MetadataTypeAny, Algorithms: algSet("Ed448")})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resolver.Resolve(context.Background(), signedFixtureID); (err == nil) != tc.ok {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// unknownKeyCertificate returns a certificate crypto/x509 parses with no
// public key and that is not an Ed448 one: an Ed448 certificate whose
// SubjectPublicKeyInfo names X448 instead.
func unknownKeyCertificate(t *testing.T) []byte {
	t.Helper()
	key, _ := sigalgtest.GenerateKey(t, "Ed448").(ed448.PrivateKey)
	der := sigalgtest.Ed448Certificate(t, key)
	oid := []byte{0x06, 0x03, 0x2b, 0x65, 0x71}
	first := bytes.Index(der, oid)
	second := first + len(oid) + bytes.Index(der[first+len(oid):], oid)
	if first < 0 || second <= first {
		t.Fatal("Ed448 OID not found twice")
	}
	der[second+4] = 0x6f
	if cert, err := x509.ParseCertificate(der); err != nil || cert.PublicKey != nil {
		t.Fatalf("certificate: key %T, %v", cert.PublicKey, err)
	}
	return der
}

// A certificate whose key cannot be read is refused as an x5c leaf of the
// token, and makes a JWK that carries it unusable.
func TestResolve_SignedMetadata_UnreadableCertificateKey(t *testing.T) {
	key := sigalgtest.GenerateKey(t, "ES256")
	x5c := base64.StdEncoding.EncodeToString(unknownKeyCertificate(t))

	err := resolveJWTBody(t, nil, func(issuer string) string {
		claims, _ := json.Marshal(map[string]interface{}{"credential_issuer": issuer, "sub": issuer, "iat": time.Now().Unix()})
		return sigalgtest.SignJWT(t, key, map[string]any{"typ": "openidvci-issuer-metadata+jwt", "x5c": []string{x5c}}, claims)
	})
	if err == nil || !strings.Contains(err.Error(), "x5c leaf") {
		t.Errorf("application/jwt: err = %v", err)
	}

	entry := publicJWK(t, key.Public(), "k1")
	entry["x5c"] = []interface{}{x5c}
	token := sigalgtest.SignJWT(t, key, map[string]any{"kid": "k1"}, fieldClaims(t))
	if _, err := resolveSignedMetadataField(t, nil, map[string]interface{}{"keys": []interface{}{entry}}, token); err == nil {
		t.Error("signed_metadata: verified with a JWK whose x5c leaf key cannot be read")
	}
}
