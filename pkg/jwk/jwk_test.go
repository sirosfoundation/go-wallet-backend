package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestThumbprint(t *testing.T) {
	// Known test vector
	jwk := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x-value",
		"y":   "test-y-value",
	}

	jkt, err := Thumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}

	if jkt == "" {
		t.Fatal("JKT should not be empty")
	}

	// Verify deterministic
	jkt2, _ := Thumbprint(jwk)
	if jkt != jkt2 {
		t.Fatal("JKT should be deterministic")
	}
}

func TestThumbprint_UnsupportedKeyType(t *testing.T) {
	_, err := Thumbprint(map[string]interface{}{
		"kty": "RSA",
		"n":   "test",
	})
	if err == nil {
		t.Error("expected error for RSA key type")
	}
}

func TestThumbprint_IncompleteJWK(t *testing.T) {
	_, err := Thumbprint(map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		// missing x and y
	})
	if err == nil {
		t.Error("expected error for incomplete EC JWK")
	}
}

func TestParseECPublicKey(t *testing.T) {
	// Generate a key and round-trip through JWK
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	xBytes := key.PublicKey.X.Bytes()
	yBytes := key.PublicKey.Y.Bytes()
	for len(xBytes) < 32 {
		xBytes = append([]byte{0}, xBytes...)
	}
	for len(yBytes) < 32 {
		yBytes = append([]byte{0}, yBytes...)
	}

	jwk := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}

	parsed, err := ParseECPublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}

	if parsed.X.Cmp(key.PublicKey.X) != 0 || parsed.Y.Cmp(key.PublicKey.Y) != 0 {
		t.Fatal("parsed key doesn't match original")
	}
}

func TestParseECPublicKey_InvalidCurve(t *testing.T) {
	jwk := map[string]interface{}{
		"kty": "EC",
		"crv": "P-999",
		"x":   base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}),
		"y":   base64.RawURLEncoding.EncodeToString([]byte{4, 5, 6}),
	}
	_, err := ParseECPublicKey(jwk)
	if err == nil {
		t.Error("expected error for unsupported curve")
	}
}

func TestParseECPublicKey_MissingFields(t *testing.T) {
	// Missing x
	_, err := ParseECPublicKey(map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"y":   "AAAA",
	})
	if err == nil {
		t.Error("expected error for missing x")
	}

	// Missing crv
	_, err = ParseECPublicKey(map[string]interface{}{
		"kty": "EC",
		"x":   "AAAA",
		"y":   "BBBB",
	})
	if err == nil {
		t.Error("expected error for missing crv")
	}
}

func TestParseECPublicKey_WrongKeyType(t *testing.T) {
	_, err := ParseECPublicKey(map[string]interface{}{
		"kty": "RSA",
	})
	if err == nil {
		t.Error("expected error for RSA key type")
	}
}

func TestCurveForName(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{
		"P-256": elliptic.P256(),
		"P-384": elliptic.P384(),
		"P-521": elliptic.P521(),
	} {
		if got := CurveForName(name); got != curve {
			t.Errorf("CurveForName(%q) mismatch", name)
		}
		if got := NameForCurve(curve); got != name {
			t.Errorf("NameForCurve(%s) = %q", name, got)
		}
	}
	for _, name := range []string{"P-224", "secp256k1", "unsupported", ""} {
		if c := CurveForName(name); c != nil {
			t.Errorf("expected nil for %q curve", name)
		}
	}
	if got := NameForCurve(elliptic.P224()); got != "" {
		t.Errorf("NameForCurve(P-224) = %q, want empty", got)
	}
}

// A key on each supported curve survives the JWK round trip, coordinates at
// the curve's own width.
func TestParseECPublicKey_AllCurves(t *testing.T) {
	for _, crv := range []string{"P-256", "P-384", "P-521"} {
		t.Run(crv, func(t *testing.T) {
			curve := CurveForName(crv)
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			size := (curve.Params().BitSize + 7) / 8
			got, err := ParseECPublicKey(map[string]interface{}{
				"kty": "EC",
				"crv": crv,
				"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, size))),
				"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, size))),
			})
			if err != nil {
				t.Fatalf("ParseECPublicKey: %v", err)
			}
			if !got.Equal(&key.PublicKey) {
				t.Fatal("parsed key differs from the original")
			}
		})
	}
}

// Coordinates of one curve presented under another curve's name are refused.
func TestParseECPublicKey_CoordinatesOfAnotherCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseECPublicKey(map[string]interface{}{
		"kty": "EC",
		"crv": "P-384",
		"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	})
	if err == nil {
		t.Fatal("expected a P-256 point to be refused as P-384")
	}
}

func TestCheckAlgMatchesKey(t *testing.T) {
	keys := map[string]*ecdsa.PrivateKey{}
	for alg, curve := range map[string]elliptic.Curve{
		"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521(),
	} {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[alg] = k
		if got := ECDSAAlgForCurve(curve); got != alg {
			t.Errorf("ECDSAAlgForCurve = %q, want %q", got, alg)
		}
	}
	for keyAlg, k := range keys {
		for _, alg := range []string{"ES256", "ES384", "ES512", "RS256", "none", ""} {
			err := CheckAlgMatchesKey(alg, &k.PublicKey)
			if (err == nil) != (alg == keyAlg) {
				t.Errorf("alg %q with a %s key: err = %v", alg, keyAlg, err)
			}
		}
	}

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAlgMatchesKey("ES256", &p224.PublicKey); err == nil {
		t.Error("expected a P-224 key to be refused")
	}
	if got := ECDSAAlgForCurve(elliptic.P224()); got != "" {
		t.Errorf("ECDSAAlgForCurve(P-224) = %q, want empty", got)
	}

	// Keys that are not ECDSA carry no curve to compare.
	if err := CheckAlgMatchesKey("EdDSA", []byte("not an ecdsa key")); err != nil {
		t.Errorf("non-ECDSA key: %v", err)
	}
}
