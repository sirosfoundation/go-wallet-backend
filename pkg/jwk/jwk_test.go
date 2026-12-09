package jwk

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/gematik/zero-lab/go/brainpool"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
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
		"P-256":  elliptic.P256(),
		"P-384":  elliptic.P384(),
		"P-521":  elliptic.P521(),
		"BP-384": brainpool.P384r1(),
		"BP-512": brainpool.P512r1(),
	} {
		if got := CurveForName(name); got != curve {
			t.Errorf("CurveForName(%q) mismatch", name)
		}
		if got := NameForCurve(curve); got != name {
			t.Errorf("NameForCurve(%s) = %q", name, got)
		}
	}
	for _, name := range []string{"P-224", "secp256k1", "BP-256", "BP-320", "unsupported", ""} {
		if c := CurveForName(name); c != nil {
			t.Errorf("expected nil for %q curve", name)
		}
	}
	if got := NameForCurve(elliptic.P224()); got != "" {
		t.Errorf("NameForCurve(P-224) = %q, want empty", got)
	}
}

// A key of every supported kind survives FromPublicKey and ParsePublicKey,
// and its thumbprint is stable across the round trip.
func TestPublicKeyRoundTrip(t *testing.T) {
	for _, name := range sigalgtest.AllNames() {
		t.Run(name, func(t *testing.T) {
			pub := sigalgtest.GenerateKey(t, name).Public()
			m, err := FromPublicKey(pub)
			if err != nil {
				t.Fatalf("FromPublicKey: %v", err)
			}
			got, err := ParsePublicKey(m)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			if !got.(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
				t.Fatal("parsed key differs from the original")
			}
			tp, err := Thumbprint(m)
			if err != nil || tp == "" {
				t.Fatalf("Thumbprint: %q, %v", tp, err)
			}
			// Extra members do not change the thumbprint.
			m["kid"], m["use"] = "k1", "sig"
			if tp2, _ := Thumbprint(m); tp2 != tp {
				t.Error("thumbprint depends on members outside the required ones")
			}
		})
	}
}

// Coordinates of one curve presented under another curve's name are refused,
// Brainpool included.
func TestParseECPublicKey_CoordinatesOfAnotherCurve(t *testing.T) {
	p384 := sigalgtest.GenerateKey(t, "ES384").Public()
	m, err := FromPublicKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	for _, crv := range []string{"P-256", "BP-384", "BP-512", "P-521"} {
		m["crv"] = crv
		if _, err := ParsePublicKey(m); err == nil {
			t.Errorf("a P-384 point was accepted as %s", crv)
		}
	}
	bp := sigalgtest.GenerateKey(t, "BP384R1").Public()
	m, err = FromPublicKey(bp)
	if err != nil {
		t.Fatal(err)
	}
	m["crv"] = "P-384"
	if _, err := ParsePublicKey(m); err == nil {
		t.Error("a brainpoolP384r1 point was accepted as P-384")
	}
}

// RFC 8037 Appendix A.3: the thumbprint of the Ed25519 key of A.2.
func TestThumbprint_RFC8037(t *testing.T) {
	got, err := Thumbprint(map[string]interface{}{
		"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"; got != want {
		t.Errorf("thumbprint = %s, want %s", got, want)
	}
}

// The members hashed are the required ones of each key type, in order: an EC
// thumbprint keeps the form it always had, and an AKP thumbprint covers alg,
// kty and pub (RFC 9964 §6).
func TestThumbprint_Input(t *testing.T) {
	sum := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return base64.RawURLEncoding.EncodeToString(h[:])
	}
	for name, tc := range map[string]struct {
		jwk   map[string]interface{}
		input string
	}{
		"EC":  {map[string]interface{}{"kty": "EC", "crv": "P-384", "x": "eA", "y": "eQ", "d": "secret"}, `{"crv":"P-384","kty":"EC","x":"eA","y":"eQ"}`},
		"AKP": {map[string]interface{}{"kty": "AKP", "alg": "ML-DSA-65", "pub": "cHVi", "priv": "secret"}, `{"alg":"ML-DSA-65","kty":"AKP","pub":"cHVi"}`},
		"OKP": {map[string]interface{}{"kty": "OKP", "crv": "Ed448", "x": "eA"}, `{"crv":"Ed448","kty":"OKP","x":"eA"}`},
	} {
		got, err := Thumbprint(tc.jwk)
		if err != nil || got != sum(tc.input) {
			t.Errorf("%s: thumbprint = %q, %v; want the hash of %s", name, got, err, tc.input)
		}
	}
	for name, jwk := range map[string]map[string]interface{}{
		"AKP without alg": {"kty": "AKP", "pub": "cHVi"},
		"OKP without x":   {"kty": "OKP", "crv": "Ed448"},
		"RSA":             {"kty": "RSA", "n": "bg", "e": "AQAB"},
	} {
		if _, err := Thumbprint(jwk); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParsePublicKey_Refusals(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	for name, jwk := range map[string]map[string]interface{}{
		"unknown kty":             {"kty": "oct", "k": "eA"},
		"OKP X25519":              {"kty": "OKP", "crv": "X25519", "x": b64(make([]byte, 32))},
		"Ed25519 wrong size":      {"kty": "OKP", "crv": "Ed25519", "x": b64(make([]byte, 57))},
		"Ed448 wrong size":        {"kty": "OKP", "crv": "Ed448", "x": b64(make([]byte, 32))},
		"OKP bad base64":          {"kty": "OKP", "crv": "Ed448", "x": "***"},
		"AKP without alg":         {"kty": "AKP", "pub": b64(make([]byte, 1312))},
		"AKP unknown alg":         {"kty": "AKP", "alg": "ML-DSA-99", "pub": b64(make([]byte, 1312))},
		"AKP size of another set": {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64(make([]byte, 1312))},
		"AKP bad base64":          {"kty": "AKP", "alg": "ML-DSA-44", "pub": "***"},
	} {
		if _, err := ParsePublicKey(jwk); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := FromPublicKey("not a key"); err == nil {
		t.Error("FromPublicKey accepted a non-key")
	}
}

// Keys this package has no JWK form for are refused.
func TestFromPublicKey_Unsupported(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.PublicKey{
		"RSA": &rsaKey.PublicKey, "P-224": &p224.PublicKey, "nil": nil,
		"empty Brainpool key": &ecdsa.PublicKey{Curve: brainpool.P384r1()},
		"empty P-256 key":     &ecdsa.PublicKey{Curve: elliptic.P256()},
	} {
		if m, err := FromPublicKey(key); err == nil {
			t.Errorf("%s: got %v", name, m)
		}
	}
	if isBrainpool(elliptic.P224()) {
		t.Error("P-224 reported as Brainpool")
	}
}

// A key member has one accepted encoding. Base64url leaves unused bits in the
// last character; a value that sets them decodes to the same key and would
// give it a second thumbprint, so it is refused.
func TestParsePublicKey_NonCanonicalBase64(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// respell returns s with the unused low bits of its last character set.
	respell := func(s string) string {
		last := strings.IndexByte(alphabet, s[len(s)-1])
		return s[:len(s)-1] + string(alphabet[last|1])
	}
	tested := map[string]bool{}
	defer func() {
		for _, kty := range []string{"EC", "OKP", "AKP"} {
			if !tested[kty] {
				t.Errorf("no %s key was tested", kty)
			}
		}
	}()
	for _, name := range []string{"ES256", "ES512", "Ed25519", "ML-DSA-44", "ML-DSA-65", "BP512R1"} {
		m, err := FromPublicKey(sigalgtest.GenerateKey(t, name).Public())
		if err != nil {
			t.Fatal(err)
		}
		for _, member := range []string{"x", "y", "pub"} {
			v, ok := m[member].(string)
			if !ok {
				continue
			}
			// A line break, which the base64 decoder skips, is a second
			// spelling of any value.
			for _, alt := range []string{v[:1] + "\n" + v[1:], v + "\r\n", "\n" + v} {
				if b, err := base64.RawURLEncoding.DecodeString(alt); err != nil || !bytes.Equal(b, mustDecode(t, v)) {
					t.Fatalf("%s %s: line-break fixture does not decode to the same bytes (%v)", name, member, err)
				}
				changed := map[string]interface{}{}
				for k, val := range m {
					changed[k] = val
				}
				changed[member] = alt
				if _, err := ParsePublicKey(changed); err == nil {
					t.Errorf("%s: %s with a line break was accepted", name, member)
				}
				if tp, err := Thumbprint(changed); err == nil {
					t.Errorf("%s: %s with a line break got thumbprint %s", name, member, tp)
				}
			}
			if len(v)%4 == 0 {
				continue // every bit is used: no trailing-bit spelling
			}
			tested[m["kty"].(string)] = true
			alt := respell(v)
			if alt == v {
				t.Fatalf("%s %s: no unused bits to set", name, member)
			}
			// The fixture is a second spelling of the same bytes.
			a, _ := base64.RawURLEncoding.DecodeString(v)
			b, err := base64.RawURLEncoding.DecodeString(alt)
			if err != nil || !bytes.Equal(a, b) {
				t.Fatalf("%s %s: fixture does not decode to the same bytes (%v)", name, member, err)
			}
			changed := map[string]interface{}{}
			for k, val := range m {
				changed[k] = val
			}
			changed[member] = alt
			if _, err := ParsePublicKey(changed); err == nil {
				t.Errorf("%s: a second spelling of %s was accepted", name, member)
			}
			if tp, err := Thumbprint(changed); err == nil {
				t.Errorf("%s: a second spelling of %s got thumbprint %s", name, member, tp)
			}
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An EC coordinate with its leading zero byte dropped is the same point, and
// the coordinate helper pads it back, but as a JWK it is a second spelling
// with a second thumbprint: the JWK parser refuses it, on every curve.
func TestParseECPublicKey_ShortCoordinate(t *testing.T) {
	for _, name := range []string{"ES256", "ES384", "ES512", "BP384R1", "BP512R1"} {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 100000; i++ {
				pub := sigalgtest.GenerateKey(t, name).Public().(*ecdsa.PublicKey)
				m, err := FromPublicKey(pub)
				if err != nil {
					t.Fatal(err)
				}
				member := ""
				for _, c := range []string{"x", "y"} {
					if mustDecode(t, m[c].(string))[0] == 0 {
						member = c
					}
				}
				if member == "" {
					continue
				}
				full := mustDecode(t, m[member].(string))
				x, y := mustDecode(t, m["x"].(string)), mustDecode(t, m["y"].(string))
				if member == "x" {
					x = x[1:]
				} else {
					y = y[1:]
				}
				// The fixture is the same key: the lower-level helper builds it.
				same, err := BuildECPublicKeyFromCoordinates(pub.Curve, x, y)
				if err != nil || !same.Equal(pub) {
					t.Fatalf("short %s does not give the same key: %v", member, err)
				}
				short := map[string]interface{}{"kty": "EC", "crv": m["crv"],
					"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}
				if _, err := ParsePublicKey(short); err == nil {
					t.Fatalf("a %d-byte %s was accepted where %d are required", len(full)-1, member, len(full))
				}
				if _, err := ParsePublicKey(m); err != nil {
					t.Fatalf("the full-width key: %v", err)
				}
				// A published key is taken with the short coordinate, as the
				// same key.
				published, err := ParsePublishedPublicKey(short)
				if err != nil || !pub.Equal(published) {
					t.Fatalf("ParsePublishedPublicKey: %v", err)
				}
				return
			}
			t.Fatal("no key with a leading zero coordinate byte")
		})
	}
}
