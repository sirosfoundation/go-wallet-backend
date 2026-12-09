package service

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// testCOSECurves is the COSE curve identifier of each curve-based algorithm
// (IANA COSE Elliptic Curves).
var testCOSECurves = map[string]int64{
	"ES256": 1, "ES384": 2, "ES512": 3, "Ed25519": 6, "Ed448": 7, "BP384R1": 258, "BP512R1": 259,
}

// testCOSEKey encodes pub as a COSE_Key naming alg, or the key's own
// algorithm when alg is 0.
func testCOSEKey(t testing.TB, pub crypto.PublicKey, alg int64) []byte {
	t.Helper()
	a, ok := sigalg.ForKey(pub)
	if !ok {
		t.Fatalf("no algorithm for %T", pub)
	}
	if alg == 0 {
		alg = a.COSE
	}
	m, err := jwk.FromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	dec := func(name string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(m[name].(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var key map[int]any
	switch pub.(type) {
	case *ecdsa.PublicKey:
		key = map[int]any{1: 2, 3: alg, -1: testCOSECurves[a.Name], -2: dec("x"), -3: dec("y")}
	case ed25519.PublicKey, ed448.PublicKey:
		key = map[int]any{1: 1, 3: alg, -1: testCOSECurves[a.Name], -2: dec("x")}
	case *mldsa.PublicKey:
		key = map[int]any{1: 7, 3: alg, -1: dec("pub")}
	default:
		t.Fatalf("no COSE encoding for %T", pub)
	}
	raw, err := webauthncbor.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A COSE key of every algorithm reads as the JWK of the same key, so both
// have one thumbprint.
func TestParseCOSECredentialKey_EveryAlgorithm(t *testing.T) {
	for _, a := range sigalg.All() {
		t.Run(a.Name, func(t *testing.T) {
			pub := sigalgtest.GenerateKey(t, a.Name).Public()
			got, err := parseCOSECredentialKey(testCOSEKey(t, pub, 0))
			if err != nil {
				t.Fatal(err)
			}
			if got.Alg != a {
				t.Fatalf("algorithm = %s", got.Alg.Name)
			}
			if !got.Key.(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
				t.Fatal("parsed key differs")
			}
			want, err := jwk.FromPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			wantTP, _ := jwk.Thumbprint(want)
			gotTP, err := jwk.Thumbprint(got.JWK)
			if err != nil || gotTP != wantTP {
				t.Fatalf("thumbprint = %q (%v), want %q", gotTP, err, wantTP)
			}
		})
	}
}

// The algorithm a COSE key names must be its key's own, and its encoding
// must be the full-width one.
func TestParseCOSECredentialKey_Refusals(t *testing.T) {
	key := func(name string) crypto.PublicKey { return sigalgtest.GenerateKey(t, name).Public() }
	for name, raw := range map[string][]byte{
		"P-384 under ES256":      testCOSEKey(t, key("ES384"), -7),
		"P-384 under ESP256":     testCOSEKey(t, key("ES384"), -9),
		"P-256 under ESP384":     testCOSEKey(t, key("ES256"), -51),
		"Brainpool under ESP384": testCOSEKey(t, key("BP384R1"), -51),
		"P-256 under ES384":      testCOSEKey(t, key("ES256"), -35),
		"P-256 under ML-DSA-44":  testCOSEKey(t, key("ES256"), -48),
		"Brainpool under ES384":  testCOSEKey(t, key("BP384R1"), -35),
		"P-384 under ESB384":     testCOSEKey(t, key("ES384"), -267),
		"Ed448 under Ed25519":    testCOSEKey(t, key("Ed448"), -19),
		"Ed25519 under Ed448":    testCOSEKey(t, key("Ed25519"), -53),
		"Ed25519 under ES256":    testCOSEKey(t, key("Ed25519"), -7),
		"ML-DSA-44 key as -65":   testCOSEKey(t, key("ML-DSA-44"), -49),
		"ML-DSA under ES256":     testCOSEKey(t, key("ML-DSA-65"), -7),
		"ML-DSA under EdDSA":     testCOSEKey(t, key("ML-DSA-65"), -8),
		"not CBOR":               []byte("nope"),
		"unknown key type":       mustCBOR(t, map[int]any{1: 3, 3: -257}),
		"P-384 short coordinate": mustCBOR(t, map[int]any{1: 2, 3: -35, -1: 2, -2: make([]byte, 32), -3: make([]byte, 32)}),
		"P-256 long coordinate":  mustCBOR(t, map[int]any{1: 2, 3: -7, -1: 1, -2: make([]byte, 48), -3: make([]byte, 48)}),
		"point not on the curve": mustCBOR(t, map[int]any{1: 2, 3: -7, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)}),
		"Edwards curve as EC2":   mustCBOR(t, map[int]any{1: 2, 3: -8, -1: 6, -2: make([]byte, 32), -3: make([]byte, 32)}),
		"P-256 as OKP":           mustCBOR(t, map[int]any{1: 1, 3: -7, -1: 1, -2: make([]byte, 32)}),
		"unknown curve":          mustCBOR(t, map[int]any{1: 2, 3: -7, -1: 257, -2: make([]byte, 40), -3: make([]byte, 40)}),
		"short ML-DSA key":       mustCBOR(t, map[int]any{1: 7, 3: -48, -1: make([]byte, 32)}),
	} {
		if got, err := parseCOSECredentialKey(raw); err == nil {
			t.Errorf("%s: accepted as %s", name, got.Alg.Name)
		}
	}
	// An Edwards key is accepted under the generic EdDSA identifier, and
	// Ed25519 under its fully-specified one.
	for name, raw := range map[string][]byte{
		"Ed448 under EdDSA":   testCOSEKey(t, key("Ed448"), -8),
		"Ed25519 under EdDSA": testCOSEKey(t, key("Ed25519"), -8),
		"Ed25519 under -19":   testCOSEKey(t, key("Ed25519"), -19),
		"P-256 under ESP256":  testCOSEKey(t, key("ES256"), -9),
		"P-384 under ESP384":  testCOSEKey(t, key("ES384"), -51),
		"P-521 under ESP512":  testCOSEKey(t, key("ES512"), -52),
	} {
		if _, err := parseCOSECredentialKey(raw); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A coordinate with its leading zero byte dropped is still the same point, but
// not the encoding a JWK has: it is refused, so one key has one thumbprint.
func TestParseCOSECredentialKey_ShortCoordinate(t *testing.T) {
	for i := 0; i < 100000; i++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		x, y := point[1:33], point[33:]
		if x[0] != 0 {
			continue
		}
		if _, err := parseCOSECredentialKey(mustCBOR(t, map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})); err != nil {
			t.Fatalf("full-width key: %v", err)
		}
		if got, err := parseCOSECredentialKey(mustCBOR(t, map[int]any{1: 2, 3: -7, -1: 1, -2: x[1:], -3: y})); err == nil {
			t.Fatalf("short x accepted as %s", got.Alg.Name)
		}
		return
	}
	t.Fatal("no key with a leading zero coordinate byte")
}

// A key may leave out crv when its algorithm is a fully specified identifier,
// which names the curve; it reads as the same key, with the same thumbprint,
// as one that states it. A generic identifier needs crv.
func TestParseCOSECredentialKey_OmittedCurve(t *testing.T) {
	for alg, name := range map[int64]string{-9: "ES256", -51: "ES384", -52: "ES512", -19: "Ed25519", -53: "Ed448"} {
		pub := sigalgtest.GenerateKey(t, name).Public()
		m, err := jwk.FromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		dec := func(member string) []byte {
			b, err := base64.RawURLEncoding.DecodeString(m[member].(string))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		key := map[int]any{1: 2, 3: alg, -2: dec("x")}
		okp := name == "Ed25519" || name == "Ed448"
		if okp {
			key[1] = 1
		} else {
			key[-3] = dec("y")
		}
		got, err := parseCOSECredentialKey(mustCBOR(t, key))
		if err != nil {
			t.Errorf("%s (alg %d) without crv: %v", name, alg, err)
			continue
		}
		want, err := parseCOSECredentialKey(testCOSEKey(t, pub, alg))
		if err != nil {
			t.Fatal(err)
		}
		gotTP, _ := jwk.Thumbprint(got.JWK)
		wantTP, _ := jwk.Thumbprint(want.JWK)
		if got.Alg.Name != name || gotTP != wantTP {
			t.Errorf("%s without crv: %s %s, want %s", name, got.Alg.Name, gotTP, wantTP)
		}
		// The same key under its generic identifier needs crv. Ed448 has no
		// other identifier than -53; EdDSA (-8) is its generic one.
		generic := got.Alg.COSE
		if name == "Ed448" {
			generic = -8
		}
		key[3] = generic
		if _, err := parseCOSECredentialKey(mustCBOR(t, key)); err == nil {
			t.Errorf("%s under generic alg %d was accepted without crv", name, generic)
		}
		// A stated curve that is not the implied one is refused.
		key[3], key[-1] = alg, 2
		switch {
		case name == "ES384":
			key[-1] = 1
		case name == "Ed448":
			key[-1] = 6
		case okp:
			key[-1] = 7
		}
		if _, err := parseCOSECredentialKey(mustCBOR(t, key)); err == nil {
			t.Errorf("%s (alg %d) was accepted with another curve", name, alg)
		}
	}
}

func mustCBOR(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := webauthncbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
