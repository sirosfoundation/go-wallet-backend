package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// testKeys returns one signing key per algorithm the signer supports.
func testKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	keys := map[string]crypto.Signer{}
	for alg, curve := range map[string]elliptic.Curve{
		"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521(),
	} {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[alg] = k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys["EdDSA"] = ed
	return keys
}

// The algorithm comes from the key: the token carries it in its header and
// verifies under golang-jwt's stock method for that algorithm only.
func TestCryptoSigner_AlgorithmFollowsKey(t *testing.T) {
	for alg, key := range testKeys(t) {
		t.Run(alg, func(t *testing.T) {
			signer, err := NewCryptoSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			if got := signer.Alg(); got != alg {
				t.Fatalf("Alg() = %q, want %q", got, alg)
			}

			for name, token := range map[string]*jwt.Token{
				"NewToken": signer.NewToken(jwt.MapClaims{"sub": "test-subject"}),
				// A token created for another algorithm is signed, and
				// labelled, with the key's own.
				"foreign method": jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "test-subject"}),
			} {
				token.Header["typ"] = "test+jwt"
				tokenString, err := signer.SignToken(token)
				if err != nil {
					t.Fatalf("%s: SignToken: %v", name, err)
				}
				parsed, err := jwt.Parse(tokenString, func(*jwt.Token) (interface{}, error) {
					return key.Public(), nil
				}, jwt.WithValidMethods([]string{alg}))
				if err != nil {
					t.Fatalf("%s: Parse: %v", name, err)
				}
				if parsed.Header["alg"] != alg || parsed.Header["typ"] != "test+jwt" {
					t.Errorf("%s: header = %v", name, parsed.Header)
				}
				if parsed.Claims.(jwt.MapClaims)["sub"] != "test-subject" {
					t.Errorf("%s: claims = %v", name, parsed.Claims)
				}
			}
		})
	}
}

func TestCryptoSigner_Verify(t *testing.T) {
	for alg, key := range testKeys(t) {
		t.Run(alg, func(t *testing.T) {
			signer, err := NewCryptoSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign("header.payload", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.Verify("header.payload", sig, key.Public()); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if err := signer.Verify("header.other", sig, key.Public()); err == nil {
				t.Fatal("Verify accepted a signature over other input")
			}
		})
	}
}

func TestCryptoSigner_RejectsUnsupportedKeys(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]crypto.Signer{"P-224": p224, "RSA": rsaKey, "nil": nil} {
		if _, err := NewCryptoSigner(s); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCryptoSigner_RejectsNonNilKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := NewCryptoSigner(key)
	if err != nil {
		t.Fatal(err)
	}

	_, err = signer.Sign("test-string", "unexpected-key")
	if err == nil {
		t.Fatal("Sign should reject non-nil key")
	}
}

// A DER signature whose integers do not fit the curve's coordinate width, or
// are not positive, is refused instead of truncated.
func TestECDSADERToRaw(t *testing.T) {
	der := func(r, s *big.Int) []byte {
		b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	wide := new(big.Int).Lsh(big.NewInt(1), 256) // 33 bytes

	out, err := ecdsaDERToRaw(der(big.NewInt(1), big.NewInt(2)), 32)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 64 || out[31] != 1 || out[63] != 2 {
		t.Fatalf("unexpected raw signature %x", out)
	}
	for name, sig := range map[string][]byte{
		"r too wide": der(wide, big.NewInt(1)),
		"s too wide": der(big.NewInt(1), wide),
		"zero r":     der(big.NewInt(0), big.NewInt(1)),
		"negative s": der(big.NewInt(1), big.NewInt(-1)),
		"not DER":    []byte("nope"),
	} {
		if _, err := ecdsaDERToRaw(sig, 32); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := ecdsaDERToRaw(der(wide, big.NewInt(1)), 48); err != nil {
		t.Errorf("33-byte r must fit 48-byte coordinates: %v", err)
	}
}
