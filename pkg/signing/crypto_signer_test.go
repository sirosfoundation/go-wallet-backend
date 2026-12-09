package signing

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// allAlgs is a Set of every algorithm, Brainpool included.
func allAlgs() sigalg.Set { return sigalg.MustSet(sigalgtest.AllNames()...) }

// The algorithm comes from the key: the token carries it in its header and
// verifies under golang-jwt's method for that algorithm only.
func TestCryptoSigner_AlgorithmFollowsKey(t *testing.T) {
	for _, a := range sigalg.All() {
		t.Run(a.Name, func(t *testing.T) {
			key := sigalgtest.GenerateKey(t, a.Name)
			signer, err := NewCryptoSignerFor(key, allAlgs())
			if !a.Signs {
				if err == nil {
					t.Fatalf("a %s key was accepted for signing", a.Name)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if signer.Alg() != a.JWS || signer.Algorithm() != a {
				t.Fatalf("Alg() = %q, Algorithm() = %v; want %s", signer.Alg(), signer.Algorithm(), a.Name)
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
				}, jwt.WithValidMethods([]string{a.JWS}))
				if err != nil {
					t.Fatalf("%s: Parse: %v", name, err)
				}
				if parsed.Header["alg"] != a.JWS || parsed.Header["typ"] != "test+jwt" {
					t.Errorf("%s: header = %v", name, parsed.Header)
				}
				if parsed.Claims.(jwt.MapClaims)["sub"] != "test-subject" {
					t.Errorf("%s: claims = %v", name, parsed.Claims)
				}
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

// The list given for this use of the key decides which keys are wrapped.
func TestCryptoSigner_AllowedAlgorithms(t *testing.T) {
	for _, a := range sigalg.All() {
		key := sigalgtest.GenerateKey(t, a.Name)
		// The default is the registered algorithms.
		if _, err := NewCryptoSigner(key); (err == nil) != (a.Registered && a.Signs) {
			t.Errorf("default, %s: err = %v", a.Name, err)
		}
		only := sigalg.MustSet("ML-DSA-65", "BP512R1")
		want := a.Name == "ML-DSA-65" // BP512R1 is listed, and verified only
		if _, err := NewCryptoSignerFor(key, only); (err == nil) != want {
			t.Errorf("explicit list, %s: err = %v", a.Name, err)
		}
		if _, err := NewCryptoSignerFor(key, sigalg.Set{}); err == nil {
			t.Errorf("empty Set accepted a %s key", a.Name)
		}
	}
}

func TestCryptoSigner_RejectsUnsupportedKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCryptoSignerFor(rsaKey, allAlgs()); err == nil {
		t.Error("RSA: expected an error")
	}
	if _, err := NewCryptoSignerFor(nil, allAlgs()); err == nil {
		t.Error("nil: expected an error")
	}
}

// opaqueSigner presents a key the way a PKCS#11 or HSM signer does.
type opaqueSigner struct{ crypto.Signer }

// A Brainpool key is refused for signing even when its algorithm is listed,
// in memory or behind an opaque signer.
func TestCryptoSigner_BrainpoolIsVerifiedOnly(t *testing.T) {
	for _, name := range []string{"BP384R1", "BP512R1"} {
		key := sigalgtest.GenerateKey(t, name)
		if _, err := NewCryptoSignerFor(key, allAlgs()); err == nil {
			t.Errorf("an in-memory %s key was accepted for signing", name)
		}
		if _, err := NewCryptoSignerFor(opaqueSigner{key}, sigalg.MustSet(name)); err == nil {
			t.Errorf("an opaque %s key was accepted for signing", name)
		}
	}
}

func TestCryptoSigner_RejectsNonNilKey(t *testing.T) {
	signer, err := NewCryptoSigner(sigalgtest.GenerateKey(t, "ES256"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = signer.Sign("test-string", "unexpected-key"); err == nil {
		t.Fatal("Sign should reject non-nil key")
	}
}
