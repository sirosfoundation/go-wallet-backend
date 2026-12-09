package sigalg_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

var input = []byte("header.payload")

// Every algorithm signs and verifies, is the one algorithm of its own key,
// and refuses a tampered message, a tampered signature and every other
// algorithm's key.
func TestEveryAlgorithmSignsAndVerifies(t *testing.T) {
	keys := map[string]crypto.Signer{}
	for _, name := range sigalgtest.AllNames() {
		keys[name] = sigalgtest.GenerateKey(t, name)
	}
	for _, a := range sigalg.All() {
		t.Run(a.Name, func(t *testing.T) {
			key := keys[a.Name]
			if got, ok := sigalg.ForKey(key.Public()); !ok || got != a {
				t.Fatalf("ForKey = %v, want %s", got, a.Name)
			}
			sig := sigalgtest.Sign(t, key, input)
			if err := a.Verify(key.Public(), input, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if err := a.Verify(key.Public(), []byte("header.other"), sig); err == nil {
				t.Error("a signature over other input verified")
			}
			bad := slices.Clone(sig)
			bad[len(bad)/2] ^= 1
			if err := a.Verify(key.Public(), input, bad); err == nil {
				t.Error("a tampered signature verified")
			}
			if err := a.Verify(key.Public(), input, sig[:len(sig)-1]); err == nil {
				t.Error("a truncated signature verified")
			}
			for other, otherKey := range keys {
				if other == a.Name {
					continue
				}
				if a.KeyOK(otherKey.Public()) {
					t.Errorf("%s accepts a %s key", a.Name, other)
				}
				if err := a.Verify(otherKey.Public(), input, sig); err == nil {
					t.Errorf("verified with a %s key", other)
				}
				if _, err := a.Sign(otherKey, input); err == nil {
					t.Errorf("signed with a %s key", other)
				}
			}
		})
	}
}

// A JWS is accepted only under a name of its key's own algorithm.
func TestForJWS(t *testing.T) {
	var names []string
	for _, a := range sigalg.All() {
		names = append(names, a.Accept...)
	}
	names = append(names, "RS256", "none", "HS256", "")
	for _, a := range sigalg.All() {
		pub := sigalgtest.GenerateKey(t, a.Name).Public()
		for _, name := range names {
			got, err := sigalg.ForJWS(name, pub)
			want := slices.Contains(a.Accept, name)
			if (err == nil) != want || (want && got != a) {
				t.Errorf("ForJWS(%q, %s key) = %v, %v", name, a.Name, got, err)
			}
		}
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sigalg.ForJWS("RS256", &rsaKey.PublicKey); err == nil {
		t.Error("an RSA key was accepted")
	}
}

// Ed25519 keeps the "EdDSA" header value deployed verifiers expect and is also
// accepted under its fully-specified name; Ed448 has the latter only.
func TestEdDSANames(t *testing.T) {
	ed25519Alg, _ := sigalg.ByName("Ed25519")
	ed448Alg, _ := sigalg.ByName("Ed448")
	if ed25519Alg.JWS != "EdDSA" || !slices.Equal(ed25519Alg.Accept, []string{"EdDSA", "Ed25519"}) {
		t.Errorf("Ed25519: JWS %q, Accept %v", ed25519Alg.JWS, ed25519Alg.Accept)
	}
	if ed448Alg.JWS != "Ed448" || !slices.Equal(ed448Alg.Accept, []string{"Ed448"}) {
		t.Errorf("Ed448: JWS %q, Accept %v", ed448Alg.JWS, ed448Alg.Accept)
	}
}

// The default Set is the registered algorithms; Brainpool is in a Set only
// when named.
func TestSets(t *testing.T) {
	def := sigalg.DefaultSet()
	want := []string{"ES256", "ES384", "ES512", "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	if got := sigalg.Names(def.Algorithms()); !slices.Equal(got, want) {
		t.Fatalf("default set = %v, want %v", got, want)
	}
	for _, name := range []string{"BP384R1", "BP512R1"} {
		a, ok := sigalg.ByName(name)
		if !ok || a.Registered || a.Signs || def.Has(a) {
			t.Errorf("%s: ok=%v registered=%v signs=%v inDefault=%v", name, ok, a.Registered, a.Signs, def.Has(a))
		}
	}

	if s, err := sigalg.SetOrDefault(nil); err != nil || !slices.Equal(sigalg.Names(s.Algorithms()), want) {
		t.Errorf("SetOrDefault(nil) = %v, %v", s, err)
	}
	s, err := sigalg.SetOrDefault([]string{"ML-DSA-65", "BP384R1"})
	if err != nil || !slices.Equal(sigalg.Names(s.Algorithms()), []string{"ML-DSA-65", "BP384R1"}) {
		t.Errorf("explicit set = %v, %v", s, err)
	}
	for _, bad := range [][]string{{"ES256", "nope"}, {"ES256", "ES256"}, {"EdDSA"}, {"es256"}} {
		if _, err := sigalg.NewSet(bad...); err == nil {
			t.Errorf("NewSet(%v) succeeded", bad)
		}
	}
	if (sigalg.Set{}).Has(sigalg.All()[0]) {
		t.Error("the zero Set accepts an algorithm")
	}
}

// Set.Verify applies the Set: an algorithm outside it is refused although the
// signature is valid.
func TestSetVerify(t *testing.T) {
	only256 := sigalg.MustSet("ES256")
	withBP := sigalg.MustSet("ES256", "BP384R1")
	for _, tc := range []struct {
		name string
		set  sigalg.Set
		ok   bool
	}{
		{"ES256", only256, true},
		{"ES384", only256, false},
		{"ML-DSA-44", only256, false},
		{"BP384R1", sigalg.DefaultSet(), false},
		{"BP384R1", withBP, true},
		{"Ed448", sigalg.DefaultSet(), true},
		{"ML-DSA-87", sigalg.DefaultSet(), true},
		{"ES256", sigalg.Set{}, false},
	} {
		a, _ := sigalg.ByName(tc.name)
		key := sigalgtest.GenerateKey(t, tc.name)
		sig := sigalgtest.Sign(t, key, input)
		err := tc.set.Verify(a.JWS, key.Public(), input, sig)
		if (err == nil) != tc.ok {
			t.Errorf("%s in %v: err = %v, want ok=%v", tc.name, sigalg.Names(tc.set.Algorithms()), err, tc.ok)
		}
		if _, err := tc.set.AcceptKey(key.Public()); (err == nil) != tc.ok {
			t.Errorf("AcceptKey(%s): err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// opaque presents a key the way a PKCS#11 or HSM signer does.
type opaque struct{ crypto.Signer }

// Brainpool is verified only: no signer signs with it, in memory or not, and
// a signature made elsewhere verifies.
func TestBrainpoolIsVerifiedOnly(t *testing.T) {
	for _, name := range []string{"BP384R1", "BP512R1"} {
		a, _ := sigalg.ByName(name)
		key := sigalgtest.GenerateKey(t, name)
		if _, err := a.Sign(key, input); err == nil {
			t.Errorf("%s signed with an in-memory key", name)
		}
		if _, err := a.Sign(opaque{key}, input); err == nil {
			t.Errorf("%s signed with an opaque signer", name)
		}
		if _, err := jwt.GetSigningMethod(a.JWS).Sign("header.payload", key); err == nil {
			t.Errorf("%s signed through golang-jwt", name)
		}
		if err := a.Verify(key.Public(), input, sigalgtest.Sign(t, key, input)); err != nil {
			t.Errorf("%s: a signature made elsewhere does not verify: %v", name, err)
		}
	}
}

// Every "alg" value resolves in golang-jwt, and a token round-trips through
// it for each algorithm.
func TestGolangJWTIntegration(t *testing.T) {
	for _, a := range sigalg.All() {
		t.Run(a.Name, func(t *testing.T) {
			key := sigalgtest.GenerateKey(t, a.Name)
			for _, name := range a.Accept {
				if jwt.GetSigningMethod(name) == nil {
					t.Fatalf("golang-jwt does not know %q", name)
				}
			}
			sig := sigalgtest.Sign(t, key, input)
			for _, name := range a.Accept {
				if err := jwt.GetSigningMethod(name).Verify(string(input), sig, key.Public()); err != nil {
					t.Errorf("golang-jwt %q Verify: %v", name, err)
				}
			}
		})
	}
}

func TestECDSADERToRaw(t *testing.T) {
	if _, err := sigalg.ECDSADERToRaw([]byte("nope"), 32); err == nil {
		t.Error("garbage accepted")
	}
	// 0x30 0x06 0x02 0x01 0x01 0x02 0x01 0x02: r=1, s=2.
	out, err := sigalg.ECDSADERToRaw([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, 32)
	if err != nil || len(out) != 64 || out[31] != 1 || out[63] != 2 {
		t.Errorf("r=1,s=2: %x, %v", out, err)
	}
	// r=0 is refused, and so is an integer wider than the coordinate.
	if _, err := sigalg.ECDSADERToRaw([]byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02}, 32); err == nil {
		t.Error("r=0 accepted")
	}
	if _, err := sigalg.ECDSADERToRaw([]byte{0x30, 0x07, 0x02, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02}, 1); err == nil {
		t.Error("a two-byte r was accepted for one-byte coordinates")
	}
	if _, err := sigalg.ECDSADERToRaw([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00}, 32); err == nil {
		t.Error("trailing data accepted")
	}
}

// The golang-jwt methods this package registers sign with a crypto.Signer and
// refuse any other key, and a key of another algorithm.
func TestJWTMethodSign(t *testing.T) {
	for _, a := range sigalg.All() {
		for _, name := range a.Accept {
			m := jwt.GetSigningMethod(name)
			if !strings.Contains(fmt.Sprintf("%T", m), "sigalg.") {
				continue // golang-jwt's own method
			}
			if m.Alg() != name {
				t.Errorf("Alg() = %q, want %q", m.Alg(), name)
			}
			key := sigalgtest.GenerateKey(t, a.Name)
			sig, err := m.Sign("header.payload", key)
			if !a.Signs {
				// Verified only; TestBrainpoolIsVerifiedOnly covers the refusal.
				sig, err = sigalgtest.Sign(t, key, []byte("header.payload")), nil
			}
			if err != nil {
				t.Fatalf("%s: Sign: %v", name, err)
			}
			if err := m.Verify("header.payload", sig, key.Public()); err != nil {
				t.Errorf("%s: Verify: %v", name, err)
			}
			if _, err := m.Sign("header.payload", key.Public()); err == nil {
				t.Errorf("%s: signed with a public key", name)
			}
			if _, err := m.Sign("header.payload", sigalgtest.GenerateKey(t, "ES256")); err == nil {
				t.Errorf("%s: signed with a P-256 key", name)
			}
			if err := m.Verify("header.payload", sig, sigalgtest.GenerateKey(t, "ES256").Public()); err == nil {
				t.Errorf("%s: verified under a P-256 key", name)
			}
		}
	}
}

func TestLookupsAndSetEdges(t *testing.T) {
	for _, a := range sigalg.All() {
		got, ok := sigalg.ByCOSE(a.COSE)
		if !ok || got != a {
			t.Errorf("sigalg.ByCOSE(%d) = %v, want %s", a.COSE, got, a.Name)
		}
		if a.String() != a.Name {
			t.Errorf("String() = %q", a.String())
		}
	}
	if _, ok := sigalg.ByCOSE(-257); ok {
		t.Error("ByCOSE knows RS256")
	}

	// JWSNames is every header value the Set accepts.
	names := sigalg.MustSet("ES256", "Ed25519", "ML-DSA-44").JWSNames()
	want := map[string]bool{"ES256": true, "EdDSA": true, "Ed25519": true, "ML-DSA-44": true}
	if len(names) != len(want) {
		t.Errorf("JWSNames = %v", names)
	}
	for _, n := range names {
		if !want[n] {
			t.Errorf("JWSNames has %q", n)
		}
	}

	defer func() {
		if recover() == nil {
			t.Error("MustSet accepted an unknown name")
		}
	}()
	sigalg.MustSet("nope")
}

// Keys and signatures outside the table are refused, not passed on.
func TestRefusals(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sigalg.DefaultSet().AcceptKey(&rsaKey.PublicKey); err == nil {
		t.Error("AcceptKey took an RSA key")
	}
	if err := sigalg.DefaultSet().Verify("RS256", &rsaKey.PublicKey, []byte("x"), []byte("y")); err == nil {
		t.Error("Verify took an RSA key")
	}
	es256, _ := sigalg.ByName("ES256")
	if _, err := es256.Sign(sigalgtest.GenerateKey(t, "ES384"), []byte("x")); err == nil {
		t.Error("ES256 signed with a P-384 key")
	}
	// A signature of the wrong length is refused before verification.
	for _, name := range []string{"Ed25519", "Ed448", "ML-DSA-44", "ES256"} {
		a, _ := sigalg.ByName(name)
		key := sigalgtest.GenerateKey(t, name)
		sig, err := a.Sign(key, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Verify(key.Public(), []byte("x"), sig[:len(sig)-1]); err == nil {
			t.Errorf("%s: short signature verified", name)
		}
	}
}
