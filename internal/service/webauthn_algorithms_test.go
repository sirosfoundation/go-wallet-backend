package service

import (
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

func passkeyNames(algs []passkeyAlgorithm) []string {
	var out []string
	for _, a := range algs {
		out = append(out, a.Name)
	}
	return out
}

// The table agrees with the sigalg table, lists nothing twice, and keeps
// ES256 first.
func TestPasskeyAlgorithms_Table(t *testing.T) {
	names, ids := map[string]bool{}, map[webauthncose.COSEAlgorithmIdentifier]bool{}
	for _, a := range passkeyAlgorithms {
		if names[a.Name] || ids[a.COSE] {
			t.Errorf("%s (%d) listed twice", a.Name, a.COSE)
		}
		names[a.Name], ids[a.COSE] = true, true
		if a.Name == config.PasskeyAlgRS256 {
			continue
		}
		alg, ok := sigalg.ByName(a.Name)
		if !ok || alg.COSE != int64(a.COSE) {
			t.Errorf("%s: not the sigalg entry (COSE %d)", a.Name, a.COSE)
			continue
		}
		// Brainpool is opt-in here as everywhere.
		if a.Default && !alg.Registered {
			t.Errorf("%s is offered by default", a.Name)
		}
	}
	// Every sigalg algorithm can be named in server.passkey_algorithms.
	for _, a := range sigalg.All() {
		if !names[a.Name] {
			t.Errorf("%s has no passkey entry", a.Name)
		}
	}
	if passkeyAlgorithms[0].Name != "ES256" {
		t.Error("ES256 must stay the most preferred algorithm")
	}
}

// Verifiable is exactly what the WebAuthn library does: an algorithm is
// marked verifiable if and only if the library verifies a signature of it.
// When the library gains an algorithm this fails until the entry is flipped.
func TestPasskeyAlgorithms_VerifiableMatchesLibrary(t *testing.T) {
	for _, a := range passkeyAlgorithms {
		alg, ok := sigalg.ByName(a.Name)
		if !ok {
			continue // RS256
		}
		key := sigalgtest.GenerateKey(t, a.Name)
		data := []byte("authenticator data and client data hash")
		verified := false
		if parsed, err := webauthncose.ParsePublicKey(testCOSEKey(t, key.Public(), 0)); err == nil {
			verified, _ = webauthncose.VerifySignature(parsed, data, webauthnSignature(t, alg, key, data))
		}
		if verified != a.Verifiable {
			t.Errorf("%s: library verifies = %v, table says %v", a.Name, verified, a.Verifiable)
		}
	}
}

func TestResolvePasskeyAlgorithms(t *testing.T) {
	// Unset: the defaults the library verifies, in table order.
	got, err := resolvePasskeyAlgorithms(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ES256", "Ed25519", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RS256"}
	if names := passkeyNames(got); !equalStrings(names, want) {
		t.Errorf("default = %v, want %v", names, want)
	}
	// Listed: those names in that order, an algorithm the library cannot
	// verify left out.
	got, err = resolvePasskeyAlgorithms([]string{"ML-DSA-87", "Ed448", "BP384R1", "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	if names := passkeyNames(got); !equalStrings(names, []string{"ML-DSA-87", "ES256"}) {
		t.Errorf("listed = %v", names)
	}
	for _, bad := range [][]string{{"ES256", "ES999"}, {"ES256", "ES256"}, {"EdDSA"}, {"Ed448"}, {"RS256", "RS256"}} {
		if got, err := resolvePasskeyAlgorithms(bad); err == nil {
			t.Errorf("%v: accepted as %v", bad, passkeyNames(got))
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The options sent to the client and the parameters the response is verified
// against list the same algorithms in the same order.
func TestPasskeyAlgorithms_SentAndCheckedAgree(t *testing.T) {
	for _, list := range [][]string{nil, {"ML-DSA-65", "ES256", "RS256"}} {
		cfg := &config.Config{}
		cfg.Server.PasskeyAlgorithms = list
		s := &WebAuthnService{cfg: cfg}
		algs, sent, checked := s.passkeyAlgs(), s.pubKeyCredParams(), s.sessionCredParams()
		if len(algs) == 0 || len(sent) != len(algs) || len(checked) != len(algs) {
			t.Fatalf("list %v: %d algorithms, %d sent, %d checked", list, len(algs), len(sent), len(checked))
		}
		for i, a := range algs {
			if sent[i].Type != "public-key" || sent[i].Alg != int64(a.COSE) {
				t.Errorf("sent[%d] = %+v, want %s", i, sent[i], a.Name)
			}
			if checked[i].Type != protocol.PublicKeyCredentialType || checked[i].Algorithm != a.COSE {
				t.Errorf("checked[%d] = %+v, want %s", i, checked[i], a.Name)
			}
		}
	}
	// A list that does not resolve offers nothing and stops the service
	// from starting.
	cfg := &config.Config{}
	cfg.Server.RPID, cfg.Server.RPOrigins = "localhost", []string{"http://localhost"}
	cfg.Server.PasskeyAlgorithms = []string{"nope"}
	if got := (&WebAuthnService{cfg: cfg}).pubKeyCredParams(); len(got) != 0 {
		t.Errorf("an invalid list offers %v", got)
	}
	if _, err := NewWebAuthnService(memory.NewStore(), cfg, zap.NewNop()); err == nil {
		t.Error("the service started with an invalid server.passkey_algorithms")
	}
}
