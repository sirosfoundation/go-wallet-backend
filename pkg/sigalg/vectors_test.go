package sigalg_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// verifyCompact verifies a compact JWS under the key in jwkMap with the
// default Set, the way a consumer of this package does.
func verifyCompact(t *testing.T, jwkMap map[string]interface{}, compact string) error {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	pub, err := jwk.ParsePublicKey(jwkMap)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return sigalg.DefaultSet().Verify(header.Alg, pub, []byte(parts[0]+"."+parts[1]), sig)
}

// tamper flips one bit of the payload segment.
func tamper(compact string) string {
	parts := strings.Split(compact, ".")
	b := []byte(parts[1])
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return parts[0] + "." + string(b) + "." + parts[2]
}

// RFC 9964 Appendix A.1: the JWK, its thumbprint (the kid) and a JWS, for
// ML-DSA-44, ML-DSA-65 and ML-DSA-87. testdata/rfc9964_a1.json is those
// examples without their private keys.
func TestRFC9964_JOSEExamples(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964_a1.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []struct {
		JWK map[string]interface{} `json:"jwk"`
		JWS string                 `json:"jws"`
	}
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ex := range examples {
		alg, _ := ex.JWK["alg"].(string)
		seen[alg] = true
		t.Run(alg, func(t *testing.T) {
			tp, err := jwk.Thumbprint(ex.JWK)
			if err != nil {
				t.Fatal(err)
			}
			if tp != ex.JWK["kid"] {
				t.Errorf("thumbprint = %s, the RFC's kid is %v", tp, ex.JWK["kid"])
			}
			if err := verifyCompact(t, ex.JWK, ex.JWS); err != nil {
				t.Errorf("the RFC's JWS does not verify: %v", err)
			}
			if err := verifyCompact(t, ex.JWK, tamper(ex.JWS)); err == nil {
				t.Error("a JWS with another payload verified")
			}
		})
	}
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		if !seen[alg] {
			t.Errorf("no example for %s", alg)
		}
	}
}

// RFC 8037 Appendix A.4 and A.5: an Ed25519 JWS and its validation.
func TestRFC8037_Ed25519JWS(t *testing.T) {
	key := map[string]interface{}{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	const jws = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc." +
		"hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	if err := verifyCompact(t, key, jws); err != nil {
		t.Errorf("the RFC's JWS does not verify: %v", err)
	}
	if err := verifyCompact(t, key, tamper(jws)); err == nil {
		t.Error("a JWS with another payload verified")
	}
}

// RFC 8032 section 7.4, "1 octet": an Ed448 key pair, message and signature.
// Ed448 is deterministic, so signing reproduces the RFC's signature.
func TestRFC8032_Ed448(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	seed := unhex("c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e")
	public := unhex("43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480")
	message := unhex("03")
	signature := unhex("26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633" +
		"fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f" +
		"f3348ab21aa4adafd1d234441cf807c03a00")

	a, _ := sigalg.ByName("Ed448")
	if err := a.Verify(ed448.PublicKey(public), message, signature); err != nil {
		t.Errorf("the RFC's signature does not verify: %v", err)
	}
	if err := a.Verify(ed448.PublicKey(public), []byte{0x04}, signature); err == nil {
		t.Error("the signature verified over another message")
	}
	priv := ed448.NewKeyFromSeed(seed)
	if got := priv.Public().(ed448.PublicKey); string(got) != string(public) {
		t.Fatal("the seed does not give the RFC's public key")
	}
	got, err := a.Sign(priv, message)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != hex.EncodeToString(signature) {
		t.Errorf("signature = %x, the RFC's is %x", got, signature)
	}
	// The key round-trips through its JWK form.
	m, err := jwk.FromPublicKey(ed448.PublicKey(public))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwk.ParsePublicKey(m)
	if err != nil || string(parsed.(ed448.PublicKey)) != string(public) {
		t.Errorf("JWK round trip: %v", err)
	}
}
