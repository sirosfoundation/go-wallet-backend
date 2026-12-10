package sigalgtest

import (
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// Each generated key is of its algorithm and signs a JWS that verifies.
func TestGenerateKeyAndSignJWT(t *testing.T) {
	if len(AllNames()) != len(sigalg.All()) {
		t.Fatalf("AllNames() = %v", AllNames())
	}
	for _, name := range AllNames() {
		key := GenerateKey(t, name)
		a, ok := sigalg.ForKey(key.Public())
		if !ok || a.Name != name {
			t.Fatalf("%s: generated a key of %v", name, a)
		}

		for _, header := range []map[string]any{nil, {"typ": "test"}} {
			parts := strings.Split(SignJWT(t, key, header, []byte(`{"a":1}`)), ".")
			if len(parts) != 3 {
				t.Fatalf("%s: %d parts", name, len(parts))
			}
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(key.Public(), []byte(parts[0]+"."+parts[1]), sig); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
			if !strings.Contains(string(hb), `"alg":"`+a.JWS+`"`) {
				t.Errorf("%s: header %s", name, hb)
			}
		}
		// A header that already names an algorithm keeps it.
		tok := SignJWT(t, key, map[string]any{"alg": "other"}, nil)
		hb, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
		if string(hb) != `{"alg":"other"}` {
			t.Errorf("%s: header %s", name, hb)
		}
	}
}

// The certificate Ed448Certificate assembles parses, carries the key it was
// given, and its signature verifies with that key.
func TestEd448Certificate(t *testing.T) {
	key, _ := GenerateKey(t, "Ed448").(ed448.PrivateKey)
	cert, err := x509.ParseCertificate(Ed448Certificate(t, key))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sigalg.CertificatePublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	edPub, ok := pub.(ed448.PublicKey)
	if !ok || !edPub.Equal(key.Public()) {
		t.Fatalf("certificate key = %T", pub)
	}
	if !ed448.Verify(edPub, cert.RawTBSCertificate, cert.Signature, "") {
		t.Error("the certificate's signature does not verify")
	}
	if cert.Subject.CommonName != "ed448 test" || time.Now().After(cert.NotAfter) {
		t.Errorf("subject %q, not after %v", cert.Subject.CommonName, cert.NotAfter)
	}
}
