package sigalg_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// opensslEd448Key is the public key of testdata/openssl_ed448_cert.pem, as
// OpenSSL 3.4.1 prints it (openssl x509 -pubkey | openssl pkey -pubin -outform DER).
const opensslEd448Key = "032693cd18d2ee55396d745f54dee12510a0362e16edb9444bd9c63c22dd05a659b5e29197ad85c631215085cf811eabb46fa808b53f950380"

// An Ed448 certificate made by OpenSSL: crypto/x509 parses it and leaves the
// key nil; CertificatePublicKey reads the key OpenSSL put there.
func TestCertificatePublicKey_OpenSSLEd448(t *testing.T) {
	b, err := os.ReadFile("testdata/openssl_ed448_cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.PublicKey != nil {
		t.Skip("crypto/x509 reads Ed448 keys now; CertificatePublicKey's own reader is not exercised")
	}
	pub, err := sigalg.CertificatePublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString(opensslEd448Key)
	got, ok := pub.(ed448.PublicKey)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("key = %T %x", pub, pub)
	}
	if a, ok := sigalg.ForKey(pub); !ok || a.Name != "Ed448" {
		t.Errorf("algorithm of the key = %v", a)
	}
}

func TestCertificatePublicKey(t *testing.T) {
	// A key crypto/x509 reads is returned as it is.
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if pub, err := sigalg.CertificatePublicKey(cert); err != nil || pub != cert.PublicKey {
		t.Errorf("ML-DSA: %T, %v", pub, err)
	}

	// The certificate sigalgtest assembles carries the key it was given.
	edKey, _ := sigalgtest.GenerateKey(t, "Ed448").(ed448.PrivateKey)
	cert, err = x509.ParseCertificate(sigalgtest.Ed448Certificate(t, edKey))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sigalg.CertificatePublicKey(cert)
	if err != nil || !bytes.Equal(pub.(ed448.PublicKey), edKey.Public().(ed448.PublicKey)) {
		t.Errorf("Ed448: %T, %v", pub, err)
	}

	// Refused: a key of the wrong length, parameters, another key type.
	for name, spki := range map[string]string{
		"short key":   "3042300506032b6571033900" + opensslEd448Key[:112],
		"parameters":  "3045300706032b65710500033a00" + opensslEd448Key,
		"unused bits": "3043300506032b6571033a04" + opensslEd448Key,
		"X448":        "3042300506032b656f033900" + opensslEd448Key[:112],
		"trailing":    "3043300506032b6571033a00" + opensslEd448Key + "00",
		"not a SPKI":  "0500",
	} {
		raw, err := hex.DecodeString(spki)
		if err != nil {
			t.Fatal(name, err)
		}
		if pub, err := sigalg.CertificatePublicKey(&x509.Certificate{RawSubjectPublicKeyInfo: raw}); err == nil {
			t.Errorf("%s: accepted as %T", name, pub)
		}
	}
	// The same bytes, well formed, are accepted: the cases above fail for
	// the reason they name.
	raw, _ := hex.DecodeString("3043300506032b6571033a00" + opensslEd448Key)
	if _, err := sigalg.CertificatePublicKey(&x509.Certificate{RawSubjectPublicKeyInfo: raw}); err != nil {
		t.Errorf("well-formed SubjectPublicKeyInfo: %v", err)
	}
}
