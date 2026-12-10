// Package sigalgtest generates signing keys for tests, one per algorithm in
// package sigalg.
package sigalgtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/gematik/zero-lab/go/brainpool"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// GenerateKey returns a fresh signing key for the named algorithm.
func GenerateKey(t testing.TB, name string) crypto.Signer {
	t.Helper()
	if _, ok := sigalg.ByName(name); !ok {
		t.Fatalf("unknown algorithm %q", name)
	}
	var (
		key crypto.Signer
		err error
	)
	switch name {
	case "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ES512":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "Ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "Ed448":
		_, key, err = ed448.GenerateKey(rand.Reader)
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case "BP384R1":
		key, err = brainpool.GenerateKey(brainpool.P384r1(), rand.Reader)
	case "BP512R1":
		key, err = brainpool.GenerateKey(brainpool.P512r1(), rand.Reader)
	default:
		t.Fatalf("no key generator for %q", name)
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", name, err)
	}
	return key
}

// Sign returns the JWS-form signature of input by key, with the key's own
// algorithm. For an algorithm the service only verifies (Brainpool) the
// signature is made here with the key directly, standing in for the other
// party that signs.
func Sign(t testing.TB, key crypto.Signer, input []byte) []byte {
	t.Helper()
	a, ok := sigalg.ForKey(key.Public())
	if !ok {
		t.Fatalf("no algorithm for key %T", key.Public())
	}
	if a.Signs {
		sig, err := a.Sign(key, input)
		if err != nil {
			t.Fatalf("sign with %s: %v", a.Name, err)
		}
		return sig
	}
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("no test signer for %s", a.Name)
	}
	hash := map[string]crypto.Hash{"BP384R1": crypto.SHA384, "BP512R1": crypto.SHA512}[a.Name]
	h := hash.New()
	h.Write(input)
	der, err := key.Sign(rand.Reader, h.Sum(nil), hash)
	if err != nil {
		t.Fatalf("sign with %s: %v", a.Name, err)
	}
	sig, err := sigalg.ECDSADERToRaw(der, (pub.Curve.Params().BitSize+7)/8)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// AllNames returns the name of every algorithm.
func AllNames() []string { return sigalg.Names(sigalg.All()) }

// SignJWT returns a compact JWS over payload signed by key with the key's own
// algorithm. header gets "alg" set to that algorithm's JWS name unless it
// already has one, which lets a test claim another algorithm.
func SignJWT(t testing.TB, key crypto.Signer, header map[string]any, payload []byte) string {
	t.Helper()
	a, ok := sigalg.ForKey(key.Public())
	if !ok {
		t.Fatalf("no algorithm for key %T", key.Public())
	}
	if header == nil {
		header = map[string]any{}
	}
	if _, set := header["alg"]; !set {
		header["alg"] = a.JWS
	}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(Sign(t, key, []byte(input)))
}

// Ed448Certificate returns a self-signed X.509 certificate (DER) for an Ed448
// key. crypto/x509 does not issue Ed448 certificates, so it is assembled here
// (RFC 8410).
func Ed448Certificate(t testing.TB, key ed448.PrivateKey) []byte {
	t.Helper()
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 113}}
	name, err := asn1.Marshal(pkix.Name{CommonName: "ed448 test"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.Public().(ed448.PublicKey)
	type validity struct{ NotBefore, NotAfter time.Time }
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	tbs, err := asn1.Marshal(struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		SPKI     spki
	}{
		Version: 2, Serial: big.NewInt(1), SigAlg: alg,
		Issuer: asn1.RawValue{FullBytes: name}, Subject: asn1.RawValue{FullBytes: name},
		Validity: validity{time.Now().Add(-time.Hour).UTC(), time.Now().Add(time.Hour).UTC()},
		SPKI:     spki{alg, asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed448.Sign(key, tbs, "")
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}
