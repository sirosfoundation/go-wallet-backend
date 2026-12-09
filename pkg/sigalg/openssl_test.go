package sigalg_test

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// opensslCurves names each ECDSA algorithm's curve and digest for OpenSSL.
var opensslCurves = map[string]struct{ curve, digest, crv string }{
	"ES256":   {"prime256v1", "sha256", "P-256"},
	"ES384":   {"secp384r1", "sha384", "P-384"},
	"ES512":   {"secp521r1", "sha512", "P-521"},
	"BP384R1": {"brainpoolP384r1", "sha384", "BP-384"},
	"BP512R1": {"brainpoolP512r1", "sha512", "BP-512"},
}

// pointToKey builds the public key of an uncompressed point on name's curve,
// through the JWK parser, which validates it.
func pointToKey(t *testing.T, name string, point []byte) *ecdsa.PublicKey {
	t.Helper()
	curve := jwk.CurveForName(opensslCurves[name].crv)
	size := (curve.Params().BitSize + 7) / 8
	if len(point) != 1+2*size || point[0] != 4 {
		t.Fatalf("%s: not an uncompressed point (%d bytes)", name, len(point))
	}
	pub, err := jwk.BuildECPublicKeyFromCoordinates(curve, point[1:1+size], point[1+size:])
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return pub
}

// derToJWS converts OpenSSL's DER signature to the JWS form for name's curve.
func derToJWS(t *testing.T, name string, der []byte) []byte {
	t.Helper()
	size := (jwk.CurveForName(opensslCurves[name].crv).Params().BitSize + 7) / 8
	raw, err := sigalg.ECDSADERToRaw(der, size)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return raw
}

// Signatures made by OpenSSL verify here, for every ECDSA curve in the table,
// Brainpool included. testdata/openssl_ecdsa.json was made with the openssl
// command line (ecparam -genkey, dgst -sign) and throwaway keys; the file
// names the OpenSSL version.
func TestOpenSSLVectors_ECDSA(t *testing.T) {
	raw, err := os.ReadFile("testdata/openssl_ecdsa.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Alg       string `json:"alg"`
			Message   string `json:"message"`
			Point     string `json:"public_point_hex"`
			Signature string `json:"signature_der_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, v := range file.Vectors {
		seen[v.Alg] = true
		a, ok := sigalg.ByName(v.Alg)
		if !ok {
			t.Fatalf("unknown algorithm %s", v.Alg)
		}
		point, _ := hex.DecodeString(v.Point)
		der, _ := hex.DecodeString(v.Signature)
		pub := pointToKey(t, v.Alg, point)
		sig := derToJWS(t, v.Alg, der)
		if err := a.Verify(pub, []byte(v.Message), sig); err != nil {
			t.Errorf("%s: OpenSSL's signature does not verify: %v", v.Alg, err)
		}
		if err := a.Verify(pub, []byte(v.Message+"."), sig); err == nil {
			t.Errorf("%s: the signature verified over another message", v.Alg)
		}
	}
	for name := range opensslCurves {
		if !seen[name] {
			t.Errorf("no vector for %s", name)
		}
	}
}

// With the openssl command available, both directions run live for every
// ECDSA curve: OpenSSL verifies a signature made here, and a signature made
// by OpenSSL verifies here, with a key OpenSSL generated.
func TestOpenSSLInterop_ECDSA(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(openssl, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	hexField := func(text, field string) []byte {
		t.Helper()
		m := regexp.MustCompile(field + `:\n((?:\s+[0-9a-f:]+\n)+)`).FindStringSubmatch(text)
		if m == nil {
			t.Fatalf("no %s in openssl output", field)
		}
		b, err := hex.DecodeString(regexp.MustCompile(`[\s:]`).ReplaceAllString(m[1], ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, c := range opensslCurves {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(run("ecparam", "-list_curves"), c.curve) {
				t.Skipf("this openssl has no %s", c.curve)
			}
			a, _ := sigalg.ByName(name)
			dir := t.TempDir()
			keyPEM, pubPEM := filepath.Join(dir, "key.pem"), filepath.Join(dir, "pub.pem")
			msgFile, sigFile := filepath.Join(dir, "msg"), filepath.Join(dir, "sig.der")
			message := []byte("header.payload for " + name)
			if err := os.WriteFile(msgFile, message, 0o600); err != nil {
				t.Fatal(err)
			}
			run("ecparam", "-name", c.curve, "-genkey", "-noout", "-out", keyPEM)
			run("ec", "-in", keyPEM, "-pubout", "-out", pubPEM)
			text := run("ec", "-in", keyPEM, "-noout", "-text")
			pub := pointToKey(t, name, hexField(text, "pub"))

			// OpenSSL signs, this package verifies.
			run("dgst", "-"+c.digest, "-sign", keyPEM, "-out", sigFile, msgFile)
			der, err := os.ReadFile(sigFile)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(pub, message, derToJWS(t, name, der)); err != nil {
				t.Fatalf("OpenSSL's signature does not verify here: %v", err)
			}

			// This package signs with the same key, OpenSSL verifies.
			priv := &ecdsa.PrivateKey{PublicKey: *pub, D: new(big.Int).SetBytes(hexField(text, "priv"))} //nolint:staticcheck // SA1019: a key imported from OpenSSL's scalar
			sig, err := a.Sign(sigalgtest.Hardware(priv), message)
			if err != nil {
				t.Fatal(err)
			}
			half := len(sig) / 2
			ours, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sigFile, ours, 0o600); err != nil {
				t.Fatal(err)
			}
			if out := run("dgst", "-"+c.digest, "-verify", pubPEM, "-signature", sigFile, msgFile); !strings.Contains(out, "Verified OK") {
				t.Fatalf("OpenSSL does not verify the signature made here: %s", out)
			}
		})
	}
}
