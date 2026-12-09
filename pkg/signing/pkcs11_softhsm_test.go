//go:build pkcs11

package signing

import (
	"crypto/ecdsa"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// softHSMModule finds the SoftHSM PKCS#11 module, or returns "".
func softHSMModule() string {
	for _, p := range []string{
		os.Getenv("SOFTHSM2_MODULE"),
		"/usr/lib/softhsm/libsofthsm2.so",
		"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib64/pkcs11/libsofthsm2.so",
		"/usr/local/lib/softhsm/libsofthsm2.so",
	} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// A key held in a PKCS#11 token signs through CryptoSigner with the algorithm
// of its curve, and the token's signature verifies under golang-jwt's own
// method for that algorithm. This is the real path of a hardware-held wallet
// provider key: the token returns the signature, pkcs11pool and CryptoSigner
// bring it to JWS form. It runs against SoftHSM when SoftHSM and pkcs11-tool
// are installed (the CI job installs them).
func TestCryptoSigner_PKCS11Token(t *testing.T) {
	module := softHSMModule()
	util, errUtil := exec.LookPath("softhsm2-util")
	tool, errTool := exec.LookPath("pkcs11-tool")
	if module == "" || errUtil != nil || errTool != nil {
		const need = "SoftHSM (softhsm2-util, libsofthsm2.so) and pkcs11-tool are needed"
		if os.Getenv("REQUIRE_SOFTHSM") != "" {
			t.Fatal(need) // the CI job installs them: a skip there would hide the test
		}
		t.Skip(need)
	}
	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", filepath.Base(name), args, err, out)
		}
		return string(out)
	}
	const pin = "1234"
	out := run(util, "--init-token", "--free", "--label", "sigalg-test", "--so-pin", pin, "--pin", pin)
	m := regexp.MustCompile(`slot (\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no slot in softhsm2-util output: %s", out)
	}
	slot, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct{ curve, alg string }{
		{"prime256v1", "ES256"}, {"secp384r1", "ES384"}, {"secp521r1", "ES512"},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			label := "key-" + tc.alg
			run(tool, "--module", module, "--slot", m[1], "--login", "--pin", pin,
				"--keypairgen", "--key-type", "EC:"+tc.curve, "--label", label, "--id", "0"+strconv.Itoa(i+1))

			token, err := NewPKCS11Signer(&PKCS11Config{ModulePath: module, SlotID: uint(slot), PIN: pin, KeyLabel: label})
			if err != nil {
				t.Fatalf("NewPKCS11Signer: %v", err)
			}
			defer token.Close() //nolint:errcheck

			// The key is not an in-memory key: only its public half is here.
			if _, ok := token.Public().(*ecdsa.PublicKey); !ok {
				t.Fatalf("token public key is %T", token.Public())
			}
			signer, err := NewCryptoSignerFor(token, sigalg.MustSet(tc.alg))
			if err != nil {
				t.Fatalf("NewCryptoSignerFor: %v", err)
			}
			if signer.Alg() != tc.alg {
				t.Fatalf("Alg() = %s, want %s", signer.Alg(), tc.alg)
			}
			// A list without the key's algorithm refuses the token key.
			other := "ES256"
			if tc.alg == other {
				other = "ES384"
			}
			if _, err := NewCryptoSignerFor(token, sigalg.MustSet(other)); err == nil {
				t.Errorf("a %s token key was accepted under a list of %s", tc.alg, other)
			}

			// Several signatures: the DER the token returns varies in length.
			for n := 0; n < 20; n++ {
				signed, err := signer.SignToken(signer.NewToken(jwt.MapClaims{"sub": "token-held key", "n": n}))
				if err != nil {
					t.Fatalf("SignToken: %v", err)
				}
				parsed, err := jwt.Parse(signed, func(*jwt.Token) (interface{}, error) { return token.Public(), nil },
					jwt.WithValidMethods([]string{tc.alg}))
				if err != nil {
					t.Fatalf("signature %d does not verify as %s: %v", n, tc.alg, err)
				}
				if parsed.Header["alg"] != tc.alg {
					t.Fatalf("alg header = %v", parsed.Header["alg"])
				}
			}
		})
	}
}
