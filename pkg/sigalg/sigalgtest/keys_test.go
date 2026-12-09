package sigalgtest

import (
	"encoding/base64"
	"strings"
	"testing"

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
		// Hardware-only algorithms come wrapped, and sign through the wrapper.
		_, wrapped := key.(hardware)
		if wrapped == a.SoftwareSigning {
			t.Errorf("%s: wrapped = %v", name, wrapped)
		}
		if wrapped && Hardware(key.(hardware).Unwrap()).Public() == nil {
			t.Errorf("%s: wrapper lost the key", name)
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
