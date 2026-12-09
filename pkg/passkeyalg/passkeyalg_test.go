package passkeyalg

import (
	"slices"
	"testing"
)

func names(algs []Algorithm) []string {
	var out []string
	for _, a := range algs {
		out = append(out, a.Name)
	}
	return out
}

func TestResolve(t *testing.T) {
	// Unset: the defaults the library verifies, in table order.
	got, err := Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ES256", "Ed25519", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RS256"}
	if !slices.Equal(names(got), want) {
		t.Errorf("default = %v, want %v", names(got), want)
	}
	// Listed: those names in that order, an algorithm the library cannot
	// verify left out.
	got, err = Resolve([]string{"ML-DSA-87", "Ed448", "BP384R1", "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names(got), []string{"ML-DSA-87", "ES256"}) {
		t.Errorf("listed = %v", names(got))
	}
	// Unknown and repeated names are refused, and so is a list with nothing
	// to offer.
	for _, bad := range [][]string{{"ES256", "ES999"}, {"ES256", "ES256"}, {"EdDSA"}, {"Ed448"}, {"BP384R1", "BP512R1"}, {"RS256", "RS256"}} {
		if got, err := Resolve(bad); err == nil {
			t.Errorf("%v: accepted as %v", bad, names(got))
		}
	}
}

func TestTable(t *testing.T) {
	seenName, seenCOSE := map[string]bool{}, map[int64]bool{}
	for _, a := range All() {
		if seenName[a.Name] || seenCOSE[a.COSE] {
			t.Errorf("%s (%d) listed twice", a.Name, a.COSE)
		}
		seenName[a.Name], seenCOSE[a.COSE] = true, true
		if got, ok := ByName(a.Name); !ok || got != a {
			t.Errorf("ByName(%s) = %v", a.Name, got)
		}
	}
	if _, ok := ByName("nope"); ok {
		t.Error("ByName knows an unknown name")
	}
	if All()[0].Name != "ES256" {
		t.Error("ES256 must stay the most preferred algorithm")
	}
	// All returns a copy.
	All()[0].Name = "changed"
	if All()[0].Name != "ES256" {
		t.Error("All exposes the table")
	}
}
