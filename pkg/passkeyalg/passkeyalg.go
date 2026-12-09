// Package passkeyalg is the table of signature algorithms a passkey may use
// and the resolution of server.passkey_algorithms against it. It is its own
// package so that configuration validation and the WebAuthn service apply the
// same rules.
package passkeyalg

import (
	"errors"
	"fmt"
)

// RS256 is the one passkey algorithm outside the pkg/sigalg table.
const RS256 = "RS256"

// Algorithm is one signature algorithm a passkey may use.
type Algorithm struct {
	// Name is the name used in server.passkey_algorithms.
	Name string
	// COSE is the identifier sent in pubKeyCredParams.
	COSE int64
	// Verifiable says whether the WebAuthn library verifies signatures of
	// this algorithm. One that is not verifiable is never offered to a
	// client: a credential created with it could not sign in. The entry is
	// kept so that offering it is a one-word change once the library can.
	Verifiable bool
	// Default says whether the algorithm is offered when the list is unset.
	Default bool
}

// all is the table, in default order of preference. The classical algorithms
// come first so that authenticators which hold both keep choosing them; RS256
// follows them. A further algorithm is one more entry.
var all = []Algorithm{
	{Name: "ES256", COSE: -7, Verifiable: true, Default: true},
	{Name: "Ed25519", COSE: -8, Verifiable: true, Default: true},
	{Name: "ES384", COSE: -35, Verifiable: true, Default: true},
	{Name: "ES512", COSE: -36, Verifiable: true, Default: true},
	{Name: "ML-DSA-44", COSE: -48, Verifiable: true, Default: true},
	{Name: "ML-DSA-65", COSE: -49, Verifiable: true, Default: true},
	{Name: "ML-DSA-87", COSE: -50, Verifiable: true, Default: true},
	{Name: RS256, COSE: -257, Verifiable: true, Default: true},
	{Name: "Ed448", COSE: -53, Default: true},
	{Name: "BP384R1", COSE: -267},
	{Name: "BP512R1", COSE: -268},
}

// All returns the table.
func All() []Algorithm { return append([]Algorithm(nil), all...) }

// ByName returns the entry for name.
func ByName(name string) (Algorithm, bool) {
	for _, a := range all {
		if a.Name == name {
			return a, true
		}
	}
	return Algorithm{}, false
}

// Resolve returns the algorithms to offer for names, the value of
// server.passkey_algorithms: the named ones in the order given, or the
// defaults when names is empty, and in both cases only those the library
// verifies. An unknown or repeated name is an error, and so is a list that
// leaves nothing to offer.
func Resolve(names []string) ([]Algorithm, error) {
	if len(names) == 0 {
		return defaults(), nil
	}
	var out []Algorithm
	seen := map[string]bool{}
	for _, name := range names {
		a, ok := ByName(name)
		if !ok {
			return nil, fmt.Errorf("unknown passkey algorithm %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("signature algorithm %q listed twice", name)
		}
		seen[name] = true
		if a.Verifiable {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no listed algorithm can be verified yet")
	}
	return out, nil
}

func defaults() []Algorithm {
	var out []Algorithm
	for _, a := range all {
		if a.Default && a.Verifiable {
			out = append(out, a)
		}
	}
	return out
}
