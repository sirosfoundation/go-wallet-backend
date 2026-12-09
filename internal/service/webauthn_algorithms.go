package service

import (
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// passkeyAlgorithm is one signature algorithm a passkey may use.
type passkeyAlgorithm struct {
	// Name is the name used in server.passkey_algorithms.
	Name string
	// COSE is the identifier sent in pubKeyCredParams.
	COSE webauthncose.COSEAlgorithmIdentifier
	// Verifiable says whether the WebAuthn library verifies signatures of
	// this algorithm. One that is not verifiable is never offered to a
	// client: a credential created with it could not sign in. The entry is
	// kept so that offering it is a one-word change once the library can.
	Verifiable bool
	// Default says whether the algorithm is offered when the list is unset.
	Default bool
}

// passkeyAlgorithms is the table of passkey algorithms, in default order of
// preference. The classical algorithms come first so that authenticators
// which hold both keep choosing them; RS256 is last. A further algorithm is
// one more entry.
var passkeyAlgorithms = []passkeyAlgorithm{
	{Name: "ES256", COSE: webauthncose.AlgES256, Verifiable: true, Default: true},
	{Name: "Ed25519", COSE: webauthncose.AlgEdDSA, Verifiable: true, Default: true},
	{Name: "ES384", COSE: webauthncose.AlgES384, Verifiable: true, Default: true},
	{Name: "ES512", COSE: webauthncose.AlgES512, Verifiable: true, Default: true},
	{Name: "ML-DSA-44", COSE: -48, Verifiable: true, Default: true},
	{Name: "ML-DSA-65", COSE: -49, Verifiable: true, Default: true},
	{Name: "ML-DSA-87", COSE: -50, Verifiable: true, Default: true},
	{Name: config.PasskeyAlgRS256, COSE: webauthncose.AlgRS256, Verifiable: true, Default: true},
	{Name: "Ed448", COSE: -53, Default: true},
	{Name: "BP384R1", COSE: -267},
	{Name: "BP512R1", COSE: -268},
}

// resolvePasskeyAlgorithms returns the algorithms to offer for names, the
// value of server.passkey_algorithms: the named ones in the order given, or
// the defaults when names is empty, and in both cases only those the library
// verifies. An unknown or repeated name is an error.
func resolvePasskeyAlgorithms(names []string) ([]passkeyAlgorithm, error) {
	var out []passkeyAlgorithm
	if len(names) == 0 {
		for _, a := range passkeyAlgorithms {
			if a.Default && a.Verifiable {
				out = append(out, a)
			}
		}
		return out, nil
	}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			return nil, fmt.Errorf("signature algorithm %q listed twice", name)
		}
		seen[name] = true
		found := false
		for _, a := range passkeyAlgorithms {
			if a.Name == name {
				found = true
				if a.Verifiable {
					out = append(out, a)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown passkey algorithm %q", name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no listed algorithm can be verified yet")
	}
	return out, nil
}

// passkeyAlgs is this service's list of passkey algorithms. A list that does
// not resolve (Config.Validate refuses those) offers nothing, so registration
// fails instead of falling back to another list.
func (s *WebAuthnService) passkeyAlgs() []passkeyAlgorithm {
	algs, err := resolvePasskeyAlgorithms(s.cfg.Server.PasskeyAlgorithms)
	if err != nil {
		return nil
	}
	return algs
}

// pubKeyCredParams is pubKeyCredParams of the creation options.
func (s *WebAuthnService) pubKeyCredParams() []PublicKeyCredentialParameters {
	algs := s.passkeyAlgs()
	out := make([]PublicKeyCredentialParameters, len(algs))
	for i, a := range algs {
		out[i] = PublicKeyCredentialParameters{Type: string(protocol.PublicKeyCredentialType), Alg: int64(a.COSE)}
	}
	return out
}

// sessionCredParams is what a registration response is verified against: the
// same algorithms, in the same order, as pubKeyCredParams.
func (s *WebAuthnService) sessionCredParams() []protocol.CredentialParameter {
	algs := s.passkeyAlgs()
	out := make([]protocol.CredentialParameter, len(algs))
	for i, a := range algs {
		out[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: a.COSE}
	}
	return out
}
