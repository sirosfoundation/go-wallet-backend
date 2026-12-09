package service

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/sirosfoundation/go-wallet-backend/pkg/passkeyalg"
)

// passkeyAlgs is this service's list of passkey algorithms
// (server.passkey_algorithms, see package passkeyalg). A list that does not
// resolve (Config.Validate refuses those) offers nothing, so registration
// fails instead of falling back to another list.
func (s *WebAuthnService) passkeyAlgs() []passkeyalg.Algorithm {
	algs, err := passkeyalg.Resolve(s.cfg.Server.PasskeyAlgorithms)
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
		out[i] = PublicKeyCredentialParameters{Type: string(protocol.PublicKeyCredentialType), Alg: a.COSE}
	}
	return out
}

// sessionCredParams is what a registration response is verified against: the
// same algorithms, in the same order, as pubKeyCredParams.
func (s *WebAuthnService) sessionCredParams() []protocol.CredentialParameter {
	algs := s.passkeyAlgs()
	out := make([]protocol.CredentialParameter, len(algs))
	for i, a := range algs {
		out[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.COSEAlgorithmIdentifier(a.COSE)}
	}
	return out
}
