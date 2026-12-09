package service

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// webauthnCredentialAlgs is the one list of COSE algorithms a passkey may use,
// most preferred first. The registration options sent to the client and the
// parameters the response is verified against are both derived from it, so
// they cannot drift apart. Supporting another algorithm is one more entry
// here, provided go-webauthn can verify it.
var webauthnCredentialAlgs = []webauthncose.COSEAlgorithmIdentifier{
	webauthncose.AlgES256,
	webauthncose.AlgEdDSA,
	webauthncose.AlgES384,
	webauthncose.AlgRS256,
}

// webauthnPubKeyCredParams is pubKeyCredParams of the creation options.
func webauthnPubKeyCredParams() []PublicKeyCredentialParameters {
	out := make([]PublicKeyCredentialParameters, len(webauthnCredentialAlgs))
	for i, alg := range webauthnCredentialAlgs {
		out[i] = PublicKeyCredentialParameters{Type: string(protocol.PublicKeyCredentialType), Alg: int64(alg)}
	}
	return out
}

// webauthnSessionCredParams is what a registration response is verified
// against: the same algorithms, in the same order, as webauthnPubKeyCredParams.
func webauthnSessionCredParams() []protocol.CredentialParameter {
	out := make([]protocol.CredentialParameter, len(webauthnCredentialAlgs))
	for i, alg := range webauthnCredentialAlgs {
		out[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: alg}
	}
	return out
}
