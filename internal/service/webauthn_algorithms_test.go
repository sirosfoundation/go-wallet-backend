package service

import (
	"crypto/x509"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// The options sent to the client and the parameters the response is verified
// against list the same algorithms in the same order, and ES384 is among them.
func TestWebAuthnCredentialAlgs(t *testing.T) {
	sent := webauthnPubKeyCredParams()
	checked := webauthnSessionCredParams()
	if len(sent) != len(webauthnCredentialAlgs) || len(checked) != len(webauthnCredentialAlgs) {
		t.Fatalf("lengths differ: sent %d, checked %d, list %d", len(sent), len(checked), len(webauthnCredentialAlgs))
	}
	seen := map[webauthncose.COSEAlgorithmIdentifier]bool{}
	for i, alg := range webauthnCredentialAlgs {
		if sent[i].Type != "public-key" || sent[i].Alg != int64(alg) {
			t.Errorf("sent[%d] = %+v, want alg %d", i, sent[i], alg)
		}
		if checked[i].Type != protocol.PublicKeyCredentialType || checked[i].Algorithm != alg {
			t.Errorf("checked[%d] = %+v, want alg %d", i, checked[i], alg)
		}
		if seen[alg] {
			t.Errorf("algorithm %d listed twice", alg)
		}
		seen[alg] = true
		// Every listed algorithm must be one go-webauthn can verify.
		if webauthncose.SigAlgFromCOSEAlg(alg) == x509.UnknownSignatureAlgorithm {
			t.Errorf("algorithm %d is not verifiable by go-webauthn", alg)
		}
	}
	for _, want := range []webauthncose.COSEAlgorithmIdentifier{
		webauthncose.AlgES256, webauthncose.AlgES384, webauthncose.AlgEdDSA, webauthncose.AlgRS256,
	} {
		if !seen[want] {
			t.Errorf("algorithm %d is missing", want)
		}
	}
	if webauthnCredentialAlgs[0] != webauthncose.AlgES256 {
		t.Errorf("ES256 must stay the most preferred algorithm")
	}
}
