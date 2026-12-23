package service

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	cbor "github.com/fxamacker/cbor/v2"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// Fixtures for the trusted passkey chain and session permits, written the way
// the client writes them: ES384 over P-384, deterministic CBOR.

// HPKE-1-KE, the recipient key algorithm the library accepts.
const fixtureAlgHPKE1KE int64 = -65647

var fixtureEncMode, _ = cbor.CoreDetEncOptions().EncMode()

// chainPasskey is a passkey as a chain step lists it, with the private key
// that signs steps and permits.
type chainPasskey struct {
	id     []byte
	key    *ecdsa.PrivateKey
	record []byte
}

func newChainPasskey(t testing.TB, credentialID []byte) *chainPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	recipient, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signingPoint, err := key.PublicKey.ECDH()
	require.NoError(t, err)

	record, err := fixtureEncMode.Marshal(map[string]any{
		"credential_id":                       credentialID,
		"prf_input":                           bytes.Repeat([]byte{1}, 32),
		"hkdf_input":                          bytes.Repeat([]byte{2}, 32),
		"chain_signing_key":                   fixtureEC2Key(int64(cose.AlgorithmES384), signingPoint.Bytes()),
		"chain_signing_private_key_encrypted": []byte("encrypted"),
		"recipient_key":                       fixtureEC2Key(fixtureAlgHPKE1KE, recipient.PublicKey().Bytes()),
		"recipient_private_key_encrypted":     []byte("encrypted"),
	})
	require.NoError(t, err)
	return &chainPasskey{id: credentialID, key: key, record: record}
}

// fixtureEC2Key is a COSE_Key for an uncompressed P-384 point.
func fixtureEC2Key(alg int64, point []byte) map[int64]any {
	size := (len(point) - 1) / 2
	return map[int64]any{1: int64(2), 3: alg, -1: int64(2), -2: point[1 : 1+size], -3: point[1+size:]}
}

// chainStep builds a step that lists the given passkeys and is signed by
// signers. prev is the step it follows, nil for a first step.
func chainStep(t testing.TB, prev []byte, listed, signers []*chainPasskey) []byte {
	t.Helper()
	hashes := make([]any, len(listed))
	for i, p := range listed {
		hashes[i] = privatedata.NewHash(p.record)
	}
	var prevHash any
	if prev != nil {
		prevHash = privatedata.NewHash(chainStepHashInput(t, prev))
	}
	body, err := fixtureEncMode.Marshal(map[string]any{"prev": prevHash, "passkey_records": hashes})
	require.NoError(t, err)

	msg := cose.NewSignMessage()
	msg.Headers.Protected = cose.ProtectedHeader{cose.HeaderLabelType: privatedata.TypStepV1}
	msg.Payload = body
	coseSigners := make([]cose.Signer, len(signers))
	for i, s := range signers {
		signer, err := cose.NewSigner(cose.AlgorithmES384, s.key)
		require.NoError(t, err)
		sig := cose.NewSignature()
		sig.Headers.Protected.SetAlgorithm(cose.AlgorithmES384)
		sig.Headers.Protected[cose.HeaderLabelKeyID] = s.id
		msg.Signatures = append(msg.Signatures, sig)
		coseSigners[i] = signer
	}
	require.NoError(t, msg.Sign(rand.Reader, nil, coseSigners...))
	step, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return step
}

// chainStepHashInput is what a step's hash covers: [protected, body].
func chainStepHashInput(t testing.TB, step []byte) []byte {
	t.Helper()
	var msg cose.SignMessage
	require.NoError(t, cbor.Unmarshal(step, &msg))
	var protected []byte
	require.NoError(t, cbor.Unmarshal(msg.Headers.RawProtected, &protected))
	input, err := fixtureEncMode.Marshal([]any{protected, msg.Payload})
	require.NoError(t, err)
	return input
}

// sessionPermit is a permit for fresh session keys, signed by p.
func sessionPermit(t testing.TB, p *chainPasskey, expiresAt time.Time) []byte {
	t.Helper()
	signing, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	signingPoint, err := signing.PublicKey.ECDH()
	require.NoError(t, err)
	recipient, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)

	claims, err := fixtureEncMode.Marshal(map[int64]any{
		1:      base64.RawURLEncoding.EncodeToString(p.id),
		4:      expiresAt.Unix(),
		8:      map[int64]any{1: fixtureEC2Key(int64(cose.AlgorithmES384), signingPoint.Bytes())},
		-65537: fixtureEC2Key(fixtureAlgHPKE1KE, recipient.PublicKey().Bytes()),
	})
	require.NoError(t, err)

	signer, err := cose.NewSigner(cose.AlgorithmES384, p.key)
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Headers.Protected = cose.ProtectedHeader{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		cose.HeaderLabelType:      privatedata.TypPermitV1,
	}
	msg.Payload = claims
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	permit, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return permit
}

// sessionPermitHash is the hash a permit is stored and deleted under.
func sessionPermitHash(t testing.TB, permit []byte) privatedata.Hash {
	t.Helper()
	var msg cose.Sign1Message
	require.NoError(t, msg.UnmarshalCBOR(permit))
	var protected []byte
	require.NoError(t, cbor.Unmarshal(msg.Headers.RawProtected, &protected))
	input, err := fixtureEncMode.Marshal([]any{"Signature1", protected, []byte{}, msg.Payload})
	require.NoError(t, err)
	return privatedata.NewHash(input)
}
