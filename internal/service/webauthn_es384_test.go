package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

// es384Passkey is a minimal authenticator holding one P-384 credential. It
// answers registration with a packed self-attestation and login with an
// assertion, both signed ES384, which the virtual authenticator used by the
// other tests cannot do.
type es384Passkey struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	id      []byte
	counter uint32
}

func newES384Passkey(t *testing.T) *es384Passkey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 32)
	_, err = rand.Read(id)
	require.NoError(t, err)
	return &es384Passkey{t: t, key: key, id: id}
}

// challengeOf returns the base64url challenge of marshalled creation or
// request options, whichever binary encoding they use.
func challengeOf(t *testing.T, options any) string {
	t.Helper()
	raw, err := json.Marshal(options)
	require.NoError(t, err)
	var v struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(convertOptionsToPlainBase64(raw), &v))
	require.NotEmpty(t, v.PublicKey.Challenge)
	return v.PublicKey.Challenge
}

func (p *es384Passkey) clientData(typ, challenge string) []byte {
	b, err := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": testRPOrigin})
	require.NoError(p.t, err)
	return b
}

// sign returns the ES384 signature over authData || SHA-256(clientDataJSON).
func (p *es384Passkey) sign(authData, clientDataJSON []byte) []byte {
	cdh := sha256.Sum256(clientDataJSON)
	digest := sha512.Sum384(append(append([]byte{}, authData...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	require.NoError(p.t, err)
	return sig
}

func (p *es384Passkey) authData(flags byte, attested bool) []byte {
	rpIDHash := sha256.Sum256([]byte(testRPID))
	p.counter++
	out := append([]byte{}, rpIDHash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, p.counter)
	if attested {
		cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: int64(webauthncose.AlgES384)},
			Curve:         int64(webauthncose.P384),
			XCoord:        p.key.X.FillBytes(make([]byte, 48)),
			YCoord:        p.key.Y.FillBytes(make([]byte, 48)),
		})
		require.NoError(p.t, err)
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.id)))
		out = append(out, p.id...)
		out = append(out, cose...)
	}
	return out
}

func (p *es384Passkey) result(response map[string]string) json.RawMessage {
	id := base64.RawURLEncoding.EncodeToString(p.id)
	b, err := json.Marshal(map[string]any{"type": "public-key", "id": id, "rawId": id, "response": response})
	require.NoError(p.t, err)
	return b
}

// attest answers creation options.
func (p *es384Passkey) attest(createOptions any) json.RawMessage {
	p.t.Helper()
	clientDataJSON := p.clientData("webauthn.create", challengeOf(p.t, createOptions))
	authData := p.authData(0x45, true) // UP | UV | AT
	attObj, err := webauthncbor.Marshal(map[string]any{
		"fmt":      "packed",
		"attStmt":  map[string]any{"alg": int64(webauthncose.AlgES384), "sig": p.sign(authData, clientDataJSON)},
		"authData": authData,
	})
	require.NoError(p.t, err)
	return p.result(map[string]string{
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	})
}

// assert answers request options for userHandle.
func (p *es384Passkey) assert(getOptions any, userHandle []byte) json.RawMessage {
	p.t.Helper()
	clientDataJSON := p.clientData("webauthn.get", challengeOf(p.t, getOptions))
	authData := p.authData(0x05, false) // UP | UV
	return p.result(map[string]string{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
		"signature":         base64.RawURLEncoding.EncodeToString(p.sign(authData, clientDataJSON)),
		"userHandle":        base64.RawURLEncoding.EncodeToString(userHandle),
	})
}

// login signs in with the passkey and returns the response.
func (p *es384Passkey) login(setup *testVirtualWebAuthnSetup, userHandle []byte) (*FinishLoginResponse, error) {
	begin, err := setup.service.BeginLogin(setup.ctx)
	require.NoError(p.t, err)
	return setup.service.FinishLogin(setup.ctx, &FinishLoginRequest{
		ChallengeID: begin.ChallengeID, Credential: p.assert(begin.GetOptions, userHandle),
	})
}

// A passkey on P-384 registers and signs in with ES384.
func TestES384Passkey_RegisterAndLogin(t *testing.T) {
	setup := newTestVirtualWebAuthnSetup(t)
	passkey := newES384Passkey(t)

	begin, err := setup.service.BeginRegistration(setup.ctx, &BeginRegistrationRequest{DisplayName: "ES384 User"})
	require.NoError(t, err)
	reg, err := setup.service.FinishRegistration(setup.ctx, &FinishRegistrationRequest{
		ChallengeID: begin.ChallengeID, Credential: passkey.attest(begin.CreateOptions), DisplayName: "ES384 User",
	})
	require.NoError(t, err, "an ES384 registration must verify")

	userID := domain.UserIDFromString(reg.UUID)
	resp, err := passkey.login(setup, userID.AsUserHandle())
	require.NoError(t, err, "an ES384 assertion must verify")
	assert.Equal(t, reg.UUID, resp.UUID)

	// The assertion is verified against the stored P-384 key: one signed by
	// another key is refused.
	other := newES384Passkey(t)
	other.id = passkey.id
	_, err = other.login(setup, userID.AsUserHandle())
	require.Error(t, err)
}

// A P-384 passkey added from settings is stored and signs in.
func TestES384Passkey_AddCredentialAndLogin(t *testing.T) {
	setup := newTestVirtualWebAuthnSetup(t)
	userID := addCredentialTenantUser(t, setup, "acme")
	passkey := newES384Passkey(t)

	begin, err := setup.service.BeginAddCredential(setup.ctx, userID, "acme")
	require.NoError(t, err)
	_, err = setup.service.FinishAddCredential(setup.ctx, userID, "acme", &FinishAddCredentialRequest{
		ChallengeID: begin.ChallengeID, Credential: passkey.attest(begin.CreateOptions),
	}, "")
	require.NoError(t, err, "an ES384 passkey must be accepted by add-credential")

	resp, err := passkey.login(setup, domain.EncodeUserHandle("acme", userID))
	require.NoError(t, err, "the added ES384 passkey must sign in")
	assert.Equal(t, userID.String(), resp.UUID)
}
