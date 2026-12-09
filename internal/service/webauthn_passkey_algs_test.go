package service

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/pkg/passkeyalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// testPasskey is a minimal authenticator holding one credential of any
// algorithm in the sigalg table. It answers registration with a packed
// self-attestation and login with an assertion, which the virtual
// authenticator used by the other tests does for ES256 only.
type testPasskey struct {
	t       *testing.T
	alg     *sigalg.Algorithm
	key     crypto.Signer
	id      []byte
	counter uint32
}

func newTestPasskey(t *testing.T, name string) *testPasskey {
	t.Helper()
	alg, ok := sigalg.ByName(name)
	require.True(t, ok)
	id := make([]byte, 32)
	_, err := rand.Read(id)
	require.NoError(t, err)
	return &testPasskey{t: t, alg: alg, key: sigalgtest.GenerateKey(t, name), id: id}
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

func (p *testPasskey) clientData(typ, challenge string) []byte {
	b, err := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": testRPOrigin})
	require.NoError(p.t, err)
	return b
}

// webauthnSignature signs data with key the way an authenticator does: an
// ECDSA signature is ASN.1 DER (WebAuthn §6.5.5), every other one is as the
// algorithm defines it.
func webauthnSignature(t testing.TB, alg *sigalg.Algorithm, key crypto.Signer, data []byte) []byte {
	t.Helper()
	sig, err := alg.Sign(key, data)
	require.NoError(t, err)
	if _, ok := key.Public().(*ecdsa.PublicKey); !ok {
		return sig
	}
	half := len(sig) / 2
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])})
	require.NoError(t, err)
	return der
}

// sign returns the signature over authData || SHA-256(clientDataJSON).
func (p *testPasskey) sign(authData, clientDataJSON []byte) []byte {
	cdh := sha256.Sum256(clientDataJSON)
	return webauthnSignature(p.t, p.alg, p.key, append(append([]byte{}, authData...), cdh[:]...))
}

func (p *testPasskey) authData(flags byte, attested bool) []byte {
	rpIDHash := sha256.Sum256([]byte(testRPID))
	p.counter++
	out := append([]byte{}, rpIDHash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, p.counter)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.id)))
		out = append(out, p.id...)
		out = append(out, testCOSEKey(p.t, p.key.Public(), 0)...)
	}
	return out
}

func (p *testPasskey) result(response map[string]string) json.RawMessage {
	id := base64.RawURLEncoding.EncodeToString(p.id)
	b, err := json.Marshal(map[string]any{"type": "public-key", "id": id, "rawId": id, "response": response})
	require.NoError(p.t, err)
	return b
}

// attest answers creation options.
func (p *testPasskey) attest(createOptions any) json.RawMessage {
	p.t.Helper()
	clientDataJSON := p.clientData("webauthn.create", challengeOf(p.t, createOptions))
	authData := p.authData(0x45, true) // UP | UV | AT
	attObj, err := webauthncbor.Marshal(map[string]any{
		"fmt":      "packed",
		"attStmt":  map[string]any{"alg": p.alg.COSE, "sig": p.sign(authData, clientDataJSON)},
		"authData": authData,
	})
	require.NoError(p.t, err)
	return p.result(map[string]string{
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	})
}

// assert answers request options for userHandle.
func (p *testPasskey) assert(getOptions any, userHandle []byte) json.RawMessage {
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
func (p *testPasskey) login(setup *testVirtualWebAuthnSetup, userHandle []byte) (*FinishLoginResponse, error) {
	begin, err := setup.service.BeginLogin(setup.ctx)
	require.NoError(p.t, err)
	return setup.service.FinishLogin(setup.ctx, &FinishLoginRequest{
		ChallengeID: begin.ChallengeID, Credential: p.assert(begin.GetOptions, userHandle),
	})
}

// A passkey on P-384 registers and signs in with ES384.
// passkeyFlowAlgs are the algorithms the full flows below run with: every
// offered one that is in the sigalg table (RS256 is covered by the library's
// own tests).
func passkeyFlowAlgs(t *testing.T) []string {
	var names []string
	for _, a := range passkeyalg.All() {
		if _, ok := sigalg.ByName(a.Name); ok && a.Verifiable {
			names = append(names, a.Name)
		}
	}
	require.Subset(t, names, []string{"ES256", "ES384", "ES512", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
	return names
}

// A passkey of each offered algorithm registers and signs in.
func TestPasskeyAlgorithms_RegisterAndLogin(t *testing.T) {
	for _, name := range passkeyFlowAlgs(t) {
		t.Run(name, func(t *testing.T) {
			setup := newTestVirtualWebAuthnSetup(t)
			passkey := newTestPasskey(t, name)

			begin, err := setup.service.BeginRegistration(setup.ctx, &BeginRegistrationRequest{DisplayName: "User"})
			require.NoError(t, err)
			reg, err := setup.service.FinishRegistration(setup.ctx, &FinishRegistrationRequest{
				ChallengeID: begin.ChallengeID, Credential: passkey.attest(begin.CreateOptions), DisplayName: "User",
			})
			require.NoError(t, err, "the registration must verify")

			userID := domain.UserIDFromString(reg.UUID)
			resp, err := passkey.login(setup, userID.AsUserHandle())
			require.NoError(t, err, "the assertion must verify")
			assert.Equal(t, reg.UUID, resp.UUID)

			// The assertion is verified against the stored key: one signed
			// by another key is refused.
			other := newTestPasskey(t, name)
			other.id = passkey.id
			_, err = other.login(setup, userID.AsUserHandle())
			require.Error(t, err)
		})
	}
}

// A passkey of each offered algorithm added from settings is stored and signs in.
func TestPasskeyAlgorithms_AddCredentialAndLogin(t *testing.T) {
	for _, name := range passkeyFlowAlgs(t) {
		t.Run(name, func(t *testing.T) {
			setup := newTestVirtualWebAuthnSetup(t)
			userID := addCredentialTenantUser(t, setup, "acme")
			passkey := newTestPasskey(t, name)

			begin, err := setup.service.BeginAddCredential(setup.ctx, userID, "acme")
			require.NoError(t, err)
			_, err = setup.service.FinishAddCredential(setup.ctx, userID, "acme", &FinishAddCredentialRequest{
				ChallengeID: begin.ChallengeID, Credential: passkey.attest(begin.CreateOptions),
			}, "")
			require.NoError(t, err, "the passkey must be accepted by add-credential")

			resp, err := passkey.login(setup, domain.EncodeUserHandle("acme", userID))
			require.NoError(t, err, "the added passkey must sign in")
			assert.Equal(t, userID.String(), resp.UUID)
		})
	}
}

// server.passkey_algorithms is the passkeys' own list: an algorithm it leaves
// out is neither offered nor accepted, in registration and in add-credential.
func TestPasskeyAlgorithms_ListIsEnforced(t *testing.T) {
	setup := newTestVirtualWebAuthnSetup(t)
	setup.service.cfg.Server.PasskeyAlgorithms = []string{"ML-DSA-65", "ES256"}

	begin, err := setup.service.BeginRegistration(setup.ctx, &BeginRegistrationRequest{DisplayName: "User"})
	require.NoError(t, err)
	raw, err := json.Marshal(begin.CreateOptions)
	require.NoError(t, err)
	var opts struct {
		PublicKey struct {
			PubKeyCredParams []struct {
				Alg int64 `json:"alg"`
			} `json:"pubKeyCredParams"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(raw, &opts))
	var offered []int64
	for _, p := range opts.PublicKey.PubKeyCredParams {
		offered = append(offered, p.Alg)
	}
	assert.Equal(t, []int64{-49, -7}, offered, "offered in the configured order")

	for name, want := range map[string]bool{"ML-DSA-65": true, "ES256": true, "ES384": false, "ML-DSA-44": false, "Ed25519": false} {
		begin, err := setup.service.BeginRegistration(setup.ctx, &BeginRegistrationRequest{DisplayName: "User"})
		require.NoError(t, err)
		_, err = setup.service.FinishRegistration(setup.ctx, &FinishRegistrationRequest{
			ChallengeID: begin.ChallengeID, Credential: newTestPasskey(t, name).attest(begin.CreateOptions), DisplayName: "User",
		})
		assert.Equal(t, want, err == nil, "registration with %s: %v", name, err)

		tenant := domain.TenantID("acme-" + strings.ToLower(name))
		userID := addCredentialTenantUser(t, setup, tenant)
		add, err := setup.service.BeginAddCredential(setup.ctx, userID, tenant)
		require.NoError(t, err)
		_, err = setup.service.FinishAddCredential(setup.ctx, userID, tenant, &FinishAddCredentialRequest{
			ChallengeID: add.ChallengeID, Credential: newTestPasskey(t, name).attest(add.CreateOptions),
		}, "")
		assert.Equal(t, want, err == nil, "add-credential with %s: %v", name, err)
	}
}
