package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
)

func TestValidatePrivateDataUser(t *testing.T) {
	uid := domain.NewUserID()
	id := uid.String()
	ct := `"ciphertext":{"$b64u":"Y2lwaGVydGV4dA"}`

	tests := []struct {
		name    string
		data    []byte
		refused bool
	}{
		{"own user", testPrivateDataContainer(id), false},
		{"padded ciphertext", []byte(`{"userId":"` + id + `","ciphertext":{"$b64u":"YQ=="}}`), false},
		{"extra and old fields ignored", []byte(`{"userId":"` + id + `",` + ct + `,"prfKeys":[],"jwe":"x","mainKey":1,"other":true}`), false},
		{"other user", testPrivateDataContainer(domain.NewUserID().String()), true},
		{"userId missing", []byte(`{` + ct + `}`), true},
		{"old format", []byte(`{"mainKey":{},"jwe":"a.b.c.d.e","prfKeys":[{"credentialId":{"$b64u":"Y3JlZA"}}]}`), true},
		{"userId null", []byte(`{"userId":null,` + ct + `}`), true},
		{"userId not a string", []byte(`{"userId":1,` + ct + `}`), true},
		{"userId empty", []byte(`{"userId":"",` + ct + `}`), true},
		{"ciphertext missing", []byte(`{"userId":"` + id + `"}`), true},
		{"ciphertext null", []byte(`{"userId":"` + id + `","ciphertext":null}`), true},
		{"ciphertext empty", []byte(`{"userId":"` + id + `","ciphertext":{"$b64u":""}}`), true},
		{"ciphertext plain string", []byte(`{"userId":"` + id + `","ciphertext":"Y2lwaGVydGV4dA"}`), true},
		{"ciphertext invalid base64", []byte(`{"userId":"` + id + `","ciphertext":{"$b64u":"!!!"}}`), true},
		{"ciphertext extra key", []byte(`{"userId":"` + id + `","ciphertext":{"$b64u":"Y2lwaGVydGV4dA","x":"y"}}`), true},
		{"nil", nil, true},
		{"not JSON", []byte("opaque"), true},
		{"JSON null", []byte("null"), true},
		{"JSON array", []byte("[]"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePrivateDataUser(zap.NewNop(), uid, tt.data)
			if tt.refused {
				require.ErrorIs(t, err, ErrPrivateDataOwnership)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidatePrivateDataUser_DoesNotLogContainer(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	secret := "U0VDUkVULU1BUktFUg"
	other := domain.NewUserID().String()
	data := []byte(`{"userId":"` + other + `","ciphertext":{"$b64u":"` + secret + `"}}`)

	err := validatePrivateDataUser(zap.New(core), domain.NewUserID(), data)
	require.ErrorIs(t, err, ErrPrivateDataOwnership)
	require.NotZero(t, logs.Len())
	for _, e := range logs.All() {
		assert.NotContains(t, e.Message, secret)
		for _, f := range e.Context {
			assert.NotContains(t, f.String, secret)
			assert.NotContains(t, f.String, other)
		}
	}
	assert.NotContains(t, err.Error(), secret)
	assert.NotContains(t, err.Error(), other)
}

func TestPrivateDataWritePaths(t *testing.T) {
	ctx := context.Background()

	t.Run("UpdatePrivateData", func(t *testing.T) {
		for name, d := range refusedContainers() {
			svc, store, user := newPrivateDataUserService(t)
			before, _ := store.Users().GetByID(ctx, user.UUID)
			_, err := svc.UpdatePrivateData(ctx, user.UUID, d(user.UUID.String()), "")
			require.ErrorIs(t, err, ErrPrivateDataOwnership, name)
			after, _ := store.Users().GetByID(ctx, user.UUID)
			assert.Equal(t, before.PrivateData, after.PrivateData, name)
			assert.Equal(t, before.PrivateDataETag, after.PrivateDataETag, name)
		}

		svc, store, user := newPrivateDataUserService(t)
		data := testPrivateDataContainer(user.UUID.String())
		etag, err := svc.UpdatePrivateData(ctx, user.UUID, data, "")
		require.NoError(t, err)
		after, _ := store.Users().GetByID(ctx, user.UUID)
		assert.Equal(t, data, after.PrivateData)
		assert.Equal(t, etag, after.PrivateDataETag)
	})

	t.Run("DeleteWebAuthnCredential", func(t *testing.T) {
		for name, d := range refusedContainers() {
			svc, store, user := newPrivateDataUserService(t)
			before, _ := store.Users().GetByID(ctx, user.UUID)
			_, err := svc.DeleteWebAuthnCredential(ctx, user.UUID, testCredID("a"), d(user.UUID.String()), "")
			require.ErrorIs(t, err, ErrPrivateDataOwnership, name)
			after, _ := store.Users().GetByID(ctx, user.UUID)
			assert.Equal(t, before.PrivateData, after.PrivateData, name)
			assert.Len(t, after.WebauthnCredentials, 2, name)
		}

		svc, store, user := newPrivateDataUserService(t)
		data := testPrivateDataContainer(user.UUID.String())
		_, err := svc.DeleteWebAuthnCredential(ctx, user.UUID, testCredID("a"), data, "")
		require.NoError(t, err)
		after, _ := store.Users().GetByID(ctx, user.UUID)
		assert.Equal(t, data, after.PrivateData)
		assert.Len(t, after.WebauthnCredentials, 1)
	})

	t.Run("Register", func(t *testing.T) {
		// The ID is generated server-side, so a client can't send a matching one.
		svc := NewUserService(memory.NewStore(), testConfig(), testLogger())
		_, err := svc.Register(ctx, &domain.RegisterRequest{
			DisplayName: "x",
			WalletType:  domain.WalletTypeClient,
			PrivateData: testPrivateDataContainer(domain.NewUserID().String()),
		})
		require.ErrorIs(t, err, ErrPrivateDataOwnership)
	})

	t.Run("FinishAddCredential", func(t *testing.T) {
		add := func(t *testing.T, d func(string) []byte) (*domain.User, error) {
			setup := newTestVirtualWebAuthnSetup(t)
			user := &domain.User{
				UUID:                domain.NewUserID(),
				WebauthnCredentials: []domain.WebauthnCredential{{ID: testCredID("a"), CredentialID: []byte("cred-a")}},
			}
			user.UpdatePrivateData(testPrivateDataContainer(user.UUID.String()))
			require.NoError(t, setup.store.Users().Create(ctx, user))
			begin, err := setup.service.BeginAddCredential(ctx, user.UUID, "")
			require.NoError(t, err)
			resp := virtualwebauthn.CreateAttestationResponse(setup.rp, setup.authenticator, virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2), vwaOptions(t, begin.CreateOptions))
			_, err = setup.service.FinishAddCredential(ctx, user.UUID, "", &FinishAddCredentialRequest{
				ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp), PrivateData: d(user.UUID.String()),
			}, "")
			after, _ := setup.store.Users().GetByID(ctx, user.UUID)
			return after, err
		}

		for name, d := range refusedContainers() {
			after, err := add(t, d)
			require.ErrorIs(t, err, ErrPrivateDataOwnership, name)
			assert.Len(t, after.WebauthnCredentials, 1, name)
		}

		after, err := add(t, testPrivateDataContainer)
		require.NoError(t, err)
		assert.Equal(t, testPrivateDataContainer(after.UUID.String()), after.PrivateData)
		assert.Len(t, after.WebauthnCredentials, 2)
	})

	t.Run("FinishRegistration", func(t *testing.T) {
		register := func(t *testing.T, d func(string) []byte) (finishErr, getErr error) {
			setup := newTestVirtualWebAuthnSetup(t)
			begin, err := setup.service.BeginRegistration(ctx, &BeginRegistrationRequest{DisplayName: "PD"})
			require.NoError(t, err)
			challenge, err := setup.store.Challenges().GetByID(ctx, begin.ChallengeID)
			require.NoError(t, err)
			resp := virtualwebauthn.CreateAttestationResponse(setup.rp, setup.authenticator, setup.credential, vwaOptions(t, begin.CreateOptions))
			_, err = setup.service.FinishRegistration(ctx, &FinishRegistrationRequest{
				ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp), DisplayName: "PD",
				PrivateData: d(challenge.UserID),
			})
			_, getErr = setup.store.Users().GetByID(ctx, domain.UserIDFromString(challenge.UserID))
			return err, getErr
		}

		for name, d := range refusedContainers() {
			err, getErr := register(t, d)
			require.ErrorIs(t, err, ErrPrivateDataOwnership, name)
			require.Error(t, getErr, "no user may be created on refusal: "+name)
		}

		err, getErr := register(t, testPrivateDataContainer)
		require.NoError(t, err)
		require.NoError(t, getErr)
	})
}

func TestUserService_UpdatePrivateData_ConflictIsNotOwnership(t *testing.T) {
	svc, _, user := newPrivateDataUserService(t)
	_, err := svc.UpdatePrivateData(context.Background(), user.UUID, testPrivateDataContainer(user.UUID.String()), "wrong")
	require.ErrorIs(t, err, ErrPrivateDataConflict)
	assert.NotErrorIs(t, err, ErrPrivateDataOwnership)
}

func TestUserService_DeleteWebAuthnCredential_NoPrivateDataKeepsIt(t *testing.T) {
	ctx := context.Background()
	svc, store, user := newPrivateDataUserService(t)
	before, _ := store.Users().GetByID(ctx, user.UUID)

	_, err := svc.DeleteWebAuthnCredential(ctx, user.UUID, testCredID("a"), nil, "")
	require.NoError(t, err)

	after, _ := store.Users().GetByID(ctx, user.UUID)
	assert.Equal(t, before.PrivateData, after.PrivateData)
	assert.Equal(t, before.PrivateDataETag, after.PrivateDataETag)
	assert.Len(t, after.WebauthnCredentials, 1)
}

// refusedContainers returns, per case, a container builder taking the owner's
// user ID.
func refusedContainers() map[string]func(string) []byte {
	cases := map[string]func(string) []byte{
		"other user": func(string) []byte { return testPrivateDataContainer(domain.NewUserID().String()) },
	}
	for name, d := range testBrokenEnvelopes() {
		cases[name] = d
	}
	return cases
}

func newPrivateDataUserService(t *testing.T) (*UserService, *memory.Store, *domain.User) {
	t.Helper()
	store := memory.NewStore()
	svc := NewUserService(store, testConfig(), testLogger())
	user, err := svc.Register(context.Background(), &domain.RegisterRequest{DisplayName: "PD User", WalletType: domain.WalletTypeClient})
	require.NoError(t, err)
	setCredentialsAndPrivateData(t, store, user.UUID, testPrivateDataContainer(user.UUID.String()),
		domain.WebauthnCredential{ID: testCredID("a")}, domain.WebauthnCredential{ID: testCredID("b")})
	return svc, store, user
}

func vwaOptions(t *testing.T, v any) virtualwebauthn.AttestationOptions {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(b))
	require.NoError(t, err)
	return *opts
}
