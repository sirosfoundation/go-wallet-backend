package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
)

func TestUserService_DeletePasskey(t *testing.T) {
	ctx := context.Background()

	t.Run("removes the credential and keeps private data", func(t *testing.T) {
		svc, store, user := newPrivateDataUserService(t)
		before, err := store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)

		require.NoError(t, svc.DeletePasskey(ctx, user.UUID, testCredID("a")))

		after, err := store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		require.Len(t, after.WebauthnCredentials, 1)
		assert.Equal(t, testCredID("b"), after.WebauthnCredentials[0].ID)
		assert.Equal(t, before.PrivateData, after.PrivateData)
		assert.Equal(t, before.PrivateDataETag, after.PrivateDataETag)
	})

	t.Run("refuses to remove the last credential", func(t *testing.T) {
		svc, store, user := newPrivateDataUserService(t)
		require.NoError(t, svc.DeletePasskey(ctx, user.UUID, testCredID("a")))

		require.ErrorIs(t, svc.DeletePasskey(ctx, user.UUID, testCredID("b")), ErrLastWebAuthnCredential)

		after, err := store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		assert.Len(t, after.WebauthnCredentials, 1)
	})

	t.Run("unknown credential", func(t *testing.T) {
		svc, store, user := newPrivateDataUserService(t)
		require.ErrorIs(t, svc.DeletePasskey(ctx, user.UUID, testCredID("unknown")), storage.ErrNotFound)

		after, err := store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		assert.Len(t, after.WebauthnCredentials, 2)
	})

	t.Run("unknown user", func(t *testing.T) {
		svc, _, _ := newPrivateDataUserService(t)
		require.ErrorIs(t, svc.DeletePasskey(ctx, domain.NewUserID(), testCredID("a")), storage.ErrNotFound)
	})
}

func TestWebAuthnService_FinishAddPasskey(t *testing.T) {
	ctx := context.Background()

	newUser := func(t *testing.T, setup *testVirtualWebAuthnSetup) *domain.User {
		t.Helper()
		user := &domain.User{
			UUID: domain.NewUserID(), WalletType: domain.WalletTypeClient,
			WebauthnCredentials: []domain.WebauthnCredential{{ID: testCredID("a"), CredentialID: []byte("cred-a")}},
		}
		user.UpdatePrivateData(testPrivateDataContainer(user.UUID.String()))
		require.NoError(t, setup.store.Users().Create(ctx, user))
		return user
	}

	t.Run("adds the credential and keeps private data", func(t *testing.T) {
		setup := newTestVirtualWebAuthnSetup(t)
		user := newUser(t, setup)
		begin, err := setup.service.BeginAddCredential(ctx, user.UUID, "")
		require.NoError(t, err)
		resp := virtualwebauthn.CreateAttestationResponse(setup.rp, setup.authenticator, setup.credential, vwaOptions(t, begin.CreateOptions))

		id, err := setup.service.FinishAddPasskey(ctx, user.UUID, "", &FinishAddPasskeyRequest{
			ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp), Nickname: "Laptop",
		})
		require.NoError(t, err)

		after, err := setup.store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		require.Len(t, after.WebauthnCredentials, 2)
		added := after.WebauthnCredentials[1]
		assert.Equal(t, id, added.ID)
		assert.Equal(t, setup.credential.ID, added.CredentialID)
		require.NotNil(t, added.Nickname)
		assert.Equal(t, "Laptop", *added.Nickname)
		assert.Equal(t, user.PrivateData, after.PrivateData)
		assert.Equal(t, user.PrivateDataETag, after.PrivateDataETag)

		// The challenge is spent: a replay adds nothing.
		_, err = setup.service.FinishAddPasskey(ctx, user.UUID, "", &FinishAddPasskeyRequest{
			ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp),
		})
		require.ErrorIs(t, err, ErrChallengeNotFound)
		after, err = setup.store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		assert.Len(t, after.WebauthnCredentials, 2)
	})

	t.Run("another user's challenge adds nothing", func(t *testing.T) {
		setup := newTestVirtualWebAuthnSetup(t)
		owner, other := newUser(t, setup), newUser(t, setup)
		begin, err := setup.service.BeginAddCredential(ctx, owner.UUID, "")
		require.NoError(t, err)
		resp := virtualwebauthn.CreateAttestationResponse(setup.rp, setup.authenticator, setup.credential, vwaOptions(t, begin.CreateOptions))

		_, err = setup.service.FinishAddPasskey(ctx, other.UUID, "", &FinishAddPasskeyRequest{
			ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp),
		})
		require.ErrorIs(t, err, ErrChallengeNotFound)
		after, err := setup.store.Users().GetByID(ctx, other.UUID)
		require.NoError(t, err)
		assert.Len(t, after.WebauthnCredentials, 1)
	})

	t.Run("an unverifiable response adds nothing", func(t *testing.T) {
		setup := newTestVirtualWebAuthnSetup(t)
		user := newUser(t, setup)
		begin, err := setup.service.BeginAddCredential(ctx, user.UUID, "")
		require.NoError(t, err)

		_, err = setup.service.FinishAddPasskey(ctx, user.UUID, "", &FinishAddPasskeyRequest{
			ChallengeID: begin.ChallengeID, Credential: json.RawMessage(`{"id":"x"}`),
		})
		require.ErrorIs(t, err, ErrVerificationFailed)
		after, err := setup.store.Users().GetByID(ctx, user.UUID)
		require.NoError(t, err)
		assert.Len(t, after.WebauthnCredentials, 1)
	})

	t.Run("unknown user", func(t *testing.T) {
		setup := newTestVirtualWebAuthnSetup(t)
		_, err := setup.service.FinishAddPasskey(ctx, domain.NewUserID(), "", &FinishAddPasskeyRequest{ChallengeID: "none"})
		require.ErrorIs(t, err, storage.ErrNotFound)
	})
}
