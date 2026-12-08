package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/internal/tokengate"
)

// A request admitted just before a revocation can reach a write after the wallet
// was erased; the write must judge the token against the cut-off on the record
// it loads, since the store fence accepts that fresh record.
func TestUserWrites_RefuseATokenTheLoadedRecordCutsOff(t *testing.T) {
	store := memory.NewStore()
	svc := NewUserService(store, testConfig(), testLogger())
	uid := domain.NewUserID()
	cutoff := time.Now().Truncate(time.Second)
	base := context.Background()
	// Private data must be a container naming one of the user's passkeys.
	vault := testPrivateDataContainer(testCredID("a"))
	require.NoError(t, store.Users().Create(base, &domain.User{
		UUID:                uid,
		PrivateData:         vault,
		WebauthnCredentials: []domain.WebauthnCredential{{ID: testCredID("a")}, {ID: testCredID("b")}},
	}))
	require.NoError(t, store.Users().InvalidateAuthBefore(base, uid, cutoff))

	before := tokengate.WithIssuedAt(base, cutoff.Add(-time.Minute))
	after := tokengate.WithIssuedAt(base, cutoff.Add(time.Minute))

	t.Run("UpdatePrivateData", func(t *testing.T) {
		_, err := svc.UpdatePrivateData(before, uid, testPrivateDataContainer(testCredID("b")), "")
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		got, err := store.Users().GetByID(base, uid)
		require.NoError(t, err)
		assert.Equal(t, vault, got.PrivateData, "the refused write must not land")

		_, err = svc.UpdatePrivateData(after, uid, testPrivateDataContainer(testCredID("a"), testCredID("b")), "")
		assert.NoError(t, err, "a token issued after the cut-off writes normally")
		_, err = svc.UpdatePrivateData(base, uid, testPrivateDataContainer(testCredID("a")), "")
		assert.NoError(t, err, "a context without a token iat is not judged")
	})
	t.Run("LogoutEverywhere", func(t *testing.T) {
		stale, err := store.Users().GetAuthCutoff(base, uid)
		require.NoError(t, err)
		err = svc.LogoutEverywhere(before, uid)
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		got, err := store.Users().GetAuthCutoff(base, uid)
		require.NoError(t, err)
		assert.True(t, got.Equal(stale), "a refused logout-all must not advance the cut-off")
	})
	t.Run("DeleteWebAuthnCredential", func(t *testing.T) {
		_, err := svc.DeleteWebAuthnCredential(before, uid, testCredID("a"), nil, "")
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
	})
	t.Run("RenameWebAuthnCredential", func(t *testing.T) {
		err := svc.RenameWebAuthnCredential(before, uid, testCredID("a"), "renamed")
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		assert.NoError(t, svc.RenameWebAuthnCredential(after, uid, testCredID("a"), "renamed"))
	})
	t.Run("BeginAddCredential", func(t *testing.T) {
		w, _ := setupWebAuthnService(t)
		w.store = store
		resp, err := w.BeginAddCredential(before, uid, "")
		assert.True(t, errors.Is(err, tokengate.ErrRevoked), "got %v", err)
		assert.Nil(t, resp, "no creation options may be handed to a revoked token")
		resp, err = w.BeginAddCredential(after, uid, "")
		assert.NoError(t, err, "a token issued after the cut-off proceeds")
		assert.NotNil(t, resp)
	})
	t.Run("FinishAddCredential", func(t *testing.T) {
		w, _ := setupWebAuthnService(t)
		w.store = store
		_, err := w.FinishAddCredential(before, uid, "", &FinishAddCredentialRequest{}, "")
		assert.True(t, errors.Is(err, tokengate.ErrRevoked), "got %v", err)
	})
}

// Every token-authenticated write that changes wallet state judges the token at
// the mutation: settings (UpdateSettings), credentials and presentations (which
// read the cut-off themselves).
func TestOtherWrites_RefuseATokenTheCutoffPredates(t *testing.T) {
	store := memory.NewStore()
	base := context.Background()
	uid := domain.NewUserID()
	require.NoError(t, store.Users().Create(base, &domain.User{UUID: uid, DID: "did:x"}))
	cutoff := time.Now().Truncate(time.Second)
	require.NoError(t, store.Users().InvalidateAuthBefore(base, uid, cutoff))
	before := tokengate.WithSubject(base, uid.String(), cutoff.Add(-time.Minute))
	after := tokengate.WithSubject(base, uid.String(), cutoff.Add(time.Minute))

	t.Run("UpdateSettings", func(t *testing.T) {
		svc := NewUserService(store, testConfig(), testLogger())
		v := int64(77)
		prev, err := store.Users().GetByID(base, uid)
		require.NoError(t, err)

		_, err = svc.UpdateSettings(before, uid, &v)
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		// The refusal comes from inside the store's Modify callback, so
		// nothing was written (not even a version bump).
		cur, err := store.Users().GetByID(base, uid)
		require.NoError(t, err)
		assert.Equal(t, prev.Version, cur.Version, "a refused write must not touch the record")
		assert.NotEqual(t, v, cur.OpenIDRefreshTokenMaxAge)

		got, err := svc.UpdateSettings(after, uid, &v)
		require.NoError(t, err)
		assert.Equal(t, v, got.OpenIDRefreshTokenMaxAge)
	})
	t.Run("credential store and update", func(t *testing.T) {
		svc := NewCredentialService(store, testConfig(), testLogger())
		req := &domain.StoreCredentialRequest{HolderDID: "did:x", CredentialIdentifier: "c1", Credential: "jwt", Format: "jwt_vc"}
		_, err := svc.Store(before, domain.DefaultTenantID, req)
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		_, err = svc.Store(after, domain.DefaultTenantID, req)
		require.NoError(t, err)
		_, err = svc.Update(before, domain.DefaultTenantID, "did:x", &domain.UpdateCredentialRequest{CredentialIdentifier: "c1"})
		assert.ErrorIs(t, err, tokengate.ErrRevoked)
		_, err = svc.Update(after, domain.DefaultTenantID, "did:x", &domain.UpdateCredentialRequest{CredentialIdentifier: "c1"})
		assert.NoError(t, err)
	})
	t.Run("presentation store", func(t *testing.T) {
		svc := NewPresentationService(store, testLogger())
		p := &domain.VerifiablePresentation{HolderDID: "did:x", PresentationIdentifier: "p1", Presentation: "jwt"}
		assert.ErrorIs(t, svc.Store(before, domain.DefaultTenantID, p), tokengate.ErrRevoked)
		assert.NoError(t, svc.Store(after, domain.DefaultTenantID, p))
	})
	t.Run("credential delete", func(t *testing.T) {
		svc := NewCredentialService(store, testConfig(), testLogger())
		assert.ErrorIs(t, svc.Delete(before, domain.DefaultTenantID, "did:x", "c1"), tokengate.ErrRevoked)
		_, err := svc.GetByIdentifier(base, domain.DefaultTenantID, "did:x", "c1")
		require.NoError(t, err, "the refused delete must not land")
		assert.NoError(t, svc.Delete(after, domain.DefaultTenantID, "did:x", "c1"))
	})
	t.Run("presentation delete", func(t *testing.T) {
		svc := NewPresentationService(store, testLogger())
		assert.ErrorIs(t, svc.Delete(before, domain.DefaultTenantID, "did:x", "p1"), tokengate.ErrRevoked)
		_, err := svc.Get(base, domain.DefaultTenantID, "did:x", "p1")
		require.NoError(t, err, "the refused delete must not land")
		assert.NoError(t, svc.Delete(after, domain.DefaultTenantID, "did:x", "p1"))
	})
	t.Run("presentation delete by credential", func(t *testing.T) {
		svc := NewPresentationService(store, testLogger())
		p := &domain.VerifiablePresentation{HolderDID: "did:x", PresentationIdentifier: "p2", Presentation: "jwt"}
		require.NoError(t, svc.Store(after, domain.DefaultTenantID, p))
		assert.ErrorIs(t, svc.DeleteByCredentialID(before, domain.DefaultTenantID, "did:x", "c1"), tokengate.ErrRevoked)
		_, err := svc.Get(base, domain.DefaultTenantID, "did:x", "p2")
		require.NoError(t, err)
		assert.NoError(t, svc.DeleteByCredentialID(after, domain.DefaultTenantID, "did:x", "c1"))
	})
}

// DeleteUser must refuse a request admitted before a revocation advanced the
// cut-off, before anything is deleted.
func TestDeleteUser_RefusesATokenTheCutoffPredates(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	svc := NewUserService(store, testConfig(), testLogger())
	uid := seedWalletUser(t, store, domain.DefaultTenantID, "acme")
	cutoff := time.Now().Truncate(time.Second)
	require.NoError(t, store.Users().InvalidateAuthBefore(ctx, uid, cutoff))
	before := tokengate.WithIssuedAt(ctx, cutoff.Add(-time.Minute))
	after := tokengate.WithIssuedAt(ctx, cutoff.Add(time.Minute))

	c0, p0 := countHolderData(t, store, "acme", uid)
	instances0, err := store.WalletInstances().GetAllByUser(ctx, uid)
	require.NoError(t, err)

	err = svc.DeleteUser(before, uid, uid.String())
	require.ErrorIs(t, err, tokengate.ErrRevoked)
	_, err = store.Users().GetByID(ctx, uid)
	require.NoError(t, err, "the refused request must not delete the account")
	c1, p1 := countHolderData(t, store, "acme", uid)
	assert.Equal(t, c0+p0, c1+p1, "holder data must be untouched")
	instances1, err := store.WalletInstances().GetAllByUser(ctx, uid)
	require.NoError(t, err)
	assert.Len(t, instances1, len(instances0), "wallet instances must be untouched")

	require.NoError(t, svc.DeleteUser(after, uid, uid.String()), "a fresh token is accepted")
	_, err = store.Users().GetByID(ctx, uid)
	assert.ErrorIs(t, err, storage.ErrNotFound)
}
