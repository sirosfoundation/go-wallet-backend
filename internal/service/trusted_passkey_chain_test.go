package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/pkg/taggedbinary"
)

// newChainUser stores a user with no chain and returns the chain and permit
// services over the same store.
func newChainUser(t *testing.T) (*memory.Store, *domain.User, *privatedata.TrustedPasskeyChain, *privatedata.SessionPermits) {
	t.Helper()
	store := memory.NewStore()
	user := &domain.User{UUID: domain.NewUserID(), WalletType: domain.WalletTypeClient}
	require.NoError(t, store.Users().Create(context.Background(), user))
	chain := NewTrustedPasskeyChainService(store, testLogger())
	return store, user, chain, NewSessionPermitsService(store, chain, testLogger())
}

func storedUser(t *testing.T, store *memory.Store, id domain.UserID) *domain.User {
	t.Helper()
	u, err := store.Users().GetByID(context.Background(), id)
	require.NoError(t, err)
	return u
}

func TestTrustedPasskeyChain_StoresStepsAndRecordsOnTheUser(t *testing.T) {
	ctx := context.Background()
	store, user, chain, _ := newChainUser(t)
	account := user.UUID.String()

	steps, err := chain.Steps(ctx, account)
	require.NoError(t, err)
	assert.Empty(t, steps)

	owner := newChainPasskey(t, []byte("owner"))
	first := chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner})
	require.NoError(t, chain.Append(ctx, account, first, [][]byte{owner.record}))

	second := newChainPasskey(t, []byte("second"))
	next := chainStep(t, first, []*chainPasskey{owner, second}, []*chainPasskey{owner, second})
	// The owner's record is sent again and must not be stored twice.
	require.NoError(t, chain.Append(ctx, account, next, [][]byte{owner.record, second.record}))

	u := storedUser(t, store, user.UUID)
	assert.Equal(t, [][]byte{first, next}, u.TrustedPasskeyChain)
	assert.Equal(t, [][]byte{owner.record, second.record}, u.PasskeyRecords)

	steps, err = chain.Steps(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{first, next}, steps)
	records, err := chain.PasskeyRecords(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{owner.record, second.record}, records)
}

func TestTrustedPasskeyChain_RefusedStepIsNotStored(t *testing.T) {
	ctx := context.Background()
	store, user, chain, _ := newChainUser(t)
	account := user.UUID.String()

	owner := newChainPasskey(t, []byte("owner"))
	first := chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner})
	require.NoError(t, chain.Append(ctx, account, first, [][]byte{owner.record}))

	// A step signed only by a passkey the previous step does not list.
	intruder := newChainPasskey(t, []byte("intruder"))
	forged := chainStep(t, first, []*chainPasskey{intruder}, []*chainPasskey{intruder})
	err := chain.Append(ctx, account, forged, [][]byte{intruder.record})
	require.ErrorIs(t, err, privatedata.ErrStepNotSignedByPrev)

	u := storedUser(t, store, user.UUID)
	assert.Equal(t, [][]byte{first}, u.TrustedPasskeyChain)
	assert.Equal(t, [][]byte{owner.record}, u.PasskeyRecords)
}

func TestTrustedPasskeyChainStorage_AppendOnlySavesTheNextStep(t *testing.T) {
	ctx := context.Background()
	store, user, _, _ := newChainUser(t)
	s := &trustedPasskeyChainStorage{userStore: store.Users()}
	account := user.UUID.String()

	require.NoError(t, s.Append(ctx, account, 0, []byte("step-0"), [][]byte{[]byte("record-0")}))

	// A second writer that also read an empty chain must lose.
	err := s.Append(ctx, account, 0, []byte("other-step-0"), [][]byte{[]byte("other-record")})
	require.ErrorIs(t, err, privatedata.ErrStepNotNext)
	// So must one that skips ahead.
	require.ErrorIs(t, s.Append(ctx, account, 2, []byte("step-2"), nil), privatedata.ErrStepNotNext)

	u := storedUser(t, store, user.UUID)
	assert.Equal(t, [][]byte{[]byte("step-0")}, u.TrustedPasskeyChain)
	assert.Equal(t, [][]byte{[]byte("record-0")}, u.PasskeyRecords)
}

func TestTrustedPasskeyChainStorage_UnknownAccount(t *testing.T) {
	ctx := context.Background()
	s := &trustedPasskeyChainStorage{userStore: memory.NewStore().Users()}
	unknown := domain.NewUserID().String()

	_, err := s.Steps(ctx, unknown)
	require.ErrorIs(t, err, storage.ErrNotFound)
	_, err = s.PasskeyRecords(ctx, unknown)
	require.ErrorIs(t, err, storage.ErrNotFound)
	require.ErrorIs(t, s.Append(ctx, unknown, 0, []byte("step"), nil), storage.ErrNotFound)
}

func TestValidateFirstChainStep(t *testing.T) {
	ctx := context.Background()
	registered := newChainPasskey(t, []byte("registered"))
	other := newChainPasskey(t, []byte("other"))

	t.Run("accepts a step listing and signed by the registered passkey", func(t *testing.T) {
		step := chainStep(t, nil, []*chainPasskey{registered}, []*chainPasskey{registered})
		records, err := validateFirstChainStep(ctx, step, [][]byte{registered.record}, registered.id)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{registered.record}, records)
	})

	t.Run("returns each record once", func(t *testing.T) {
		step := chainStep(t, nil, []*chainPasskey{registered}, []*chainPasskey{registered})
		records, err := validateFirstChainStep(ctx, step, [][]byte{registered.record, registered.record}, registered.id)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{registered.record}, records)
	})

	t.Run("accepts a step that also lists another signing passkey", func(t *testing.T) {
		both := []*chainPasskey{other, registered}
		step := chainStep(t, nil, both, both)
		records, err := validateFirstChainStep(ctx, step, [][]byte{other.record, registered.record}, registered.id)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{other.record, registered.record}, records)
	})

	refused := map[string]struct {
		step    []byte
		records [][]byte
		wraps   error
	}{
		"registered passkey is not listed": {
			step:    chainStep(t, nil, []*chainPasskey{other}, []*chainPasskey{other}),
			records: [][]byte{other.record},
		},
		"listed passkey did not sign": {
			step:    chainStep(t, nil, []*chainPasskey{registered, other}, []*chainPasskey{other}),
			records: [][]byte{registered.record, other.record},
			wraps:   privatedata.ErrStepNewPasskeyNotSigned,
		},
		"record is missing": {
			step:  chainStep(t, nil, []*chainPasskey{registered}, []*chainPasskey{registered}),
			wraps: privatedata.ErrPasskeyRecordMissing,
		},
		"step is not CBOR": {
			step:    []byte("not a step"),
			records: [][]byte{registered.record},
			wraps:   privatedata.ErrStepUnmarshal,
		},
		"step has a prev": {
			step: chainStep(t,
				chainStep(t, nil, []*chainPasskey{registered}, []*chainPasskey{registered}),
				[]*chainPasskey{registered}, []*chainPasskey{registered}),
			records: [][]byte{registered.record},
			wraps:   privatedata.ErrStepIsFirstWithPrev,
		},
	}
	for name, tc := range refused {
		t.Run("refuses when "+name, func(t *testing.T) {
			records, err := validateFirstChainStep(ctx, tc.step, tc.records, registered.id)
			require.ErrorIs(t, err, ErrInvalidTrustedPasskeyChainStep)
			if tc.wraps != nil {
				require.ErrorIs(t, err, tc.wraps)
			}
			assert.Nil(t, records)
		})
	}
}

func TestFinishRegistration_TrustedPasskeyChainStep(t *testing.T) {
	ctx := context.Background()

	register := func(t *testing.T, build func(credentialID []byte) ([]byte, [][]byte)) (*domain.User, error, []byte, [][]byte) {
		t.Helper()
		setup := newTestVirtualWebAuthnSetup(t)
		begin, err := setup.service.BeginRegistration(ctx, &BeginRegistrationRequest{DisplayName: "Chain"})
		require.NoError(t, err)
		challenge, err := setup.store.Challenges().GetByID(ctx, begin.ChallengeID)
		require.NoError(t, err)
		resp := virtualwebauthn.CreateAttestationResponse(setup.rp, setup.authenticator, setup.credential, vwaOptions(t, begin.CreateOptions))

		step, records := build(setup.credential.ID)
		tagged := make([]taggedbinary.TaggedBytes, len(records))
		for i, r := range records {
			tagged[i] = r
		}
		_, finishErr := setup.service.FinishRegistration(ctx, &FinishRegistrationRequest{
			ChallengeID: begin.ChallengeID, Credential: json.RawMessage(resp), DisplayName: "Chain",
			TrustedPasskeyChainStep: step, TrustedPasskeyChainPasskeyRecords: tagged,
		})
		user, getErr := setup.store.Users().GetByID(ctx, domain.UserIDFromString(challenge.UserID))
		if getErr != nil {
			user = nil
		}
		return user, finishErr, step, records
	}

	t.Run("stores the first step and its records with the new user", func(t *testing.T) {
		user, err, step, records := register(t, func(id []byte) ([]byte, [][]byte) {
			p := newChainPasskey(t, id)
			return chainStep(t, nil, []*chainPasskey{p}, []*chainPasskey{p}), [][]byte{p.record}
		})
		require.NoError(t, err)
		require.NotNil(t, user)
		assert.Equal(t, [][]byte{step}, user.TrustedPasskeyChain)
		assert.Equal(t, records, user.PasskeyRecords)
	})

	t.Run("a step for another passkey creates no user", func(t *testing.T) {
		user, err, _, _ := register(t, func([]byte) ([]byte, [][]byte) {
			p := newChainPasskey(t, []byte("some other passkey"))
			return chainStep(t, nil, []*chainPasskey{p}, []*chainPasskey{p}), [][]byte{p.record}
		})
		require.ErrorIs(t, err, ErrInvalidTrustedPasskeyChainStep)
		assert.Nil(t, user)
	})

	t.Run("without a step the user has no chain", func(t *testing.T) {
		user, err, _, _ := register(t, func([]byte) ([]byte, [][]byte) { return nil, nil })
		require.NoError(t, err)
		require.NotNil(t, user)
		assert.Empty(t, user.TrustedPasskeyChain)
		assert.Empty(t, user.PasskeyRecords)
	})
}

func TestSessionPermits_StoredOnTheUser(t *testing.T) {
	ctx := context.Background()
	store, user, chain, permits := newChainUser(t)
	account := user.UUID.String()

	owner := newChainPasskey(t, []byte("owner"))
	permit := sessionPermit(t, owner, time.Now().Add(time.Hour))

	// Without a chain there is nothing to check the permit against.
	require.ErrorIs(t, permits.AddPermit(ctx, account, permit), privatedata.ErrPermitNoChain)
	assert.Empty(t, storedUser(t, store, user.UUID).Permits)

	first := chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner})
	require.NoError(t, chain.Append(ctx, account, first, [][]byte{owner.record}))

	// A permit signed by a passkey the chain does not list is refused.
	stranger := newChainPasskey(t, []byte("stranger"))
	err := permits.AddPermit(ctx, account, sessionPermit(t, stranger, time.Now().Add(time.Hour)))
	require.ErrorIs(t, err, privatedata.ErrPermitNotTrusted)
	assert.Empty(t, storedUser(t, store, user.UUID).Permits)

	require.NoError(t, permits.AddPermit(ctx, account, permit))
	second := sessionPermit(t, owner, time.Now().Add(2*time.Hour))
	require.NoError(t, permits.AddPermit(ctx, account, second))

	hash := sessionPermitHash(t, permit)
	u := storedUser(t, store, user.UUID)
	require.Len(t, u.Permits, 2)
	assert.Equal(t, permit, u.Permits[hash.String()])

	all, err := permits.AllValidPermits(ctx, account)
	require.NoError(t, err)
	assert.ElementsMatch(t, [][]byte{permit, second}, all)

	require.NoError(t, permits.DeletePermit(ctx, account, hash))
	all, err = permits.AllValidPermits(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{second}, all)
	assert.NotContains(t, storedUser(t, store, user.UUID).Permits, hash.String())
}

func TestSessionPermits_ExpiredPermitIsRemovedOnRead(t *testing.T) {
	ctx := context.Background()
	store, user, chain, permits := newChainUser(t)
	account := user.UUID.String()

	owner := newChainPasskey(t, []byte("owner"))
	first := chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner})
	require.NoError(t, chain.Append(ctx, account, first, [][]byte{owner.record}))

	// AddPermit refuses an expired permit, so store one directly.
	expired := sessionPermit(t, owner, time.Now().Add(-time.Hour))
	s := &sessionPermitsStorage{userStore: store.Users()}
	require.NoError(t, s.Store(ctx, account, sessionPermitHash(t, expired).String(), 0, expired))
	live := sessionPermit(t, owner, time.Now().Add(time.Hour))
	require.NoError(t, permits.AddPermit(ctx, account, live))
	require.Len(t, storedUser(t, store, user.UUID).Permits, 2)

	all, err := permits.AllValidPermits(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{live}, all)

	u := storedUser(t, store, user.UUID)
	require.Len(t, u.Permits, 1)
	assert.Equal(t, live, u.Permits[sessionPermitHash(t, live).String()])
}

func TestSessionPermitsStorage_UnknownAccount(t *testing.T) {
	ctx := context.Background()
	s := &sessionPermitsStorage{userStore: memory.NewStore().Users()}
	unknown := domain.NewUserID().String()

	_, err := s.All(ctx, unknown)
	require.ErrorIs(t, err, storage.ErrNotFound)
	require.ErrorIs(t, s.Store(ctx, unknown, "hash", 0, []byte("permit")), storage.ErrNotFound)
	require.ErrorIs(t, s.Delete(ctx, unknown, "hash"), storage.ErrNotFound)
}
