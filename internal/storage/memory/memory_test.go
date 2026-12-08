package memory

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
)

func TestNewStore(t *testing.T) {
	store := NewStore()

	if store == nil {
		t.Fatal("NewStore() returned nil")
	}

	if store.users == nil {
		t.Error("NewStore() users store not initialized")
	}

	if store.credentials == nil {
		t.Error("NewStore() credentials store not initialized")
	}
}

func TestStore_Users(t *testing.T) {
	store := NewStore()
	userStore := store.Users()

	if userStore == nil {
		t.Fatal("Users() returned nil")
	}
}

func TestStore_Credentials(t *testing.T) {
	store := NewStore()
	credStore := store.Credentials()

	if credStore == nil {
		t.Fatal("Credentials() returned nil")
	}
}

func TestStore_Presentations(t *testing.T) {
	store := NewStore()
	presStore := store.Presentations()

	if presStore == nil {
		t.Fatal("Presentations() returned nil")
	}
}

func TestStore_Challenges(t *testing.T) {
	store := NewStore()
	chalStore := store.Challenges()

	if chalStore == nil {
		t.Fatal("Challenges() returned nil")
	}
}

func TestStore_Issuers(t *testing.T) {
	store := NewStore()
	issuerStore := store.Issuers()

	if issuerStore == nil {
		t.Fatal("Issuers() returned nil")
	}
}

func TestStore_Verifiers(t *testing.T) {
	store := NewStore()
	verifierStore := store.Verifiers()

	if verifierStore == nil {
		t.Fatal("Verifiers() returned nil")
	}
}

func TestStore_Close(t *testing.T) {
	store := NewStore()
	err := store.Close()
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}
}

func TestStore_Ping(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	err := store.Ping(ctx)
	if err != nil {
		t.Errorf("Ping() error = %v", err)
	}
}

// User Store Tests

func TestUserStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "testuser"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:test",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Verify user was stored
	retrieved, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.UUID.String() != user.UUID.String() {
		t.Error("Retrieved user UUID doesn't match")
	}
}

func TestUserStore_Create_DuplicateID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "testuser"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:test",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("First Create() error = %v", err)
	}

	// Try to create user with same ID
	username2 := "testuser2"
	user2 := &domain.User{
		UUID:     user.UUID, // Same UUID
		Username: &username2,
		DID:      "did:key:test2",
	}

	err = users.Create(ctx, user2)
	if err != storage.ErrAlreadyExists {
		t.Errorf("Create() with duplicate UUID should return ErrAlreadyExists, got %v", err)
	}
}

func TestUserStore_GetByID_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	_, err := users.GetByID(ctx, domain.UserIDFromString("nonexistent"))
	if err != storage.ErrNotFound {
		t.Errorf("GetByID() for nonexistent user should return ErrNotFound, got %v", err)
	}
}

func TestUserStore_GetByUsername(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "findme"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:test",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := users.GetByUsername(ctx, username)
	if err != nil {
		t.Fatalf("GetByUsername() error = %v", err)
	}

	if *retrieved.Username != username {
		t.Errorf("Retrieved username = %q, want %q", *retrieved.Username, username)
	}
}

func TestUserStore_GetByUsername_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	_, err := users.GetByUsername(ctx, "nonexistent")
	if err != storage.ErrNotFound {
		t.Errorf("GetByUsername() for nonexistent user should return ErrNotFound, got %v", err)
	}
}

func TestUserStore_GetByDID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "testuser"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:findme",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := users.GetByDID(ctx, "did:key:findme")
	if err != nil {
		t.Fatalf("GetByDID() error = %v", err)
	}

	if retrieved.DID != "did:key:findme" {
		t.Errorf("Retrieved DID = %q, want %q", retrieved.DID, "did:key:findme")
	}
}

func TestUserStore_Update(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "updateme"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:original",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Update user
	_, err = users.Modify(ctx, user.UUID, func(u *domain.User) error {
		u.DID = "did:key:updated"
		return nil
	})
	if err != nil {
		t.Fatalf("Modify() error = %v", err)
	}

	// Verify update
	retrieved, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.DID != "did:key:updated" {
		t.Errorf("DID not updated, got %q", retrieved.DID)
	}
}

func TestUserStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "deleteme"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:test",
	}

	err := users.Create(ctx, user)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = users.Delete(ctx, user.UUID)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	// Verify deletion
	_, err = users.GetByID(ctx, user.UUID)
	if err != storage.ErrNotFound {
		t.Error("User should be deleted")
	}
}

func TestUserStore_Delete_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	err := users.Delete(ctx, domain.NewUserID())
	if err != storage.ErrNotFound {
		t.Errorf("Delete() for nonexistent user should return ErrNotFound, got %v", err)
	}
}

func TestUserStore_Modify(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	username := "testuser"
	user := &domain.User{
		UUID:     domain.NewUserID(),
		Username: &username,
		DID:      "did:key:test",
	}

	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	newData := []byte("new private data")
	stored, err := users.Modify(ctx, user.UUID, func(u *domain.User) error {
		u.UpdatePrivateData(newData)
		return nil
	})
	if err != nil {
		t.Fatalf("Modify() error = %v", err)
	}
	if string(stored.PrivateData) != string(newData) {
		t.Errorf("Modify() returned private data %q, want %q", stored.PrivateData, newData)
	}
	if stored.Version != 1 {
		t.Errorf("Modify() version = %d, want 1", stored.Version)
	}

	got, _ := users.GetByID(ctx, user.UUID)
	if string(got.PrivateData) != string(newData) {
		t.Errorf("GetByID() private data %q, want %q", got.PrivateData, newData)
	}
}

func TestUserStore_Modify_AbortOnError(t *testing.T) {
	ctx := t.Context()
	users := NewStore().Users()

	user := &domain.User{UUID: domain.NewUserID(), DID: "did:key:abort", PrivateData: []byte("keep")}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	sentinel := errors.New("abort")
	_, err := users.Modify(ctx, user.UUID, func(u *domain.User) error {
		u.PrivateData = []byte("changed")
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Modify() error = %v, want sentinel", err)
	}

	got, _ := users.GetByID(ctx, user.UUID)
	if string(got.PrivateData) != "keep" {
		t.Errorf("aborted Modify() must not write; private data = %q", got.PrivateData)
	}
}

func TestUserStore_Modify_NotFound(t *testing.T) {
	_, err := NewStore().Users().Modify(t.Context(), domain.NewUserID(), func(*domain.User) error { return nil })
	if !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Modify() error = %v, want ErrNotFound", err)
	}
}

// A Modify callback may attach caller-owned memory to the user (for example
// UpdatePrivateData keeps the slice it is given). Mutating that memory after
// Modify returns must not change what the store holds.
func TestUserStore_Modify_DoesNotAliasCallerMemory(t *testing.T) {
	ctx := t.Context()
	users := NewStore().Users()

	user := &domain.User{UUID: domain.NewUserID(), DID: "did:key:alias"}
	require.NoError(t, users.Create(ctx, user))

	data := []byte("private")
	nick := "nick"
	stored, err := users.Modify(ctx, user.UUID, func(u *domain.User) error {
		u.UpdatePrivateData(data)
		u.WebauthnCredentials = append(u.WebauthnCredentials, domain.WebauthnCredential{ID: "c", Nickname: &nick})
		return nil
	})
	require.NoError(t, err)

	data[0] = 'X'
	nick = "changed"

	got, err := users.GetByID(ctx, user.UUID)
	require.NoError(t, err)
	assert.Equal(t, "private", string(got.PrivateData))
	assert.Equal(t, domain.ComputePrivateDataETag([]byte("private")), got.PrivateDataETag)
	assert.Equal(t, "nick", *got.WebauthnCredentials[0].Nickname)

	// The returned snapshot is private to the caller too.
	stored.PrivateData[0] = 'Y'
	got, _ = users.GetByID(ctx, user.UUID)
	assert.Equal(t, "private", string(got.PrivateData))
}

// UpdateCredentialAuthenticator is a user write: it must bump the version so
// version-conditional writers (Modify on Mongo) can detect it.
func TestUserStore_UpdateCredentialAuthenticator_BumpsVersion(t *testing.T) {
	ctx := t.Context()
	users := NewStore().Users()

	user := &domain.User{UUID: domain.NewUserID(), WebauthnCredentials: []domain.WebauthnCredential{{ID: "c1"}}}
	require.NoError(t, users.Create(ctx, user))
	before, _ := users.GetByID(ctx, user.UUID)

	_, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "c1", 5, true)
	require.NoError(t, err)

	after, _ := users.GetByID(ctx, user.UUID)
	assert.Greater(t, after.Version, before.Version)
}

func TestUserStore_GetByID_ReturnsCopy(t *testing.T) {
	ctx := t.Context()
	users := NewStore().Users()

	user := &domain.User{
		UUID:                domain.NewUserID(),
		DID:                 "did:key:copy",
		PrivateData:         []byte("orig"),
		WebauthnCredentials: []domain.WebauthnCredential{{ID: "c1"}},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Mutating the caller's object after Create must not affect the store.
	user.PrivateData[0] = 'X'

	got, _ := users.GetByID(ctx, user.UUID)
	got.PrivateData = []byte("mutated")
	got.WebauthnCredentials[0].ID = "mutated"

	again, _ := users.GetByID(ctx, user.UUID)
	if string(again.PrivateData) != "orig" {
		t.Errorf("store private data leaked mutation: %q", again.PrivateData)
	}
	if again.WebauthnCredentials[0].ID != "c1" {
		t.Errorf("store credentials leaked mutation: %q", again.WebauthnCredentials[0].ID)
	}
}

// TestUserStore_UpdateCredentialAuthenticator_SetsFields covers the basic
// happy path: SignCount is a plain overwrite, CloneWarning=true is set.
func TestUserStore_UpdateCredentialAuthenticator_SetsFields(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	user := &domain.User{
		UUID: domain.NewUserID(),
		WebauthnCredentials: []domain.WebauthnCredential{
			{ID: "cred-1", Authenticator: domain.Authenticator{SignCount: 1}},
		},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	transitioned, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 5, true)
	if err != nil {
		t.Fatalf("UpdateCredentialAuthenticator() error = %v", err)
	}
	if !transitioned {
		t.Error("transitioned should be true: this call moved CloneWarning from false to true")
	}

	got, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if got.WebauthnCredentials[0].Authenticator.SignCount != 5 {
		t.Errorf("SignCount = %d, want 5", got.WebauthnCredentials[0].Authenticator.SignCount)
	}
	if !got.WebauthnCredentials[0].Authenticator.CloneWarning {
		t.Error("CloneWarning should be true")
	}
}

// TestUserStore_UpdateCredentialAuthenticator_CloneWarningIsORonly covers
// the exact property PR #388's review demanded: this method must never
// write CloneWarning=false over an existing true, no matter what value a
// later call passes.
func TestUserStore_UpdateCredentialAuthenticator_CloneWarningIsORonly(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	user := &domain.User{
		UUID: domain.NewUserID(),
		WebauthnCredentials: []domain.WebauthnCredential{
			{ID: "cred-1"},
		},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// First call latches CloneWarning=true.
	transitioned, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 3, true)
	if err != nil {
		t.Fatalf("UpdateCredentialAuthenticator() error = %v", err)
	}
	if !transitioned {
		t.Error("first call should report transitioned=true")
	}

	// A later call with cloneWarning=false (a clean, non-regressing login)
	// must NOT clear it, and must not itself report a transition.
	transitioned, err = users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 10, false)
	if err != nil {
		t.Fatalf("UpdateCredentialAuthenticator() error = %v", err)
	}
	if transitioned {
		t.Error("a call with cloneWarning=false must never report transitioned=true")
	}

	got, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if !got.WebauthnCredentials[0].Authenticator.CloneWarning {
		t.Error("CloneWarning must stay true — a call with cloneWarning=false must never clear it")
	}
	if got.WebauthnCredentials[0].Authenticator.SignCount != 10 {
		t.Errorf("SignCount = %d, want 10 (SignCount itself is a plain overwrite)", got.WebauthnCredentials[0].Authenticator.SignCount)
	}
}

// TestUserStore_UpdateCredentialAuthenticator_SignCountMonotonic covers a
// review finding on PR #388: SignCount must never decrease, since two
// concurrent logins can persist out of order (a higher counter landing
// before a lower one from an earlier, slower request). An unconditional
// overwrite would let the later, lower write regress the stored baseline.
func TestUserStore_UpdateCredentialAuthenticator_SignCountMonotonic(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	user := &domain.User{
		UUID: domain.NewUserID(),
		WebauthnCredentials: []domain.WebauthnCredential{
			{ID: "cred-1"},
		},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 20, false); err != nil {
		t.Fatalf("UpdateCredentialAuthenticator() error = %v", err)
	}
	// A lower counter arriving after must not decrease the stored baseline.
	if _, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 10, false); err != nil {
		t.Fatalf("UpdateCredentialAuthenticator() error = %v", err)
	}

	got, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if got.WebauthnCredentials[0].Authenticator.SignCount != 20 {
		t.Errorf("SignCount = %d, want 20 (a lower value must never decrease the stored counter)", got.WebauthnCredentials[0].Authenticator.SignCount)
	}
}

func TestUserStore_UpdateCredentialAuthenticator_UserNotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	_, err := users.UpdateCredentialAuthenticator(ctx, domain.UserIDFromString("nonexistent"), "cred-1", 1, true)
	if err != storage.ErrNotFound {
		t.Errorf("expected ErrNotFound for a nonexistent user, got %v", err)
	}
}

// TestUserStore_UpdateCredentialAuthenticator_CredentialNotFound covers the
// documented silent no-op case: the user exists, but no credential with the
// given ID does. This matches MongoDB's arrayFilter semantics, which can't
// distinguish "matched the document but zero array elements" from "document
// not found" (see the interface doc comment) — must succeed with no error
// and transitioned=false, not ErrNotFound.
func TestUserStore_UpdateCredentialAuthenticator_CredentialNotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	user := &domain.User{
		UUID: domain.NewUserID(),
		WebauthnCredentials: []domain.WebauthnCredential{
			{ID: "some-other-cred"},
		},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	transitioned, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "nonexistent-cred", 1, true)
	if err != nil {
		t.Errorf("expected no error for an existing user with a nonexistent credential ID, got %v", err)
	}
	if transitioned {
		t.Error("transitioned should be false when the credential ID doesn't exist")
	}
}

// TestUserStore_UpdateCredentialAuthenticator_TransitionedOnlyOnce covers
// the review finding that a caller-side "was this already latched" check
// (computed from a separately-read snapshot) can let concurrent callers
// duplicate a one-time side effect: many goroutines race to call
// UpdateCredentialAuthenticator(cloneWarning=true) on the same credential,
// and exactly one of them must see transitioned=true.
func TestUserStore_UpdateCredentialAuthenticator_TransitionedOnlyOnce(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	user := &domain.User{
		UUID: domain.NewUserID(),
		WebauthnCredentials: []domain.WebauthnCredential{
			{ID: "cred-1"},
		},
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	const attempts = 32
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			transitioned, err := users.UpdateCredentialAuthenticator(ctx, user.UUID, "cred-1", 1, true)
			if err == nil && transitioned {
				successes.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Errorf("expected exactly 1 of %d concurrent calls to report transitioned=true, got %d", attempts, got)
	}
}

// Credential Store Tests

func TestCredentialStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()

	cred := &domain.VerifiableCredential{
		HolderDID:            "did:key:holder",
		CredentialIdentifier: "urn:credential:123",
		Credential:           "eyJhbGciOi...",
		Format:               domain.FormatJWTVC,
	}

	err := credentials.Create(ctx, cred)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if cred.ID == 0 {
		t.Error("Create() should assign an ID")
	}
}

func TestCredentialStore_GetByIdentifier(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()

	holderDID := "did:key:holder"
	credIdentifier := "urn:credential:findme"
	tenantID := domain.DefaultTenantID

	cred := &domain.VerifiableCredential{
		TenantID:             tenantID,
		HolderDID:            holderDID,
		CredentialIdentifier: credIdentifier,
		Credential:           "eyJhbGciOi...",
		Format:               domain.FormatJWTVC,
	}

	err := credentials.Create(ctx, cred)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := credentials.GetByIdentifier(ctx, tenantID, holderDID, credIdentifier)
	if err != nil {
		t.Fatalf("GetByIdentifier() error = %v", err)
	}

	if retrieved.CredentialIdentifier != credIdentifier {
		t.Errorf("Retrieved credential identifier = %q, want %q", retrieved.CredentialIdentifier, credIdentifier)
	}
}

func TestCredentialStore_GetByIdentifier_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()

	_, err := credentials.GetByIdentifier(ctx, domain.DefaultTenantID, "did:key:holder", "nonexistent")
	if err != storage.ErrNotFound {
		t.Errorf("GetByIdentifier() for nonexistent credential should return ErrNotFound, got %v", err)
	}
}

func TestCredentialStore_GetAllByHolder(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()

	holderDID := "did:key:holder"
	tenantID := domain.DefaultTenantID

	// Create multiple credentials
	for i := 0; i < 3; i++ {
		cred := &domain.VerifiableCredential{
			TenantID:             tenantID,
			HolderDID:            holderDID,
			CredentialIdentifier: "urn:credential:" + string(rune('a'+i)),
			Credential:           "eyJhbGciOi...",
			Format:               domain.FormatJWTVC,
		}
		err := credentials.Create(ctx, cred)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	// Create credential for different holder
	otherCred := &domain.VerifiableCredential{
		TenantID:             tenantID,
		HolderDID:            "did:key:other",
		CredentialIdentifier: "urn:credential:other",
		Credential:           "eyJhbGciOi...",
		Format:               domain.FormatJWTVC,
	}
	err := credentials.Create(ctx, otherCred)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	creds, err := credentials.GetAllByHolder(ctx, tenantID, holderDID)
	if err != nil {
		t.Fatalf("GetAllByHolder() error = %v", err)
	}

	if len(creds) != 3 {
		t.Errorf("GetAllByHolder() returned %d credentials, want 3", len(creds))
	}

	for _, cred := range creds {
		if cred.HolderDID != holderDID {
			t.Errorf("Credential HolderDID = %q, want %q", cred.HolderDID, holderDID)
		}
	}
}

func TestCredentialStore_Update(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()
	tenantID := domain.DefaultTenantID

	cred := &domain.VerifiableCredential{
		TenantID:             tenantID,
		HolderDID:            "did:key:holder",
		CredentialIdentifier: "urn:credential:update",
		Credential:           "original",
		Format:               domain.FormatJWTVC,
		SigCount:             0,
	}

	err := credentials.Create(ctx, cred)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	cred.SigCount = 5
	cred.Credential = "updated"

	err = credentials.Update(ctx, cred)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	retrieved, err := credentials.GetByID(ctx, tenantID, cred.ID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.SigCount != 5 {
		t.Errorf("SigCount not updated, got %d", retrieved.SigCount)
	}
}

func TestCredentialStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	credentials := store.Credentials()
	tenantID := domain.DefaultTenantID

	holderDID := "did:key:holder"
	credIdentifier := "urn:credential:delete"

	cred := &domain.VerifiableCredential{
		TenantID:             tenantID,
		HolderDID:            holderDID,
		CredentialIdentifier: credIdentifier,
		Credential:           "eyJhbGciOi...",
		Format:               domain.FormatJWTVC,
	}

	err := credentials.Create(ctx, cred)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = credentials.Delete(ctx, tenantID, holderDID, credIdentifier)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	_, err = credentials.GetByIdentifier(ctx, tenantID, holderDID, credIdentifier)
	if err != storage.ErrNotFound {
		t.Error("Credential should be deleted")
	}
}

// Presentation Store Tests

func TestPresentationStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	presentations := store.Presentations()

	pres := &domain.VerifiablePresentation{
		HolderDID:                               "did:key:holder",
		PresentationIdentifier:                  "urn:presentation:123",
		Presentation:                            "eyJhbGciOi...",
		IncludedVerifiableCredentialIdentifiers: []string{"urn:credential:1"},
	}

	err := presentations.Create(ctx, pres)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if pres.ID == 0 {
		t.Error("Create() should assign an ID")
	}
}

func TestPresentationStore_GetByIdentifier(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	presentations := store.Presentations()
	tenantID := domain.DefaultTenantID

	holderDID := "did:key:holder"
	presIdentifier := "urn:presentation:find"

	pres := &domain.VerifiablePresentation{
		TenantID:                                tenantID,
		HolderDID:                               holderDID,
		PresentationIdentifier:                  presIdentifier,
		Presentation:                            "eyJhbGciOi...",
		IncludedVerifiableCredentialIdentifiers: []string{"urn:credential:1"},
	}

	err := presentations.Create(ctx, pres)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := presentations.GetByIdentifier(ctx, tenantID, holderDID, presIdentifier)
	if err != nil {
		t.Fatalf("GetByIdentifier() error = %v", err)
	}

	if retrieved.PresentationIdentifier != presIdentifier {
		t.Errorf("Retrieved presentation identifier = %q, want %q", retrieved.PresentationIdentifier, presIdentifier)
	}
}

func TestPresentationStore_GetAllByHolder(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	presentations := store.Presentations()
	tenantID := domain.DefaultTenantID

	holderDID := "did:key:holder"

	for i := 0; i < 2; i++ {
		pres := &domain.VerifiablePresentation{
			TenantID:               tenantID,
			HolderDID:              holderDID,
			PresentationIdentifier: "urn:presentation:" + string(rune('a'+i)),
			Presentation:           "eyJhbGciOi...",
		}
		err := presentations.Create(ctx, pres)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	presList, err := presentations.GetAllByHolder(ctx, tenantID, holderDID)
	if err != nil {
		t.Fatalf("GetAllByHolder() error = %v", err)
	}

	if len(presList) != 2 {
		t.Errorf("GetAllByHolder() returned %d presentations, want 2", len(presList))
	}
}

func TestPresentationStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	presentations := store.Presentations()
	tenantID := domain.DefaultTenantID

	holderDID := "did:key:holder"
	presIdentifier := "urn:presentation:delete"

	pres := &domain.VerifiablePresentation{
		TenantID:               tenantID,
		HolderDID:              holderDID,
		PresentationIdentifier: presIdentifier,
		Presentation:           "eyJhbGciOi...",
	}

	err := presentations.Create(ctx, pres)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = presentations.Delete(ctx, tenantID, holderDID, presIdentifier)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	_, err = presentations.GetByIdentifier(ctx, tenantID, holderDID, presIdentifier)
	if err != storage.ErrNotFound {
		t.Error("Presentation should be deleted")
	}
}

func TestPresentationStore_DeleteByCredentialID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	presentations := store.Presentations()
	tenantID := domain.DefaultTenantID

	holderDID := "did:key:holder"
	credID := "urn:credential:linked"

	pres := &domain.VerifiablePresentation{
		TenantID:                                tenantID,
		HolderDID:                               holderDID,
		PresentationIdentifier:                  "urn:presentation:linked",
		Presentation:                            "eyJhbGciOi...",
		IncludedVerifiableCredentialIdentifiers: []string{credID, "urn:credential:other"},
	}

	err := presentations.Create(ctx, pres)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = presentations.DeleteByCredentialID(ctx, tenantID, holderDID, credID)
	if err != nil {
		t.Fatalf("DeleteByCredentialID() error = %v", err)
	}
}

// Challenge Store Tests

func TestChallengeStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "challenge-123",
		UserID:    "user-456",
		Challenge: "random-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}

	err := challenges.Create(ctx, challenge)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := challenges.GetByID(ctx, "challenge-123")
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.Challenge != "random-challenge" {
		t.Errorf("Challenge = %q, want %q", retrieved.Challenge, "random-challenge")
	}
}

func TestChallengeStore_GetByID_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	_, err := challenges.GetByID(ctx, "nonexistent")
	if err != storage.ErrNotFound {
		t.Errorf("GetByID() for nonexistent challenge should return ErrNotFound, got %v", err)
	}
}

func TestChallengeStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "challenge-delete",
		UserID:    "user-456",
		Challenge: "random-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}

	err := challenges.Create(ctx, challenge)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = challenges.Delete(ctx, "challenge-delete")
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	_, err = challenges.GetByID(ctx, "challenge-delete")
	if err != storage.ErrNotFound {
		t.Error("Challenge should be deleted")
	}
}

// TestChallengeStore_ConsumeByID verifies the atomic find-and-delete
// primitive introduced to fix issue #379 (non-atomic challenge consumption):
// a successful ConsumeByID returns the challenge and removes it.
func TestChallengeStore_ConsumeByID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "challenge-consume",
		UserID:    "user-456",
		Challenge: "random-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}

	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	consumed, err := challenges.ConsumeByID(ctx, "challenge-consume")
	if err != nil {
		t.Fatalf("ConsumeByID() error = %v", err)
	}
	if consumed.Challenge != "random-challenge" {
		t.Errorf("Challenge = %q, want %q", consumed.Challenge, "random-challenge")
	}

	// The challenge must be gone after a single consume.
	if _, err := challenges.GetByID(ctx, "challenge-consume"); err != storage.ErrNotFound {
		t.Error("challenge should have been deleted by ConsumeByID")
	}
}

func TestChallengeStore_ConsumeByID_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	_, err := challenges.ConsumeByID(ctx, "nonexistent")
	if err != storage.ErrNotFound {
		t.Errorf("ConsumeByID() for nonexistent challenge should return ErrNotFound, got %v", err)
	}
}

// TestChallengeStore_ConsumeByIDForUser covers the atomic ownership-scoped
// consume added for issue #379's FinishAddCredential fix: a matching userID
// succeeds and removes the challenge; a mismatched userID gets ErrNotFound
// and leaves the real owner's challenge untouched.
func TestChallengeStore_ConsumeByIDForUser(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "add-cred-challenge",
		UserID:    "user-owner",
		Challenge: "random-challenge",
		Action:    "add_credential",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Mismatched userID: must fail, and must NOT consume the challenge.
	if _, err := challenges.ConsumeByIDForUser(ctx, "add-cred-challenge", "user-attacker"); err != storage.ErrNotFound {
		t.Errorf("ConsumeByIDForUser() with wrong userID should return ErrNotFound, got %v", err)
	}
	if _, err := challenges.GetByID(ctx, "add-cred-challenge"); err != nil {
		t.Errorf("challenge should survive a mismatched-owner attempt, GetByID() error = %v", err)
	}

	// Matching userID: must succeed and consume it.
	consumed, err := challenges.ConsumeByIDForUser(ctx, "add-cred-challenge", "user-owner")
	if err != nil {
		t.Fatalf("ConsumeByIDForUser() error = %v", err)
	}
	if consumed.UserID != "user-owner" {
		t.Errorf("consumed.UserID = %q, want user-owner", consumed.UserID)
	}
	if _, err := challenges.GetByID(ctx, "add-cred-challenge"); err != storage.ErrNotFound {
		t.Error("challenge should be consumed after a matching-owner ConsumeByIDForUser")
	}
}

func TestChallengeStore_ConsumeByIDForUser_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	_, err := challenges.ConsumeByIDForUser(ctx, "nonexistent", "user-owner")
	if err != storage.ErrNotFound {
		t.Errorf("ConsumeByIDForUser() for nonexistent challenge should return ErrNotFound, got %v", err)
	}
}

// TestChallengeStore_ConsumeByIDForTenant covers the atomic tenant-scoped
// consume added when this branch was rebased onto main's #386 (tenant
// mismatch must be checked as part of the same atomic consume, not after):
// a matching tenant succeeds; a mismatched tenant gets ErrNotFound and
// leaves the challenge untouched; an empty expectedTenantID behaves like
// plain ConsumeByID (no constraint).
func TestChallengeStore_ConsumeByIDForTenant(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "register-challenge",
		UserID:    "user-1",
		TenantID:  "tenant-a",
		Challenge: "random-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Mismatched tenant: must fail, and must NOT consume the challenge.
	if _, err := challenges.ConsumeByIDForTenant(ctx, "register-challenge", "tenant-b"); err != storage.ErrNotFound {
		t.Errorf("ConsumeByIDForTenant() with wrong tenant should return ErrNotFound, got %v", err)
	}
	if _, err := challenges.GetByID(ctx, "register-challenge"); err != nil {
		t.Errorf("challenge should survive a mismatched-tenant attempt, GetByID() error = %v", err)
	}

	// Matching tenant: must succeed and consume it.
	consumed, err := challenges.ConsumeByIDForTenant(ctx, "register-challenge", "tenant-a")
	if err != nil {
		t.Fatalf("ConsumeByIDForTenant() error = %v", err)
	}
	if consumed.TenantID != "tenant-a" {
		t.Errorf("consumed.TenantID = %q, want tenant-a", consumed.TenantID)
	}
	if _, err := challenges.GetByID(ctx, "register-challenge"); err != storage.ErrNotFound {
		t.Error("challenge should be consumed after a matching-tenant ConsumeByIDForTenant")
	}
}

func TestChallengeStore_ConsumeByIDForTenant_EmptyExpectedTenantIDIsNoConstraint(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	challenge := &domain.WebauthnChallenge{
		ID:        "global-challenge",
		UserID:    "user-1",
		TenantID:  "tenant-a",
		Challenge: "random-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Empty expectedTenantID: no constraint, must succeed regardless of the
	// challenge's actual tenant.
	if _, err := challenges.ConsumeByIDForTenant(ctx, "global-challenge", ""); err != nil {
		t.Errorf("ConsumeByIDForTenant() with empty expectedTenantID should succeed, got %v", err)
	}
}

func TestChallengeStore_ConsumeByIDForTenant_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	_, err := challenges.ConsumeByIDForTenant(ctx, "nonexistent", "tenant-a")
	if err != storage.ErrNotFound {
		t.Errorf("ConsumeByIDForTenant() for nonexistent challenge should return ErrNotFound, got %v", err)
	}
}

// TestChallengeStore_ConsumeByID_ConcurrentSingleWinner reproduces the W-2 /
// issue #379 race directly against the storage layer: many goroutines race
// to consume the exact same challenge ID concurrently. With the old
// GetByID-then-Delete pattern every one of them could observe the challenge
// before any deletion landed; ConsumeByID's single atomic operation must
// ensure exactly one of them gets a non-nil challenge back.
func TestChallengeStore_ConsumeByID_ConcurrentSingleWinner(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	const id = "race-challenge"
	challenge := &domain.WebauthnChallenge{
		ID:        id,
		UserID:    "user-race",
		Challenge: "random-challenge",
		Action:    "login",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	const attempts = 32
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if c, err := challenges.ConsumeByID(ctx, id); err == nil && c != nil {
				successes.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Errorf("expected exactly 1 of %d concurrent ConsumeByID calls to succeed, got %d", attempts, got)
	}

	// The challenge must not be consumable again afterwards.
	if _, err := challenges.ConsumeByID(ctx, id); err != storage.ErrNotFound {
		t.Errorf("challenge should already be consumed, ConsumeByID() error = %v", err)
	}
}

func TestChallengeStore_DeleteExpired(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	// Create expired challenge
	expired := &domain.WebauthnChallenge{
		ID:        "expired",
		UserID:    "user-1",
		Challenge: "expired-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(-5 * time.Minute), // Already expired
	}

	// Create valid challenge
	valid := &domain.WebauthnChallenge{
		ID:        "valid",
		UserID:    "user-2",
		Challenge: "valid-challenge",
		Action:    "register",
		ExpiresAt: time.Now().Add(5 * time.Minute), // Not expired
	}

	err := challenges.Create(ctx, expired)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = challenges.Create(ctx, valid)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = challenges.DeleteExpired(ctx)
	if err != nil {
		t.Fatalf("DeleteExpired() error = %v", err)
	}

	// Expired should be gone
	_, err = challenges.GetByID(ctx, "expired")
	if err != storage.ErrNotFound {
		t.Error("Expired challenge should be deleted")
	}

	// Valid should still exist
	_, err = challenges.GetByID(ctx, "valid")
	if err != nil {
		t.Error("Valid challenge should still exist")
	}
}

// Issuer Store Tests

func TestIssuerStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()

	issuer := &domain.CredentialIssuer{
		CredentialIssuerIdentifier: "https://issuer.example.com",
		ClientID:                   "client123",
		Visible:                    true,
	}

	err := issuers.Create(ctx, issuer)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if issuer.ID == 0 {
		t.Error("Create() should assign an ID")
	}
}

func TestIssuerStore_GetByIdentifier(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenantID := domain.DefaultTenantID

	issuer := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: "https://issuer.example.com",
		ClientID:                   "client123",
		Visible:                    true,
	}

	err := issuers.Create(ctx, issuer)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := issuers.GetByIdentifier(ctx, tenantID, "https://issuer.example.com")
	if err != nil {
		t.Fatalf("GetByIdentifier() error = %v", err)
	}

	if retrieved.CredentialIssuerIdentifier != "https://issuer.example.com" {
		t.Errorf("Issuer identifier = %q, want %q", retrieved.CredentialIssuerIdentifier, "https://issuer.example.com")
	}
}

func TestIssuerStore_GetAll(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenantID := domain.DefaultTenantID

	for i := 0; i < 3; i++ {
		issuer := &domain.CredentialIssuer{
			TenantID:                   tenantID,
			CredentialIssuerIdentifier: "https://issuer" + string(rune('0'+i)) + ".example.com",
			ClientID:                   "client" + string(rune('0'+i)),
			Visible:                    true,
		}
		err := issuers.Create(ctx, issuer)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	issuerList, err := issuers.GetAll(ctx, tenantID)
	if err != nil {
		t.Fatalf("GetAll() error = %v", err)
	}

	if len(issuerList) != 3 {
		t.Errorf("GetAll() returned %d issuers, want 3", len(issuerList))
	}
}

func TestIssuerStore_Update(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenantID := domain.DefaultTenantID

	issuer := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: "https://issuer.example.com",
		ClientID:                   "original",
		Visible:                    false,
	}

	err := issuers.Create(ctx, issuer)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	issuer.ClientID = "updated"
	issuer.Visible = true
	err = issuers.Update(ctx, issuer)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	retrieved, err := issuers.GetByID(ctx, tenantID, issuer.ID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.ClientID != "updated" {
		t.Errorf("ClientID not updated, got %q", retrieved.ClientID)
	}
}

func TestIssuerStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenantID := domain.DefaultTenantID

	issuer := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: "https://issuer.example.com",
		ClientID:                   "client123",
		Visible:                    true,
	}

	err := issuers.Create(ctx, issuer)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	err = issuers.Delete(ctx, tenantID, issuer.ID)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	_, err = issuers.GetByID(ctx, tenantID, issuer.ID)
	if err != storage.ErrNotFound {
		t.Error("Issuer should be deleted")
	}
}

// Verifier Store Tests

func TestVerifierStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()

	verifier := &domain.Verifier{
		Name: "Test Verifier",
		URL:  "https://verifier.example.com",
	}

	err := verifiers.Create(ctx, verifier)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if verifier.ID == 0 {
		t.Error("Create() should assign an ID")
	}
}

func TestVerifierStore_GetByID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	verifier := &domain.Verifier{
		TenantID: tenantID,
		Name:     "Test Verifier",
		URL:      "https://verifier.example.com",
	}

	err := verifiers.Create(ctx, verifier)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	retrieved, err := verifiers.GetByID(ctx, tenantID, verifier.ID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}

	if retrieved.Name != "Test Verifier" {
		t.Errorf("Verifier name = %q, want %q", retrieved.Name, "Test Verifier")
	}
}

func TestVerifierStore_GetAll(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	for i := 0; i < 2; i++ {
		verifier := &domain.Verifier{
			TenantID: tenantID,
			Name:     "Verifier " + string(rune('A'+i)),
			URL:      "https://verifier" + string(rune('0'+i)) + ".example.com",
		}
		err := verifiers.Create(ctx, verifier)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	verifierList, err := verifiers.GetAll(ctx, tenantID)
	if err != nil {
		t.Fatalf("GetAll() error = %v", err)
	}

	if len(verifierList) != 2 {
		t.Errorf("GetAll() returned %d verifiers, want 2", len(verifierList))
	}
}

func TestVerifierStore_Update(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	// Create a verifier first
	verifier := &domain.Verifier{
		TenantID: tenantID,
		Name:     "Original Name",
		URL:      "https://original.example.com",
	}
	err := verifiers.Create(ctx, verifier)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Update the verifier
	verifier.Name = "Updated Name"
	verifier.URL = "https://updated.example.com"
	err = verifiers.Update(ctx, verifier)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	// Verify update
	updated, err := verifiers.GetByID(ctx, tenantID, verifier.ID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if updated.Name != "Updated Name" {
		t.Errorf("Update() name = %q, want %q", updated.Name, "Updated Name")
	}
}

func TestVerifierStore_Update_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	verifier := &domain.Verifier{
		ID:       99999,
		TenantID: tenantID,
		Name:     "Non-existent",
		URL:      "https://nonexistent.example.com",
	}

	err := verifiers.Update(ctx, verifier)
	if err == nil {
		t.Error("Update() for non-existent verifier should return error")
	}
	if err != storage.ErrNotFound {
		t.Errorf("Update() error = %v, want ErrNotFound", err)
	}
}

func TestVerifierStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	// Create a verifier first
	verifier := &domain.Verifier{
		TenantID: tenantID,
		Name:     "To Delete",
		URL:      "https://delete.example.com",
	}
	err := verifiers.Create(ctx, verifier)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Delete the verifier
	err = verifiers.Delete(ctx, tenantID, verifier.ID)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	// Verify deletion
	_, err = verifiers.GetByID(ctx, tenantID, verifier.ID)
	if err == nil {
		t.Error("GetByID() after delete should return error")
	}
}

func TestVerifierStore_Delete_NotFound(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	err := verifiers.Delete(ctx, tenantID, 99999)
	if err == nil {
		t.Error("Delete() for non-existent verifier should return error")
	}
	if err != storage.ErrNotFound {
		t.Errorf("Delete() error = %v, want ErrNotFound", err)
	}
}

// Multi-tenant Uniqueness Tests

func TestIssuerStore_UniqueConstraint_SameTenant(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenantID := domain.DefaultTenantID

	identifier := "https://issuer-duplicate.example.com"

	// Create first issuer
	issuer1 := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: identifier,
		ClientID:                   "client1",
		Visible:                    true,
	}
	err := issuers.Create(ctx, issuer1)
	if err != nil {
		t.Fatalf("Create() first issuer error = %v", err)
	}

	// Attempt to create second issuer with same identifier in same tenant
	issuer2 := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: identifier,
		ClientID:                   "client2",
		Visible:                    true,
	}
	err = issuers.Create(ctx, issuer2)
	if err != storage.ErrAlreadyExists {
		t.Errorf("Create() duplicate issuer error = %v, want ErrAlreadyExists", err)
	}
}

func TestIssuerStore_UniqueConstraint_DifferentTenants(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	issuers := store.Issuers()
	tenants := store.Tenants()

	identifier := "https://issuer-cross-tenant.example.com"

	// Create two tenants
	tenant1 := &domain.Tenant{
		ID:          domain.TenantID("tenant-issuer-1"),
		Name:        "Tenant 1",
		DisplayName: "Tenant 1",
		Enabled:     true,
	}
	err := tenants.Create(ctx, tenant1)
	if err != nil {
		t.Fatalf("Create() tenant1 error = %v", err)
	}

	tenant2 := &domain.Tenant{
		ID:          domain.TenantID("tenant-issuer-2"),
		Name:        "Tenant 2",
		DisplayName: "Tenant 2",
		Enabled:     true,
	}
	err = tenants.Create(ctx, tenant2)
	if err != nil {
		t.Fatalf("Create() tenant2 error = %v", err)
	}

	// Create issuer in tenant 1
	issuer1 := &domain.CredentialIssuer{
		TenantID:                   tenant1.ID,
		CredentialIssuerIdentifier: identifier,
		ClientID:                   "client1",
		Visible:                    true,
	}
	err = issuers.Create(ctx, issuer1)
	if err != nil {
		t.Fatalf("Create() issuer in tenant1 error = %v", err)
	}

	// Create issuer with same identifier in tenant 2 - should succeed
	issuer2 := &domain.CredentialIssuer{
		TenantID:                   tenant2.ID,
		CredentialIssuerIdentifier: identifier,
		ClientID:                   "client2",
		Visible:                    true,
	}
	err = issuers.Create(ctx, issuer2)
	if err != nil {
		t.Errorf("Create() issuer with same identifier in different tenant should succeed, got error = %v", err)
	}
}

func TestVerifierStore_UniqueConstraint_SameTenant(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenantID := domain.DefaultTenantID

	url := "https://verifier-duplicate.example.com"

	// Create first verifier
	verifier1 := &domain.Verifier{
		TenantID: tenantID,
		Name:     "Verifier 1",
		URL:      url,
	}
	err := verifiers.Create(ctx, verifier1)
	if err != nil {
		t.Fatalf("Create() first verifier error = %v", err)
	}

	// Attempt to create second verifier with same URL in same tenant
	verifier2 := &domain.Verifier{
		TenantID: tenantID,
		Name:     "Verifier 2",
		URL:      url,
	}
	err = verifiers.Create(ctx, verifier2)
	if err != storage.ErrAlreadyExists {
		t.Errorf("Create() duplicate verifier error = %v, want ErrAlreadyExists", err)
	}
}

func TestVerifierStore_UniqueConstraint_DifferentTenants(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	verifiers := store.Verifiers()
	tenants := store.Tenants()

	url := "https://verifier-cross-tenant.example.com"

	// Create two tenants
	tenant1 := &domain.Tenant{
		ID:          domain.TenantID("tenant-verifier-1"),
		Name:        "Verifier Tenant 1",
		DisplayName: "Verifier Tenant 1",
		Enabled:     true,
	}
	err := tenants.Create(ctx, tenant1)
	if err != nil {
		t.Fatalf("Create() tenant1 error = %v", err)
	}

	tenant2 := &domain.Tenant{
		ID:          domain.TenantID("tenant-verifier-2"),
		Name:        "Verifier Tenant 2",
		DisplayName: "Verifier Tenant 2",
		Enabled:     true,
	}
	err = tenants.Create(ctx, tenant2)
	if err != nil {
		t.Fatalf("Create() tenant2 error = %v", err)
	}

	// Create verifier in tenant 1
	verifier1 := &domain.Verifier{
		TenantID: tenant1.ID,
		Name:     "Verifier 1",
		URL:      url,
	}
	err = verifiers.Create(ctx, verifier1)
	if err != nil {
		t.Fatalf("Create() verifier in tenant1 error = %v", err)
	}

	// Create verifier with same URL in tenant 2 - should succeed
	verifier2 := &domain.Verifier{
		TenantID: tenant2.ID,
		Name:     "Verifier 2",
		URL:      url,
	}
	err = verifiers.Create(ctx, verifier2)
	if err != nil {
		t.Errorf("Create() verifier with same URL in different tenant should succeed, got error = %v", err)
	}
}

// Concurrency Tests

func TestStore_ConcurrentUserCreation(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	users := store.Users()

	// Create users concurrently
	done := make(chan bool)
	numUsers := 100

	for i := 0; i < numUsers; i++ {
		go func(idx int) {
			username := "user" + string(rune('0'+idx%10)) + string(rune('0'+idx/10))
			user := &domain.User{
				UUID:     domain.NewUserID(),
				Username: &username,
				DID:      "did:key:" + username,
			}
			_ = users.Create(ctx, user)
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < numUsers; i++ {
		<-done
	}

	// Just verify no panics occurred - some creates may have failed due to duplicate usernames
}

// Test slices.Contains usage per ADR-005
func TestSlicesContains(t *testing.T) {
	formats := []domain.CredentialFormat{
		domain.FormatJWTVC,
		domain.FormatJWTVCJSON,
		domain.FormatLDPVC,
		domain.FormatSDJWTVC,
	}

	if !slices.Contains(formats, domain.FormatJWTVC) {
		t.Error("slices.Contains should find FormatJWTVC")
	}

	if slices.Contains(formats, domain.CredentialFormat("unknown")) {
		t.Error("slices.Contains should not find unknown format")
	}
}

// Tenant Store Tests

func TestStore_Tenants(t *testing.T) {
	store := NewStore()
	tenantStore := store.Tenants()

	if tenantStore == nil {
		t.Fatal("Tenants() returned nil")
	}
}

func TestStore_UserTenants(t *testing.T) {
	store := NewStore()
	userTenantStore := store.UserTenants()

	if userTenantStore == nil {
		t.Fatal("UserTenants() returned nil")
	}
}

func TestTenantStore_Create(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	tenant := &domain.Tenant{
		ID:          "test-tenant",
		Name:        "Test",
		DisplayName: "Test Tenant",
		Enabled:     true,
	}

	err := store.Tenants().Create(ctx, tenant)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Try creating duplicate
	err = store.Tenants().Create(ctx, tenant)
	if err != storage.ErrAlreadyExists {
		t.Errorf("Create() duplicate error = %v, want ErrAlreadyExists", err)
	}
}

func TestTenantStore_GetByID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	// Get default tenant
	tenant, err := store.Tenants().GetByID(ctx, domain.DefaultTenantID)
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if tenant.ID != domain.DefaultTenantID {
		t.Errorf("GetByID() tenant ID = %v, want %v", tenant.ID, domain.DefaultTenantID)
	}

	// Get non-existent tenant
	_, err = store.Tenants().GetByID(ctx, "non-existent")
	if err != storage.ErrNotFound {
		t.Errorf("GetByID() non-existent error = %v, want ErrNotFound", err)
	}
}

func TestTenantStore_GetAll(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	// Create additional tenant
	tenant := &domain.Tenant{
		ID:      "tenant2",
		Name:    "Tenant 2",
		Enabled: true,
	}
	if err := store.Tenants().Create(ctx, tenant); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	tenants, err := store.Tenants().GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll() error = %v", err)
	}

	if len(tenants) < 2 {
		t.Errorf("GetAll() returned %d tenants, want at least 2", len(tenants))
	}
}

func TestTenantStore_GetAllEnabled(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	// Create enabled and disabled tenants
	enabled := &domain.Tenant{ID: "enabled", Name: "Enabled", Enabled: true}
	disabled := &domain.Tenant{ID: "disabled", Name: "Disabled", Enabled: false}

	if err := store.Tenants().Create(ctx, enabled); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := store.Tenants().Create(ctx, disabled); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	tenants, err := store.Tenants().GetAllEnabled(ctx)
	if err != nil {
		t.Fatalf("GetAllEnabled() error = %v", err)
	}

	for _, tenant := range tenants {
		if !tenant.Enabled {
			t.Errorf("GetAllEnabled() returned disabled tenant: %s", tenant.ID)
		}
	}
}

func TestTenantStore_Update(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	tenant := &domain.Tenant{
		ID:          "update-test",
		Name:        "Original",
		DisplayName: "Original Name",
		Enabled:     true,
	}
	if err := store.Tenants().Create(ctx, tenant); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	tenant.DisplayName = "Updated Name"
	if err := store.Tenants().Update(ctx, tenant); err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	got, err := store.Tenants().GetByID(ctx, "update-test")
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if got.DisplayName != "Updated Name" {
		t.Errorf("Update() DisplayName = %s, want Updated Name", got.DisplayName)
	}

	// Update non-existent tenant
	nonExistent := &domain.Tenant{ID: "non-existent", Name: "Test"}
	if err := store.Tenants().Update(ctx, nonExistent); err != storage.ErrNotFound {
		t.Errorf("Update() non-existent error = %v, want ErrNotFound", err)
	}
}

func TestTenantStore_Delete(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	tenant := &domain.Tenant{ID: "delete-test", Name: "Delete", Enabled: true}
	if err := store.Tenants().Create(ctx, tenant); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := store.Tenants().Delete(ctx, "delete-test"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	_, err := store.Tenants().GetByID(ctx, "delete-test")
	if err != storage.ErrNotFound {
		t.Errorf("GetByID() after delete error = %v, want ErrNotFound", err)
	}

	// Delete non-existent
	if err := store.Tenants().Delete(ctx, "non-existent"); err != storage.ErrNotFound {
		t.Errorf("Delete() non-existent error = %v, want ErrNotFound", err)
	}
}

// UserTenant Store Tests

func TestUserTenantStore_AddMembership(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	userID := domain.NewUserID()
	membership := &domain.UserTenantMembership{
		UserID:   userID,
		TenantID: domain.DefaultTenantID,
		Role:     domain.TenantRoleUser,
	}

	if err := store.UserTenants().AddMembership(ctx, membership); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	// Try adding duplicate
	err := store.UserTenants().AddMembership(ctx, membership)
	if err != storage.ErrAlreadyExists {
		t.Errorf("AddMembership() duplicate error = %v, want ErrAlreadyExists", err)
	}
}

func TestUserTenantStore_IsMember(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	userID := domain.NewUserID()
	membership := &domain.UserTenantMembership{
		UserID:   userID,
		TenantID: domain.DefaultTenantID,
		Role:     domain.TenantRoleUser,
	}

	// Check before adding
	isMember, err := store.UserTenants().IsMember(ctx, userID, domain.DefaultTenantID)
	if err != nil {
		t.Fatalf("IsMember() error = %v", err)
	}
	if isMember {
		t.Error("IsMember() = true before adding, want false")
	}

	// Add membership
	if err := store.UserTenants().AddMembership(ctx, membership); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	// Check after adding
	isMember, err = store.UserTenants().IsMember(ctx, userID, domain.DefaultTenantID)
	if err != nil {
		t.Fatalf("IsMember() error = %v", err)
	}
	if !isMember {
		t.Error("IsMember() = false after adding, want true")
	}
}

func TestUserTenantStore_GetMembership(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	userID := domain.NewUserID()
	membership := &domain.UserTenantMembership{
		UserID:   userID,
		TenantID: domain.DefaultTenantID,
		Role:     domain.TenantRoleAdmin,
	}

	if err := store.UserTenants().AddMembership(ctx, membership); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	got, err := store.UserTenants().GetMembership(ctx, userID, domain.DefaultTenantID)
	if err != nil {
		t.Fatalf("GetMembership() error = %v", err)
	}
	if got.Role != domain.TenantRoleAdmin {
		t.Errorf("GetMembership().Role = %s, want %s", got.Role, domain.TenantRoleAdmin)
	}

	// Get non-existent
	_, err = store.UserTenants().GetMembership(ctx, domain.NewUserID(), domain.DefaultTenantID)
	if err != storage.ErrNotFound {
		t.Errorf("GetMembership() non-existent error = %v, want ErrNotFound", err)
	}
}

func TestUserTenantStore_GetUserTenants(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	userID := domain.NewUserID()

	// Create tenants
	tenant1 := &domain.Tenant{ID: "user-tenants-1", Name: "T1", Enabled: true}
	tenant2 := &domain.Tenant{ID: "user-tenants-2", Name: "T2", Enabled: true}
	if err := store.Tenants().Create(ctx, tenant1); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := store.Tenants().Create(ctx, tenant2); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Add memberships
	m1 := &domain.UserTenantMembership{UserID: userID, TenantID: "user-tenants-1", Role: "user"}
	m2 := &domain.UserTenantMembership{UserID: userID, TenantID: "user-tenants-2", Role: "user"}
	if err := store.UserTenants().AddMembership(ctx, m1); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}
	if err := store.UserTenants().AddMembership(ctx, m2); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	tenantIDs, err := store.UserTenants().GetUserTenants(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserTenants() error = %v", err)
	}

	if len(tenantIDs) != 2 {
		t.Errorf("GetUserTenants() returned %d tenants, want 2", len(tenantIDs))
	}
}

func TestUserTenantStore_GetTenantUsers(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	tenant := &domain.Tenant{ID: "tenant-users", Name: "TU", Enabled: true}
	if err := store.Tenants().Create(ctx, tenant); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	user1 := domain.NewUserID()
	user2 := domain.NewUserID()

	m1 := &domain.UserTenantMembership{UserID: user1, TenantID: "tenant-users", Role: "user"}
	m2 := &domain.UserTenantMembership{UserID: user2, TenantID: "tenant-users", Role: "user"}
	if err := store.UserTenants().AddMembership(ctx, m1); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}
	if err := store.UserTenants().AddMembership(ctx, m2); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	userIDs, err := store.UserTenants().GetTenantUsers(ctx, "tenant-users")
	if err != nil {
		t.Fatalf("GetTenantUsers() error = %v", err)
	}

	if len(userIDs) != 2 {
		t.Errorf("GetTenantUsers() returned %d users, want 2", len(userIDs))
	}
}

func TestUserTenantStore_RemoveMembership(t *testing.T) {
	ctx := t.Context()
	store := NewStore()

	userID := domain.NewUserID()
	membership := &domain.UserTenantMembership{
		UserID:   userID,
		TenantID: domain.DefaultTenantID,
		Role:     domain.TenantRoleUser,
	}

	if err := store.UserTenants().AddMembership(ctx, membership); err != nil {
		t.Fatalf("AddMembership() error = %v", err)
	}

	if err := store.UserTenants().RemoveMembership(ctx, userID, domain.DefaultTenantID); err != nil {
		t.Fatalf("RemoveMembership() error = %v", err)
	}

	isMember, _ := store.UserTenants().IsMember(ctx, userID, domain.DefaultTenantID)
	if isMember {
		t.Error("IsMember() = true after removal, want false")
	}

	// Remove non-existent
	err := store.UserTenants().RemoveMembership(ctx, domain.NewUserID(), domain.DefaultTenantID)
	if err != storage.ErrNotFound {
		t.Errorf("RemoveMembership() non-existent error = %v, want ErrNotFound", err)
	}
}

func TestVerifierStore_GetByURL(t *testing.T) {
	ctx := context.Background()
	store := NewStore()

	verifier := &domain.Verifier{
		TenantID: domain.DefaultTenantID,
		Name:     "Test Verifier",
		URL:      "https://verifier.example.com/callback",
		ClientID: "custom-client-id",
	}

	if err := store.Verifiers().Create(ctx, verifier); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Test successful lookup
	found, err := store.Verifiers().GetByURL(ctx, domain.DefaultTenantID, "https://verifier.example.com/callback")
	if err != nil {
		t.Fatalf("GetByURL() error = %v", err)
	}
	if found.Name != "Test Verifier" {
		t.Errorf("GetByURL() Name = %v, want Test Verifier", found.Name)
	}
	if found.ClientID != "custom-client-id" {
		t.Errorf("GetByURL() ClientID = %v, want custom-client-id", found.ClientID)
	}

	// Test not found
	_, err = store.Verifiers().GetByURL(ctx, domain.DefaultTenantID, "https://nonexistent.example.com")
	if err != storage.ErrNotFound {
		t.Errorf("GetByURL() non-existent error = %v, want ErrNotFound", err)
	}
}

func TestVerifierStore_Upsert_PreservesClientID(t *testing.T) {
	ctx := context.Background()
	store := NewStore()

	// Create initial verifier with ClientID
	initial := &domain.Verifier{
		TenantID:       domain.DefaultTenantID,
		Name:           "Test Verifier",
		URL:            "https://verifier.example.com",
		ClientID:       "original-client-id",
		ClientIDScheme: "redirect_uri",
	}

	if err := store.Verifiers().Create(ctx, initial); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Upsert without ClientID - should preserve existing
	update := &domain.Verifier{
		TenantID:       domain.DefaultTenantID,
		Name:           "Updated Verifier",
		URL:            "https://verifier.example.com",
		ClientID:       "", // Empty - should preserve original
		ClientIDScheme: "", // Empty - should preserve original
	}

	if err := store.Verifiers().Upsert(ctx, update); err != nil {
		t.Fatalf("Upsert() error = %v", err)
	}

	// Retrieve and verify
	found, err := store.Verifiers().GetByURL(ctx, domain.DefaultTenantID, "https://verifier.example.com")
	if err != nil {
		t.Fatalf("GetByURL() error = %v", err)
	}
	if found.Name != "Updated Verifier" {
		t.Errorf("Upsert() Name = %v, want Updated Verifier", found.Name)
	}
	if found.ClientID != "original-client-id" {
		t.Errorf("Upsert() ClientID = %v, want original-client-id (preserved)", found.ClientID)
	}
	if found.ClientIDScheme != "redirect_uri" {
		t.Errorf("Upsert() ClientIDScheme = %v, want redirect_uri (preserved)", found.ClientIDScheme)
	}
}

func TestVerifierStore_Upsert_OverwritesClientID(t *testing.T) {
	ctx := context.Background()
	store := NewStore()

	// Create initial verifier with ClientID
	initial := &domain.Verifier{
		TenantID:       domain.DefaultTenantID,
		Name:           "Test Verifier",
		URL:            "https://verifier.example.com",
		ClientID:       "original-client-id",
		ClientIDScheme: "redirect_uri",
	}

	if err := store.Verifiers().Create(ctx, initial); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Upsert with new ClientID - should overwrite
	update := &domain.Verifier{
		TenantID:       domain.DefaultTenantID,
		Name:           "Updated Verifier",
		URL:            "https://verifier.example.com",
		ClientID:       "new-client-id",
		ClientIDScheme: "did",
	}

	if err := store.Verifiers().Upsert(ctx, update); err != nil {
		t.Fatalf("Upsert() error = %v", err)
	}

	// Retrieve and verify
	found, err := store.Verifiers().GetByURL(ctx, domain.DefaultTenantID, "https://verifier.example.com")
	if err != nil {
		t.Fatalf("GetByURL() error = %v", err)
	}
	if found.ClientID != "new-client-id" {
		t.Errorf("Upsert() ClientID = %v, want new-client-id", found.ClientID)
	}
	if found.ClientIDScheme != "did" {
		t.Errorf("Upsert() ClientIDScheme = %v, want did", found.ClientIDScheme)
	}
}

func TestChallengeStore_DeleteByUserID(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	challenges := store.Challenges()

	// Create challenges for two different users
	for _, c := range []*domain.WebauthnChallenge{
		{ID: "c1", UserID: "user-A", Challenge: "ch1", Action: "register", ExpiresAt: time.Now().Add(5 * time.Minute)},
		{ID: "c2", UserID: "user-A", Challenge: "ch2", Action: "login", ExpiresAt: time.Now().Add(5 * time.Minute)},
		{ID: "c3", UserID: "user-B", Challenge: "ch3", Action: "register", ExpiresAt: time.Now().Add(5 * time.Minute)},
	} {
		if err := challenges.Create(ctx, c); err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	// Delete user-A's challenges
	if err := challenges.DeleteByUserID(ctx, "user-A"); err != nil {
		t.Fatalf("DeleteByUserID() error = %v", err)
	}

	// user-A's challenges should be gone
	if _, err := challenges.GetByID(ctx, "c1"); err != storage.ErrNotFound {
		t.Error("Challenge c1 should be deleted")
	}
	if _, err := challenges.GetByID(ctx, "c2"); err != storage.ErrNotFound {
		t.Error("Challenge c2 should be deleted")
	}

	// user-B's challenge should remain
	if _, err := challenges.GetByID(ctx, "c3"); err != nil {
		t.Error("Challenge c3 should still exist")
	}
}

// TestInviteStore_MarkCompleted_ConcurrentSingleWinner exercises the atomic
// primitive that the W-1 / issue #378 fix in FinishRegistration relies on:
// many goroutines race to claim the same single-use invite code via
// MarkCompleted. Exactly one must win; every other caller must observe
// storage.ErrNotFound (the invite is no longer "active"), which is what lets
// the service reject a racing registration before it creates a user account.
func TestInviteStore_MarkCompleted_ConcurrentSingleWinner(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	invites := store.Invites()

	const code = "RACE-CODE"
	invite := &domain.Invite{
		ID:        "invite-race",
		TenantID:  domain.DefaultTenantID,
		Code:      code,
		Status:    domain.InviteStatusActive,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := invites.Create(ctx, invite); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	const attempts = 32
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := range attempts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			userID := domain.UserIDFromString("racer")
			if err := invites.MarkCompleted(ctx, domain.DefaultTenantID, code, userID); err == nil {
				successes.Add(1)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Errorf("expected exactly 1 of %d concurrent MarkCompleted calls to succeed, got %d", attempts, got)
	}

	got, err := invites.GetByID(ctx, "invite-race")
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if got.Status != domain.InviteStatusCompleted {
		t.Errorf("invite status = %q, want %q", got.Status, domain.InviteStatusCompleted)
	}
}

// TestInviteStore_MarkCompleted_ExpiredInviteRejected covers a review
// finding on PR #388: MarkCompleted's atomic predicate only checked
// Status == Active, not expiry. An invite that passed an earlier
// IsUsable() check (status active AND not expired) could tick over its
// expiry while a slow caller (e.g. WebAuthn verification) is still in
// flight, and MarkCompleted would still succeed since expiry wasn't part
// of the same atomic check. The expiry condition must be checked under
// the same lock as the status check, not as a separate earlier read.
func TestInviteStore_MarkCompleted_ExpiredInviteRejected(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	invites := store.Invites()

	invite := &domain.Invite{
		ID:        "invite-expired",
		TenantID:  domain.DefaultTenantID,
		Code:      "EXPIRED-CODE",
		Status:    domain.InviteStatusActive,
		ExpiresAt: time.Now().Add(-time.Minute), // active status, but expired
	}
	if err := invites.Create(ctx, invite); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	userID := domain.UserIDFromString("racer")
	err := invites.MarkCompleted(ctx, domain.DefaultTenantID, invite.Code, userID)
	if err != storage.ErrNotFound {
		t.Errorf("MarkCompleted() on an expired-but-active invite should return ErrNotFound, got %v", err)
	}

	// The invite must remain untouched — still active, not completed.
	got, err := invites.GetByID(ctx, "invite-expired")
	if err != nil {
		t.Fatalf("GetByID() error = %v", err)
	}
	if got.Status != domain.InviteStatusActive {
		t.Errorf("invite status = %q, want %q (MarkCompleted must not have claimed an expired invite)", got.Status, domain.InviteStatusActive)
	}
}

func TestInviteStore_ClearUsedBy(t *testing.T) {
	ctx := t.Context()
	store := NewStore()
	invites := store.Invites()

	userA := domain.UserIDFromString("user-A")
	userB := domain.UserIDFromString("user-B")

	// Create invites: one used by A, one by B, one unused
	inv1 := &domain.Invite{ID: "inv1", TenantID: domain.DefaultTenantID, Code: "CODE1", Status: domain.InviteStatusCompleted, UsedBy: &userA}
	inv2 := &domain.Invite{ID: "inv2", TenantID: domain.DefaultTenantID, Code: "CODE2", Status: domain.InviteStatusCompleted, UsedBy: &userB}
	inv3 := &domain.Invite{ID: "inv3", TenantID: domain.DefaultTenantID, Code: "CODE3", Status: domain.InviteStatusActive}

	for _, inv := range []*domain.Invite{inv1, inv2, inv3} {
		if err := invites.Create(ctx, inv); err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	// Clear user-A references
	if err := invites.ClearUsedBy(ctx, userA); err != nil {
		t.Fatalf("ClearUsedBy() error = %v", err)
	}

	// inv1 should have UsedBy cleared
	got1, _ := invites.GetByID(ctx, "inv1")
	if got1.UsedBy != nil {
		t.Error("inv1.UsedBy should be nil after ClearUsedBy")
	}

	// inv2 should be unchanged
	got2, _ := invites.GetByID(ctx, "inv2")
	if got2.UsedBy == nil || *got2.UsedBy != userB {
		t.Error("inv2.UsedBy should still reference user-B")
	}

	// inv3 should be unchanged
	got3, _ := invites.GetByID(ctx, "inv3")
	if got3.UsedBy != nil {
		t.Error("inv3.UsedBy should still be nil")
	}
}

// TestUserStore_Modify_IsAtomic: concurrent read-modify-write increments must
// all be applied. A Modify that does not hold the lock across fn loses updates.
func TestUserStore_Modify_IsAtomic(t *testing.T) {
	ctx := t.Context()
	users := NewStore().Users()
	user := &domain.User{UUID: domain.NewUserID(), DID: "did:key:atomic"}
	if err := users.Create(ctx, user); err != nil {
		t.Fatal(err)
	}

	const workers = 50
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := users.Modify(ctx, user.UUID, func(u *domain.User) error {
				v := u.OpenIDRefreshTokenMaxAge
				runtime.Gosched() // widen the read-modify-write window
				u.OpenIDRefreshTokenMaxAge = v + 1
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	got, err := users.GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OpenIDRefreshTokenMaxAge != workers {
		t.Errorf("counter = %d, want %d (lost updates)", got.OpenIDRefreshTokenMaxAge, workers)
	}
	if got.Version != workers {
		t.Errorf("version = %d, want %d", got.Version, workers)
	}
}

// The lifecycle writes advance Version like Modify does, so a Modify (or any
// optimistic writer) that read the record before them is never taken as current.
func TestUserStore_LifecycleWritesAdvanceVersion(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	uid := domain.NewUserID()
	if err := store.Users().Create(ctx, &domain.User{UUID: uid, PrivateData: []byte("v"), Keys: []byte("k")}); err != nil {
		t.Fatal(err)
	}
	version := func() int64 {
		u, err := store.Users().GetByID(ctx, uid)
		if err != nil {
			t.Fatal(err)
		}
		return u.Version
	}

	v0 := version()
	if err := store.Users().InvalidateAuthBefore(ctx, uid, time.Now()); err != nil {
		t.Fatal(err)
	}
	v1 := version()
	if v1 <= v0 {
		t.Fatalf("InvalidateAuthBefore: version %d -> %d, must advance", v0, v1)
	}
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, time.Now().Add(time.Second), time.Time{}); err != nil {
		t.Fatal(err)
	}
	v2 := version()
	if v2 <= v1 {
		t.Fatalf("InvalidateAuthBeforeForToken: version %d -> %d, must advance", v1, v2)
	}
	if err := store.Users().EraseWalletData(ctx, uid, time.Now().Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if v3 := version(); v3 <= v2 {
		t.Fatalf("EraseWalletData: version %d -> %d, must advance", v2, v3)
	}
}

// Modify reads the record under the lock, so it sees a cut-off and an erasure
// that landed before it: nothing can write them back.
func TestUserStore_ModifySeesLifecycleWrites(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	uid := domain.NewUserID()
	if err := store.Users().Create(ctx, &domain.User{UUID: uid, PrivateData: []byte("vault"), Keys: []byte("k")}); err != nil {
		t.Fatal(err)
	}
	ts := time.Now()
	if err := store.Users().InvalidateAuthBefore(ctx, uid, ts); err != nil {
		t.Fatal(err)
	}
	if err := store.Users().EraseWalletData(ctx, uid, ts); err != nil {
		t.Fatal(err)
	}

	var seenCutoff time.Time
	var seenData []byte
	if _, err := store.Users().Modify(ctx, uid, func(u *domain.User) error {
		seenCutoff, seenData = u.AuthInvalidBefore, u.PrivateData
		u.DID = "did:new"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !seenCutoff.Equal(ts) || seenData != nil {
		t.Fatalf("Modify must read the post-lifecycle record: cut-off %v data %q", seenCutoff, seenData)
	}
	u, _ := store.Users().GetByID(ctx, uid)
	if u.PrivateData != nil || u.Keys != nil || !u.AuthInvalidBefore.Equal(ts) || u.DID != "did:new" {
		t.Fatalf("the erasure and cut-off must stand: %+v", u)
	}
}

func TestUserStore_InvalidateAuthBeforeAndClearWalletData(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	uid := domain.NewUserID()
	if err := store.Users().Create(ctx, &domain.User{UUID: uid, PrivateData: []byte("v"), PrivateDataETag: "e", Keys: []byte("k"), DID: "did:x"}); err != nil {
		t.Fatal(err)
	}
	t1 := time.Now().Add(-time.Hour)
	t2 := time.Now()
	if err := store.Users().InvalidateAuthBefore(ctx, uid, t2); err != nil {
		t.Fatal(err)
	}
	if err := store.Users().InvalidateAuthBefore(ctx, uid, t1); err != nil {
		t.Fatal(err)
	}
	u, _ := store.Users().GetByID(ctx, uid)
	if !u.AuthInvalidBefore.Equal(t2) {
		t.Fatalf("cut-off only moves forward: got %v want %v", u.AuthInvalidBefore, t2)
	}
	if err := store.Users().EraseWalletData(ctx, uid, t2); err != nil {
		t.Fatal(err)
	}
	u, _ = store.Users().GetByID(ctx, uid)
	if u.PrivateData != nil || u.PrivateDataETag != "" || u.Keys != nil {
		t.Fatalf("wallet data not cleared: %+v", u)
	}
	if u.DID != "did:x" || !u.AuthInvalidBefore.Equal(t2) {
		t.Fatalf("other fields must be untouched: %+v", u)
	}
	if err := store.Users().EraseWalletData(ctx, domain.NewUserID(), time.Now()); err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := store.Users().InvalidateAuthBefore(ctx, domain.NewUserID(), t2); err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestUserStore_InvalidateAuthBeforeForToken(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	uid := domain.NewUserID()
	if err := store.Users().Create(ctx, &domain.User{UUID: uid, DID: "did:x"}); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Truncate(time.Second)
	tokenIat := base.Add(-time.Minute)

	// No cut-off yet: the token is not refused, so the advance happens.
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, base, tokenIat); err != nil {
		t.Fatalf("first advance: %v", err)
	}
	u, _ := store.Users().GetByID(ctx, uid)
	if !u.AuthInvalidBefore.Equal(base) || u.AuthFence != 1 {
		t.Fatalf("cut-off %v fence %d", u.AuthInvalidBefore, u.AuthFence)
	}

	// The cut-off now refuses the same token (an independent revocation landed
	// since it was admitted): nothing is written.
	later := base.Add(time.Hour)
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, later, tokenIat); !errors.Is(err, storage.ErrStaleWrite) {
		t.Fatalf("want ErrStaleWrite, got %v", err)
	}
	u, _ = store.Users().GetByID(ctx, uid)
	if !u.AuthInvalidBefore.Equal(base) || u.AuthFence != 1 {
		t.Fatalf("refused call must not write: %v fence %d", u.AuthInvalidBefore, u.AuthFence)
	}

	// Same second as the cut-off is refused too (whole-second comparison).
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, later, base.Add(300*time.Millisecond)); !errors.Is(err, storage.ErrStaleWrite) {
		t.Fatalf("same-second token: want ErrStaleWrite, got %v", err)
	}

	// A fresh token (next second) passes, as after a retry of a deletion.
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, later, base.Add(time.Second)); err != nil {
		t.Fatalf("fresh token: %v", err)
	}

	// No token to judge: unconditional.
	if err := store.Users().InvalidateAuthBeforeForToken(ctx, uid, later.Add(time.Hour), time.Time{}); err != nil {
		t.Fatalf("zero iat: %v", err)
	}

	if err := store.Users().InvalidateAuthBeforeForToken(ctx, domain.NewUserID(), later, tokenIat); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown user: want ErrNotFound, got %v", err)
	}
}

func TestUserStore_TombstoneHolderDIDKeptUntilCleared(t *testing.T) {
	ctx := context.Background()
	users := NewStore().Users()
	now := time.Now().UTC()
	put := func(did string) {
		t.Helper()
		if err := users.PutDeletionTombstone(ctx, &domain.DeletionTombstone{UserID: "u1", HolderDID: did, DeletedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	put("did:example:a")
	put("") // a retry without a DID must not erase the stored one
	got, _ := users.GetDeletionTombstone(ctx, "u1")
	if got.HolderDID != "did:example:a" {
		t.Fatalf("holder did = %q, want kept", got.HolderDID)
	}
	if err := users.ClearDeletionTombstoneHolderDID(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	got, err := users.GetDeletionTombstone(ctx, "u1")
	if err != nil || got.HolderDID != "" {
		t.Fatalf("after clear: %v, %q", err, got.HolderDID)
	}
	if err := users.ClearDeletionTombstoneHolderDID(ctx, "missing"); err != nil {
		t.Fatalf("clearing a missing tombstone must not fail: %v", err)
	}
}

func TestUserStore_ProjectedReads(t *testing.T) {
	store := NewStore()
	ctx := context.Background()

	user := &domain.User{UUID: domain.NewUserID(), DID: "did:key:projected"}
	user.UpdatePrivateData([]byte("blob"))
	if err := store.Users().Create(ctx, user); err != nil {
		t.Fatal(err)
	}

	view, err := store.Users().GetByIDWithoutPrivateData(ctx, user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if view.PrivateData != nil {
		t.Errorf("PrivateData = %q, want nil", view.PrivateData)
	}
	if view.PrivateDataETag != user.PrivateDataETag || view.DID != user.DID {
		t.Errorf("view = %+v", view)
	}
	// The stored record keeps its blob.
	full, err := store.Users().GetByID(ctx, user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if string(full.PrivateData) != "blob" {
		t.Errorf("stored PrivateData = %q, want blob", full.PrivateData)
	}

	etag, err := store.Users().GetPrivateDataETag(ctx, user.UUID)
	if err != nil || etag != user.PrivateDataETag {
		t.Errorf("GetPrivateDataETag = %q, %v", etag, err)
	}

	missing := domain.NewUserID()
	if _, err := store.Users().GetByIDWithoutPrivateData(ctx, missing); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("GetByIDWithoutPrivateData(missing) = %v", err)
	}
	if _, err := store.Users().GetPrivateDataETag(ctx, missing); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("GetPrivateDataETag(missing) = %v", err)
	}
}
