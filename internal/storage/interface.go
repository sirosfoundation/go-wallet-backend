package storage

import (
	"context"
	"errors"
	"time"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

// Common errors
var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
	ErrDatabase      = errors.New("database error")
	// ErrBindingChanged is returned by conditional instance writes when the
	// record is no longer the one the caller read. Nothing was written.
	ErrBindingChanged = errors.New("wallet instance binding changed")
	// ErrStaleWrite is returned by InvalidateAuthBeforeForToken when the stored
	// cut-off already refuses the caller's token; nothing was written.
	ErrStaleWrite = errors.New("stale write: the user's authorization changed since the record was loaded")
	// ErrConflict is returned when an optimistic-concurrency write could not
	// be applied after retrying because the record kept changing.
	ErrConflict = errors.New("concurrent modification")
	// ErrCounterNotAdvanced is returned by AppAttestKeyStore.AdvanceCounter when
	// the counter is not strictly greater than the stored one (replay or
	// regression) or the key is not active.
	ErrCounterNotAdvanced = errors.New("counter not advanced")
)

// UserModifier mutates a user in place. It is used by UserStore.Modify and
// may be invoked more than once if a concurrent write is detected, so it must
// not have side effects outside the user it is given. Returning an error
// aborts the modification without writing anything.
type UserModifier func(user *domain.User) error

// TenantStore defines the interface for tenant storage operations
type TenantStore interface {
	// Create creates a new tenant
	Create(ctx context.Context, tenant *domain.Tenant) error

	// GetByID retrieves a tenant by ID
	GetByID(ctx context.Context, id domain.TenantID) (*domain.Tenant, error)

	// GetAll retrieves all tenants
	GetAll(ctx context.Context) ([]*domain.Tenant, error)

	// GetAllEnabled retrieves all enabled tenants
	GetAllEnabled(ctx context.Context) ([]*domain.Tenant, error)

	// Update updates a tenant
	Update(ctx context.Context, tenant *domain.Tenant) error

	// Delete deletes a tenant
	Delete(ctx context.Context, id domain.TenantID) error
}

// UserTenantStore defines the interface for user-tenant membership storage
type UserTenantStore interface {
	// AddMembership adds a user to a tenant
	AddMembership(ctx context.Context, membership *domain.UserTenantMembership) error

	// RemoveMembership removes a user from a tenant
	RemoveMembership(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) error

	// GetUserTenants returns all tenants a user belongs to
	GetUserTenants(ctx context.Context, userID domain.UserID) ([]domain.TenantID, error)

	// GetTenantUsers returns all users in a tenant
	GetTenantUsers(ctx context.Context, tenantID domain.TenantID) ([]domain.UserID, error)

	// IsMember checks if a user is a member of a tenant
	IsMember(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) (bool, error)

	// GetMembership gets the membership details
	GetMembership(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) (*domain.UserTenantMembership, error)
}

// DeletionTombstoneStore keeps the record DeleteUser leaves so the deleted
// user's tokens stay refused.
type DeletionTombstoneStore interface {
	// PutDeletionTombstone records a deletion idempotently: earliest DeletedAt
	// kept, expiry only moves later, tenant ids merged, and a non-empty holder DID
	// recorded (an empty one never erases a stored one).
	PutDeletionTombstone(ctx context.Context, t *domain.DeletionTombstone) error

	// ClearDeletionTombstoneHolderDID drops the stored holder DID once cleanup
	// is complete (data minimisation). A missing tombstone is not an error.
	ClearDeletionTombstoneHolderDID(ctx context.Context, userID string) error

	// GetDeletionTombstone returns the tombstone or ErrNotFound; an expired but
	// unswept one is still returned.
	GetDeletionTombstone(ctx context.Context, userID string) (*domain.DeletionTombstone, error)

	// DeleteExpiredDeletionTombstones removes tombstones expired by now and
	// returns the count, for backends without a TTL index.
	DeleteExpiredDeletionTombstones(ctx context.Context, now time.Time) (int, error)
}

// UserStore defines the interface for user storage operations
type UserStore interface {
	DeletionTombstoneStore

	// Create creates a new user
	Create(ctx context.Context, user *domain.User) error

	// GetByID retrieves a user by ID
	GetByID(ctx context.Context, id domain.UserID) (*domain.User, error)

	// GetByIDWithoutPrivateData is GetByID without loading the private data
	// blob: PrivateData is nil and PrivateDataETag is as stored. The result
	// is a read-only view and must not be written back.
	GetByIDWithoutPrivateData(ctx context.Context, id domain.UserID) (*domain.User, error)

	// GetPrivateDataETag returns the user's stored private data ETag without
	// loading the blob. It is empty for a record stored without one.
	GetPrivateDataETag(ctx context.Context, id domain.UserID) (string, error)

	// GetByUsername retrieves a user by username
	GetByUsername(ctx context.Context, username string) (*domain.User, error)

	// GetByDID retrieves a user by DID
	GetByDID(ctx context.Context, did string) (*domain.User, error)

	// Modify atomically reads the user, applies fn and writes the result.
	// Concurrent writes are detected via User.Version and fn is re-applied
	// to the fresh record. Errors returned by fn are passed through unchanged.
	// Returns the stored user after modification.
	Modify(ctx context.Context, id domain.UserID, fn UserModifier) (*domain.User, error)

	// Delete deletes a user
	Delete(ctx context.Context, id domain.UserID) error

	// InvalidateAuthBefore records that tokens issued before t are refused (see
	// internal/tokengate). The cut-off only moves forward.
	InvalidateAuthBefore(ctx context.Context, id domain.UserID, t time.Time) error

	// InvalidateAuthBeforeForToken is an atomic compare-and-set: it advances the
	// cut-off only while the stored one does not already refuse a token issued
	// at tokenIssuedAt (whole seconds, tokengate.IssuedBeforeCutoff); otherwise
	// it returns ErrStaleWrite. Zero tokenIssuedAt is unconditional.
	InvalidateAuthBeforeForToken(ctx context.Context, id domain.UserID, t time.Time, tokenIssuedAt time.Time) error

	// EraseWalletData erases the wallet key material and, in the same atomic
	// write, advances the cut-off to fence.
	EraseWalletData(ctx context.Context, id domain.UserID, fence time.Time) error

	// GetAuthCutoff returns only the user's token cut-off, for the per-request
	// gate.
	GetAuthCutoff(ctx context.Context, id domain.UserID) (time.Time, error)

	// UpdateCredentialAuthenticator atomically persists a single WebAuthn
	// credential's SignCount and CloneWarning, identified by the
	// credential's ID (the base64url string, domain.WebauthnCredential.ID),
	// without a whole-document read-modify-write. This exists because
	// Update above replaces the entire document (Mongo: ReplaceOne): two
	// concurrent logins that each read the user before either persisted
	// would otherwise race on a last-writer-wins basis, and a "clean" login
	// racing after a "clone detected" login could silently clobber the
	// latter's CloneWarning=true back to false. CloneWarning is OR-only
	// here — the underlying implementations must never let this method
	// write false over an existing true — so it can only ever gain the
	// signal, never lose it to a race, however the two calls interleave.
	// SignCount is monotonic non-decreasing (Mongo: $max; memory: only
	// assigned when greater), not a plain overwrite: concurrent logins can
	// persist out of order, and letting a later write lower the stored
	// counter would both falsely flag a subsequent legitimate assertion as
	// a clone regression and let an actually-regressing counter slip
	// through as non-regressing against an artificially-lowered baseline.
	// Returns storage.ErrNotFound if the user doesn't exist. If the user exists but
	// has no credential with that ID, this is a silent no-op success in
	// both backends (MongoDB's arrayFilter update can't distinguish
	// "matched the document but zero array elements" from "document not
	// found", so this is a deliberate, matching behavior rather than an
	// accidental divergence) — callers must only call this with a
	// credentialID they've just matched on that same user.
	//
	// transitioned reports whether THIS call is the one that actually
	// flipped CloneWarning from false to true in storage — a genuine
	// compare-and-set outcome from the atomic write itself (MongoDB:
	// FindOneAndUpdate returning the pre-image so the prior stored value
	// can be inspected; memory: checked under the same mutex acquisition as
	// the write), not something callers should try to infer from a
	// separately-read snapshot. Two concurrent callers that both pass
	// cloneWarning=true can both observe a stale "not yet latched" view
	// before either persists; only relying on this return value (rather
	// than a local pre-check) ensures exactly one of them sees
	// transitioned=true, so a caller gating a one-time side effect (e.g. a
	// security-event log line) on this value can't duplicate it under a
	// race. Always false when cloneWarning is false.
	UpdateCredentialAuthenticator(ctx context.Context, id domain.UserID, credentialID string, signCount uint32, cloneWarning bool) (transitioned bool, err error)
}

// CredentialStore defines the interface for credential storage operations
type CredentialStore interface {
	// Create creates a new credential
	Create(ctx context.Context, credential *domain.VerifiableCredential) error

	// GetByID retrieves a credential by ID (tenant scoped via credential's TenantID)
	GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.VerifiableCredential, error)

	// GetByIdentifier retrieves a credential by credential identifier
	GetByIdentifier(ctx context.Context, tenantID domain.TenantID, holderDID, credentialIdentifier string) (*domain.VerifiableCredential, error)

	// GetAllByHolder retrieves all credentials for a holder within a tenant
	GetAllByHolder(ctx context.Context, tenantID domain.TenantID, holderDID string) ([]*domain.VerifiableCredential, error)

	// TenantsByHolders returns the distinct tenants (sorted) holding records for
	// any of the holder keys. Read-only; uses the holder index. Erasure and its
	// reconcile probe use it to find data in tenants the user no longer has a
	// membership or instance in.
	TenantsByHolders(ctx context.Context, holderDIDs []string) ([]domain.TenantID, error)

	// Update updates a credential
	Update(ctx context.Context, credential *domain.VerifiableCredential) error

	// Delete deletes a credential
	Delete(ctx context.Context, tenantID domain.TenantID, holderDID, credentialIdentifier string) error

	// DeleteIfUnchanged undoes the Create or Update that set writeToken: a
	// compensating rollback driven by the record's undo log (see UndoLog), which
	// the store keeps of each record's recent writes (UndoLogMaxAge,
	// UndoLogMaxLen). Undoing the newest write puts back the record as it was
	// before it (a create is deleted) with that record's own write token, so the
	// write below becomes the newest again and can still be undone. Undoing a
	// write that newer writes sit on top of removes it from the log and leaves
	// their values in place; the next write then inherits what this one replaced.
	// ErrNotFound if the record is gone, belongs to another tenant, or writeToken
	// is not one of its recent writes (empty, confirmed long ago, expired).
	DeleteIfUnchanged(ctx context.Context, tenantID domain.TenantID, id int64, writeToken string) error

	// RestoreIfUnchanged undoes the write that set written.WriteToken exactly as
	// DeleteIfUnchanged does. previous is ignored in favour of the undo log (what
	// the caller read may be another request's unconfirmed write); stores use it
	// only for a record written before the log existed.
	RestoreIfUnchanged(ctx context.Context, written, previous *domain.VerifiableCredential) error
}

// PresentationStore defines the interface for presentation storage operations
type PresentationStore interface {
	// Create creates a new presentation
	Create(ctx context.Context, presentation *domain.VerifiablePresentation) error

	// GetByID retrieves a presentation by ID (tenant scoped via presentation's TenantID)
	GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.VerifiablePresentation, error)

	// GetByIdentifier retrieves a presentation by presentation identifier
	GetByIdentifier(ctx context.Context, tenantID domain.TenantID, holderDID, presentationIdentifier string) (*domain.VerifiablePresentation, error)

	// GetAllByHolder retrieves all presentations for a holder within a tenant
	GetAllByHolder(ctx context.Context, tenantID domain.TenantID, holderDID string) ([]*domain.VerifiablePresentation, error)

	// TenantsByHolders returns the distinct tenants (sorted) holding records for
	// any of the holder keys. Read-only; uses the holder index. Erasure and its
	// reconcile probe use it to find data in tenants the user no longer has a
	// membership or instance in.
	TenantsByHolders(ctx context.Context, holderDIDs []string) ([]domain.TenantID, error)

	// DeleteByCredentialID deletes all presentations containing a specific credential
	DeleteByCredentialID(ctx context.Context, tenantID domain.TenantID, holderDID, credentialID string) error

	// Delete deletes a presentation
	Delete(ctx context.Context, tenantID domain.TenantID, holderDID, presentationIdentifier string) error

	// DeleteByID deletes the presentation with this record id; ErrNotFound if
	// gone or replaced. A compensating rollback.
	DeleteByID(ctx context.Context, tenantID domain.TenantID, id int64) error
}

// ChallengeStore defines the interface for WebAuthn challenge storage
type ChallengeStore interface {
	// Create creates a new challenge
	Create(ctx context.Context, challenge *domain.WebauthnChallenge) error

	// GetByID retrieves a challenge by ID
	GetByID(ctx context.Context, id string) (*domain.WebauthnChallenge, error)

	// ConsumeByID atomically retrieves and deletes a challenge by ID in a
	// single operation (Mongo: FindOneAndDelete; memory: mutex-protected
	// delete-and-return). Callers MUST use this instead of GetByID+Delete to
	// consume a one-time challenge: two concurrent calls racing on the same
	// ID can never both receive a non-nil challenge back. Returns
	// ErrNotFound if the challenge doesn't exist or was already consumed by
	// another caller.
	ConsumeByID(ctx context.Context, id string) (*domain.WebauthnChallenge, error)

	// ConsumeByIDForUser atomically retrieves and deletes a challenge by ID,
	// but ONLY if it also belongs to the given userID — the ownership check
	// is part of the same atomic find-and-delete, not a separate check
	// performed after consuming. This is what an authenticated, per-user
	// operation (e.g. FinishAddCredential) must use instead of plain
	// ConsumeByID: a caller presenting a DIFFERENT user's challenge ID gets
	// an atomic ErrNotFound without ever touching that other user's real,
	// still-pending challenge — a mismatched-owner call must never be able
	// to burn someone else's ceremony. Returns ErrNotFound if the challenge
	// doesn't exist, was already consumed, or belongs to a different user
	// (deliberately indistinguishable, so a caller can't probe which).
	ConsumeByIDForUser(ctx context.Context, id string, userID string) (*domain.WebauthnChallenge, error)

	// ConsumeByIDForTenant atomically retrieves and deletes a challenge by
	// ID, additionally constrained to expectedTenantID as part of the SAME
	// atomic find-and-delete — unless expectedTenantID is empty, in which
	// case this behaves exactly like plain ConsumeByID with no extra
	// constraint. This is what FinishRegistration must use when it has a
	// validated tenant context (e.g. from the X-Tenant-ID header) to check
	// against the challenge's own tenant: a caller who knows a challenge ID
	// but names the wrong tenant must not be able to burn that challenge
	// via a mismatch check performed only AFTER a separate, unconstrained
	// consume. Returns ErrNotFound if the challenge doesn't exist, was
	// already consumed, or (when expectedTenantID is non-empty) belongs to
	// a different tenant (deliberately indistinguishable from the other
	// cases, so a caller can't probe which).
	ConsumeByIDForTenant(ctx context.Context, id string, expectedTenantID string) (*domain.WebauthnChallenge, error)

	// Delete deletes a challenge
	Delete(ctx context.Context, id string) error

	// DeleteExpired deletes all expired challenges
	DeleteExpired(ctx context.Context) error

	// DeleteByUserID deletes all challenges for a given user
	DeleteByUserID(ctx context.Context, userID string) error
}

// IssuerStore defines the interface for credential issuer storage
type IssuerStore interface {
	// Create creates a new issuer
	Create(ctx context.Context, issuer *domain.CredentialIssuer) error

	// GetByID retrieves an issuer by ID
	GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.CredentialIssuer, error)

	// GetByIdentifier retrieves an issuer by identifier within a tenant
	GetByIdentifier(ctx context.Context, tenantID domain.TenantID, identifier string) (*domain.CredentialIssuer, error)

	// GetAll retrieves all issuers for a tenant
	GetAll(ctx context.Context, tenantID domain.TenantID) ([]*domain.CredentialIssuer, error)

	// Update updates an issuer
	Update(ctx context.Context, issuer *domain.CredentialIssuer) error

	// Delete deletes an issuer
	Delete(ctx context.Context, tenantID domain.TenantID, id int64) error
}

// VerifierStore defines the interface for verifier storage
type VerifierStore interface {
	// Create creates a new verifier
	Create(ctx context.Context, verifier *domain.Verifier) error

	// GetByID retrieves a verifier by ID
	GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.Verifier, error)

	// GetByClientID retrieves a verifier by client_id within a tenant
	GetByClientID(ctx context.Context, tenantID domain.TenantID, clientID string) (*domain.Verifier, error)

	// GetByURL retrieves a verifier by its URL within a tenant
	GetByURL(ctx context.Context, tenantID domain.TenantID, url string) (*domain.Verifier, error)

	// GetAll retrieves all verifiers for a tenant
	GetAll(ctx context.Context, tenantID domain.TenantID) ([]*domain.Verifier, error)

	// Update updates a verifier
	Update(ctx context.Context, verifier *domain.Verifier) error

	// Delete deletes a verifier
	Delete(ctx context.Context, tenantID domain.TenantID, id int64) error

	// Upsert creates or updates a verifier by (tenantID, clientID)
	Upsert(ctx context.Context, verifier *domain.Verifier) error
}

// Store aggregates all storage interfaces
type Store interface {
	Users() UserStore
	Tenants() TenantStore
	UserTenants() UserTenantStore
	Credentials() CredentialStore
	Presentations() PresentationStore
	Challenges() ChallengeStore
	Issuers() IssuerStore
	Verifiers() VerifierStore
	Invites() InviteStore
	WalletInstances() WalletInstanceStore
	KeyAttestations() KeyAttestationStore
	AppAttestKeys() AppAttestKeyStore

	// Close closes the storage connection
	Close() error

	// Ping checks if the storage is alive
	Ping(ctx context.Context) error
}

// InviteStore defines the interface for invite code storage
type InviteStore interface {
	// Create creates a new invite
	Create(ctx context.Context, invite *domain.Invite) error

	// GetByCode retrieves an invite by its code within a tenant
	GetByCode(ctx context.Context, tenantID domain.TenantID, code string) (*domain.Invite, error)

	// GetByID retrieves an invite by its ID
	GetByID(ctx context.Context, id string) (*domain.Invite, error)

	// GetAllByTenant retrieves all invites for a tenant
	GetAllByTenant(ctx context.Context, tenantID domain.TenantID) ([]*domain.Invite, error)

	// MarkCompleted atomically marks an invite as completed, but only if it
	// is currently active AND not expired — both conditions are checked as
	// part of the same atomic operation (Mongo: a single filtered UpdateOne;
	// memory: under one mutex acquisition). This closes a narrower TOCTOU
	// than the active/completed race MarkCompleted itself already prevents:
	// without the expiry check being atomic too, an invite that passed an
	// earlier IsUsable() check could tick over its expiry while a slow
	// caller (e.g. WebAuthn verification) is still in flight, and this call
	// would otherwise still succeed. Returns storage.ErrNotFound if the
	// invite isn't active, is expired, or doesn't exist.
	MarkCompleted(ctx context.Context, tenantID domain.TenantID, code string, usedBy domain.UserID) error

	// Update updates an invite (for renew/revoke)
	Update(ctx context.Context, invite *domain.Invite) error

	// Delete hard-deletes an invite within a tenant
	Delete(ctx context.Context, tenantID domain.TenantID, id string) error

	// ClearUsedBy removes the user reference from any invites consumed by the given user
	ClearUsedBy(ctx context.Context, userID domain.UserID) error
}

// WalletInstanceStore defines the interface for wallet instance storage
type WalletInstanceStore interface {
	// Upsert creates a new instance or updates an existing one (idempotent on first attestation).
	// An existing instance keeps its Status and first non-empty CredentialID. On
	// success instance.Generation is that of the record written; the bind and
	// link are conditional on it, so a record re-created mid-call yields
	// ErrBindingChanged. instance.Inserted reports whether this call created the
	// record (false when it matched one, however recently another writer made it).
	Upsert(ctx context.Context, instance *domain.WalletInstance) error

	// GetByID retrieves a wallet instance by its JWK Thumbprint ID.
	GetByID(ctx context.Context, id string) (*domain.WalletInstance, error)

	// GetAllByTenant retrieves all wallet instances for a tenant.
	GetAllByTenant(ctx context.Context, tenantID domain.TenantID) ([]*domain.WalletInstance, error)

	// GetByUser retrieves all wallet instances belonging to a specific user.
	GetByUser(ctx context.Context, tenantID domain.TenantID, userID domain.UserID) ([]*domain.WalletInstance, error)

	// GetAllByUser returns the user's instances in every tenant, so account
	// deletion misses none.
	GetAllByUser(ctx context.Context, userID domain.UserID) ([]*domain.WalletInstance, error)

	// UpdateStatus revokes an instance (terminal, see
	// domain.ValidateStatusTransition). The tenant is in the filter because the
	// id is a global key; another tenant's record answers ErrNotFound.
	UpdateStatus(ctx context.Context, id string, tenantID domain.TenantID, status domain.InstanceStatus, reason string) error

	// UpdateStatusForUser is UpdateStatus with the owner in the filter too;
	// another user's record answers ErrNotFound.
	UpdateStatusForUser(ctx context.Context, id string, tenantID domain.TenantID, userID domain.UserID, status domain.InstanceStatus, reason string) error

	// UpdateStatusIfUnchanged is UpdateStatus conditional on tenantID,
	// expected.Owner (nil meaning unowned) and expected.Generation.
	// ErrBindingChanged if the record differs, ErrNotFound if gone or another
	// tenant's, ErrInvalidStatusTransition if already revoked.
	UpdateStatusIfUnchanged(ctx context.Context, id string, tenantID domain.TenantID, expected domain.InstanceBinding, status domain.InstanceStatus, reason string) error

	// DeleteIfUnchanged hard-deletes atomically while the record matches
	// expected (owner and generation); errors as UpdateStatusIfUnchanged minus
	// the transition one.
	DeleteIfUnchanged(ctx context.Context, id string, tenantID domain.TenantID, expected domain.InstanceBinding) error

	// ListUsersWithRevokedInstances returns up to limit distinct owners of
	// revoked instances, in ascending id order, starting after the given id
	// (zero value for the start); it is the cursor of the erasure reconciler. A
	// limit of zero or less lists nothing.
	ListUsersWithRevokedInstances(ctx context.Context, after domain.UserID, limit int) ([]domain.UserID, error)

	// IncrementAttestation atomically increments the attestation count and updates last_attested_at.
	IncrementAttestation(ctx context.Context, id string) error

	// Delete hard-deletes a wallet instance.
	Delete(ctx context.Context, id string) error

	// DeleteForUser hard-deletes an instance only while it is in tenantID and
	// bound to userID; otherwise ErrNotFound.
	DeleteForUser(ctx context.Context, id string, tenantID domain.TenantID, userID domain.UserID) error

	// DeleteIfRemovable hard-deletes an active instance still matching the one
	// the caller read. ErrBindingChanged if replaced; ErrInvalidStatusTransition
	// if it became a tombstone (which must survive); ErrNotFound if gone or
	// another tenant's.
	DeleteIfRemovable(ctx context.Context, id string, tenantID domain.TenantID, expected domain.InstanceBinding) error

	// RestoreAttestation undoes the Upsert that set written.WriteToken and matched
	// an existing record (the caller was fenced out after it), driven by the
	// record's undo log (see UndoLog). When it is the newest attestation the
	// attestation fields and counter go back to the record it replaced, including
	// that record's write token, and the owner or passkey link the Upsert set is
	// cleared when that record had none and the stored value is still the one
	// written. When newer attestations sit on top it is removed from the log, their
	// values and any owner or link stay (they may rely on them) and only the
	// counter is undone. before is ignored in favour of the log; stores use it only
	// for a record written before the log existed. Scoped to written's tenant and
	// generation (ErrBindingChanged if another record now); ErrBindingChanged
	// also when the write is not in the log or was an insert; ErrNotFound if gone.
	// Status is never touched.
	RestoreAttestation(ctx context.Context, before, written *domain.WalletInstance) error
}

// KeyAttestationStore defines the interface for per-credential-key FIDO2
// attestation evidence storage (see domain.KeyAttestationRecord's doc for
// why this is keyed by key thumbprint, not wallet instance).
type KeyAttestationStore interface {
	// MarkKeyAttested durably records that a real FIDO2/CTAP2 attestation
	// object was verified for the credential key identified by
	// rec.KeyThumbprint.
	// It sets rec.WriteToken to a fresh value and rec.Previous to the evidence it
	// replaced (nil if there was none; informational, rollbacks use the undo log).
	MarkKeyAttested(ctx context.Context, rec *domain.KeyAttestationRecord) error

	// DeleteIfUnchanged undoes the write (MarkKeyAttested, ReplaceKeyEvidence or
	// MarkKeyRevoked) that set writeToken: a compensating rollback driven by the
	// record's undo log (see UndoLog). Undoing the newest write puts back the
	// record as it was before it (a first insert is deleted) with that record's
	// own write token, so the write below becomes the newest again and can still
	// be undone; undoing a write that newer writes sit on top of removes it from
	// the log and leaves their values in place (a revocation on top is therefore
	// never undone by the rollback of the write below it). ErrNotFound if the
	// record is gone or writeToken is not one of its recent writes (empty, a write
	// that did not land, confirmed long ago, expired).
	DeleteIfUnchanged(ctx context.Context, thumbprint, writeToken string) error

	// RestoreIfUnchanged undoes the write that set written.WriteToken exactly as
	// DeleteIfUnchanged does. previous (the Previous a write returned) is ignored
	// in favour of the undo log, since the record it replaced may have been another
	// request's unconfirmed write; stores use it only for a record written before
	// the log existed.
	RestoreIfUnchanged(ctx context.Context, written, previous *domain.KeyAttestationRecord) error

	// GetByKeyThumbprint retrieves a key attestation record by its JWK
	// Thumbprint. Returns ErrNotFound if no evidence is on file for that key.
	GetByKeyThumbprint(ctx context.Context, thumbprint string) (*domain.KeyAttestationRecord, error)

	// MarkKeyRevoked marks the record of thumbprint revoked, but only when it
	// is still the record whose chain has the given leaf fingerprint and is
	// not already revoked: a record that a fresh submission replaced in the
	// meantime is left alone. It reports whether this call set the mark. The
	// record is never deleted. A missing record is not an error (false).
	MarkKeyRevoked(ctx context.Context, thumbprint, chainFingerprint, reason string, at time.Time) (bool, error)

	// ReplaceKeyEvidence atomically replaces the stored record of
	// rec.KeyThumbprint with rec, but only when the stored record is still the
	// one whose chain has the leaf fingerprint staleChainFingerprint, and
	// whatever its rank (the no-downgrade rule is deliberately not applied: the
	// caller found that record no longer good). It reports whether it replaced
	// it; false (no error) means the stored record is another one now, or none,
	// and nothing was written.
	// Like MarkKeyAttested it sets rec.WriteToken and rec.Previous (the record
	// it replaced) when it replaces, for a conditional rollback.
	ReplaceKeyEvidence(ctx context.Context, rec *domain.KeyAttestationRecord, staleChainFingerprint string) (bool, error)
}

// AppAttestKeyStore defines durable storage of attested Apple App Attest keys
// (see domain.AppAttestKeyRecord).
type AppAttestKeyStore interface {
	// Create stores a newly attested key. Returns ErrAlreadyExists when a
	// record for rec.KeyID exists: an existing key's counter is never reset.
	Create(ctx context.Context, rec *domain.AppAttestKeyRecord) error

	// Get returns the record for keyID, or ErrNotFound.
	Get(ctx context.Context, keyID string) (*domain.AppAttestKeyRecord, error)

	// AdvanceCounter atomically sets the stored counter to next if and only
	// if the record exists, is active and next is strictly greater than the
	// stored counter (a compare-and-set: of any number of concurrent calls
	// with the same counter exactly one succeeds). Otherwise it changes
	// nothing and returns ErrCounterNotAdvanced (ErrNotFound when no record).
	AdvanceCounter(ctx context.Context, keyID string, next uint32) error

	// Revoke marks the key revoked. Returns ErrNotFound when no record.
	Revoke(ctx context.Context, keyID string) error
}
