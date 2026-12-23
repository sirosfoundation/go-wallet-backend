package backend

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.mongodb.org/mongo-driver/mongo"

	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/mongodb"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/postgres"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// Type defines the type of storage backend
type Type string

const (
	// TypeMemory uses in-memory storage (for testing/development)
	TypeMemory Type = "memory"
	// TypeMongoDB uses MongoDB storage (for production)
	TypeMongoDB Type = "mongodb"
	// TypePostgres uses PostgreSQL storage (for production)
	TypePostgres Type = "postgres"
)

// Backend wraps storage stores with a common interface for lifecycle management
type Backend interface {
	// Users returns the user store
	Users() storage.UserStore
	// Tenants returns the tenant store
	Tenants() storage.TenantStore
	// UserTenants returns the user-tenant membership store
	UserTenants() storage.UserTenantStore
	// Credentials returns the credential store
	Credentials() storage.CredentialStore
	// Presentations returns the presentation store
	Presentations() storage.PresentationStore
	// Challenges returns the challenge store
	Challenges() storage.ChallengeStore
	// Issuers returns the issuer store
	Issuers() storage.IssuerStore
	// Verifiers returns the verifier store
	Verifiers() storage.VerifierStore
	// Invites returns the invite store
	Invites() storage.InviteStore
	// WalletInstances returns the wallet instance store
	WalletInstances() storage.WalletInstanceStore
	// KeyAttestations returns the per-credential-key FIDO2 attestation store
	KeyAttestations() storage.KeyAttestationStore
	// AppAttestKeys returns the attested Apple App Attest key store
	AppAttestKeys() storage.AppAttestKeyStore
	// Ping checks if the storage is alive
	Ping(ctx context.Context) error
	// Close closes the storage connection
	Close() error
}

// memoryBackend wraps the memory store to implement Backend
type memoryBackend struct {
	store *memory.Store
}

func (b *memoryBackend) Users() storage.UserStore                 { return b.store.Users() }
func (b *memoryBackend) Tenants() storage.TenantStore             { return b.store.Tenants() }
func (b *memoryBackend) UserTenants() storage.UserTenantStore     { return b.store.UserTenants() }
func (b *memoryBackend) Credentials() storage.CredentialStore     { return b.store.Credentials() }
func (b *memoryBackend) Presentations() storage.PresentationStore { return b.store.Presentations() }
func (b *memoryBackend) Challenges() storage.ChallengeStore       { return b.store.Challenges() }
func (b *memoryBackend) Issuers() storage.IssuerStore             { return b.store.Issuers() }
func (b *memoryBackend) Verifiers() storage.VerifierStore         { return b.store.Verifiers() }
func (b *memoryBackend) Invites() storage.InviteStore             { return b.store.Invites() }
func (b *memoryBackend) WalletInstances() storage.WalletInstanceStore {
	return b.store.WalletInstances()
}
func (b *memoryBackend) KeyAttestations() storage.KeyAttestationStore {
	return b.store.KeyAttestations()
}
func (b *memoryBackend) AppAttestKeys() storage.AppAttestKeyStore {
	return b.store.AppAttestKeys()
}

func (b *memoryBackend) Ping(ctx context.Context) error { return b.store.Ping(ctx) }
func (b *memoryBackend) Close() error                   { return nil }

// mongoBackend wraps the MongoDB store to implement Backend
type mongoBackend struct {
	store *mongodb.Store
}

func (b *mongoBackend) Users() storage.UserStore                 { return b.store.Users() }
func (b *mongoBackend) Tenants() storage.TenantStore             { return b.store.Tenants() }
func (b *mongoBackend) UserTenants() storage.UserTenantStore     { return b.store.UserTenants() }
func (b *mongoBackend) Credentials() storage.CredentialStore     { return b.store.Credentials() }
func (b *mongoBackend) Presentations() storage.PresentationStore { return b.store.Presentations() }
func (b *mongoBackend) Challenges() storage.ChallengeStore       { return b.store.Challenges() }
func (b *mongoBackend) Issuers() storage.IssuerStore             { return b.store.Issuers() }
func (b *mongoBackend) Verifiers() storage.VerifierStore         { return b.store.Verifiers() }
func (b *mongoBackend) Invites() storage.InviteStore             { return b.store.Invites() }
func (b *mongoBackend) WalletInstances() storage.WalletInstanceStore {
	return b.store.WalletInstances()
}
func (b *mongoBackend) KeyAttestations() storage.KeyAttestationStore {
	return b.store.KeyAttestations()
}
func (b *mongoBackend) AppAttestKeys() storage.AppAttestKeyStore {
	return b.store.AppAttestKeys()
}

func (b *mongoBackend) Ping(ctx context.Context) error { return b.store.Ping(ctx) }
func (b *mongoBackend) Close() error                   { return b.store.Close() }

// Database exposes the underlying MongoDB database so callers that need to
// create additional collections (e.g. the WIA challenge store's TTL index)
// can detect a MongoDB-backed deployment via a type assertion. Without this,
// `store.(databaseProvider)` in service.NewServices always fails for
// mongoBackend, silently falling back to the in-memory challenge store even
// when running against MongoDB.
func (b *mongoBackend) Database() *mongo.Database { return b.store.Database() }

// postgresBackend wraps the PostgreSQL store to implement Backend.
type postgresBackend struct {
	store *postgres.Store
}

func (b *postgresBackend) Users() storage.UserStore                 { return b.store.Users() }
func (b *postgresBackend) Tenants() storage.TenantStore             { return b.store.Tenants() }
func (b *postgresBackend) UserTenants() storage.UserTenantStore     { return b.store.UserTenants() }
func (b *postgresBackend) Credentials() storage.CredentialStore     { return b.store.Credentials() }
func (b *postgresBackend) Presentations() storage.PresentationStore { return b.store.Presentations() }
func (b *postgresBackend) Challenges() storage.ChallengeStore       { return b.store.Challenges() }
func (b *postgresBackend) Issuers() storage.IssuerStore             { return b.store.Issuers() }
func (b *postgresBackend) Verifiers() storage.VerifierStore         { return b.store.Verifiers() }
func (b *postgresBackend) Invites() storage.InviteStore             { return b.store.Invites() }
func (b *postgresBackend) WalletInstances() storage.WalletInstanceStore {
	return b.store.WalletInstances()
}
func (b *postgresBackend) KeyAttestations() storage.KeyAttestationStore {
	return b.store.KeyAttestations()
}
func (b *postgresBackend) AppAttestKeys() storage.AppAttestKeyStore {
	return b.store.AppAttestKeys()
}
func (b *postgresBackend) Ping(ctx context.Context) error { return b.store.Ping(ctx) }
func (b *postgresBackend) Close() error                   { return b.store.Close() }

// PGXPool exposes the underlying PostgreSQL pool for shared auxiliary stores
// (AS sessions, token revocation blacklist, WIA challenges).
func (b *postgresBackend) PGXPool() *pgxpool.Pool { return b.store.PGXPool() }

// New creates a storage backend based on the configuration
func New(ctx context.Context, cfg *config.Config) (Backend, error) {
	storageType := Type(cfg.Storage.Type)

	switch storageType {
	case TypeMemory, "":
		// Default to memory if not specified
		store := memory.NewStore()
		return &memoryBackend{store: store}, nil

	case TypeMongoDB:
		store, err := mongodb.NewStore(ctx, &cfg.Storage.MongoDB)
		if err != nil {
			return nil, fmt.Errorf("failed to create MongoDB backend: %w", err)
		}
		return &mongoBackend{store: store}, nil

	case TypePostgres:
		store, err := postgres.NewStore(ctx, &cfg.Storage.Postgres)
		if err != nil {
			return nil, fmt.Errorf("failed to create PostgreSQL backend: %w", err)
		}
		return &postgresBackend{store: store}, nil

	default:
		return nil, fmt.Errorf("unsupported storage type: %s", storageType)
	}
}
