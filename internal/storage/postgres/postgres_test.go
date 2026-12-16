package postgres_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/as"
	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/postgres"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

func TestBuildDSN(t *testing.T) {
	t.Run("explicit DSN wins", func(t *testing.T) {
		dsn := postgres.BuildDSN(&config.PostgresConfig{
			DSN:  "postgres://u:p@h:5432/db?sslmode=verify-full",
			Host: "ignored",
		})
		assert.Equal(t, "postgres://u:p@h:5432/db?sslmode=verify-full", dsn)
	})

	t.Run("structured fields including schema and query_exec_mode", func(t *testing.T) {
		dsn := postgres.BuildDSN(&config.PostgresConfig{
			Host:          "postgres.example.internal",
			Port:          11569,
			User:          "wallet_user",
			Password:      "p@ss 'word",
			Database:      "wallet",
			Schema:        "wallet_backend",
			SSLMode:       "verify-full",
			CAPath:        "/etc/wallet/db-ca/ca.pem",
			QueryExecMode: "simple_protocol",
		})
		assert.Contains(t, dsn, "host=postgres.example.internal")
		assert.Contains(t, dsn, "port=11569")
		assert.Contains(t, dsn, "user=wallet_user")
		assert.Contains(t, dsn, "password='p@ss \\'word'")
		assert.Contains(t, dsn, "dbname=wallet")
		assert.Contains(t, dsn, "sslmode=verify-full")
		assert.Contains(t, dsn, "sslrootcert=/etc/wallet/db-ca/ca.pem")
		assert.Contains(t, dsn, "search_path=wallet_backend")
		assert.Contains(t, dsn, "default_query_exec_mode=simple_protocol")
	})
}

func TestConfigPostgresValidationAndSecrets(t *testing.T) {
	dir := t.TempDir()
	pwPath := filepath.Join(dir, "db-password")
	require.NoError(t, os.WriteFile(pwPath, []byte("super-secret-pg-pass\n"), 0o600))

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := `
server:
  rp_id: wallet.example.com
  rp_origin: https://wallet.example.com
jwt:
  secret: "0123456789abcdef0123456789abcdef"
storage:
  type: postgres
  postgres:
    host: postgres.example.internal
    port: 11569
    user: wallet_user
    password_path: ` + pwPath + `
    database: wallet
    schema: wallet_backend
    ssl_mode: verify-full
    ca_path: /etc/wallet/db-ca/ca.pem
    max_open_conns: 5
    max_idle_conns: 1
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "postgres", cfg.Storage.Type)
	assert.Equal(t, "super-secret-pg-pass", cfg.Storage.Postgres.Password)
	assert.True(t, cfg.Storage.IsSharedDatabase())
	assert.True(t, cfg.UsesSharedRevocationStore())
}

// TestPostgresStoreContract runs the full contract & concurrency suite against
// a live PostgreSQL database when POSTGRES_TEST_DSN is set.
func TestPostgresStoreContract(t *testing.T) {
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN not set")
	}

	ctx := context.Background()
	store, err := postgres.NewStore(ctx, &config.PostgresConfig{
		DSN:          dsn,
		MaxOpenConns: 8,
		MaxIdleConns: 2,
	})
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Clean tables for deterministic test run
	for _, tbl := range []string{
		"user_tenants", "users", "credentials", "presentations",
		"challenges", "issuers", "verifiers", "invites",
		"wallet_instances", "key_attestations", "app_attest_keys",
		"as_sessions", "revoked_tokens", "revoked_users", "wia_challenges",
	} {
		_, err := store.PGXPool().Exec(ctx, "TRUNCATE TABLE "+tbl+" RESTART IDENTITY")
		require.NoError(t, err)
	}

	// Default tenant exists
	defTenant, err := store.Tenants().GetByID(ctx, domain.DefaultTenantID)
	require.NoError(t, err)
	assert.Equal(t, domain.DefaultTenantID, defTenant.ID)

	// User CRUD + UpdateCredentialAuthenticator atomic concurrency
	uid := domain.NewUserID()
	uname := "alice"
	user := &domain.User{
		UUID:            uid,
		Username:        &uname,
		DID:             domain.HolderDID(uid.String()),
		WalletType:      domain.WalletTypeDB,
		PrivateData:     []byte("secret-vault"),
		PrivateDataETag: domain.ComputePrivateDataETag([]byte("secret-vault")),
		WebauthnCredentials: []domain.WebauthnCredential{
			{
				ID:           "cred-1",
				TenantID:     domain.DefaultTenantID,
				CredentialID: []byte{1, 2, 3},
				PublicKey:    []byte{4, 5, 6},
				Authenticator: domain.Authenticator{
					SignCount: 5,
				},
			},
		},
	}
	require.NoError(t, store.Users().Create(ctx, user))

	noPriv, err := store.Users().GetByIDWithoutPrivateData(ctx, uid)
	require.NoError(t, err)
	assert.Nil(t, noPriv.PrivateData)
	assert.Equal(t, user.PrivateDataETag, noPriv.PrivateDataETag)

	// Concurrent cloneWarning=true: exactly one caller observes transitioned=true
	var transitions atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		sc := uint32(10 + i)
		go func() {
			defer wg.Done()
			tr, err := store.Users().UpdateCredentialAuthenticator(ctx, uid, "cred-1", sc, true)
			require.NoError(t, err)
			if tr {
				transitions.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), transitions.Load())

	// Lower sign count must not regress stored sign count; clone_warning stays true
	tr, err := store.Users().UpdateCredentialAuthenticator(ctx, uid, "cred-1", 2, false)
	require.NoError(t, err)
	assert.False(t, tr)
	gotUser, err := store.Users().GetByID(ctx, uid)
	require.NoError(t, err)
	assert.Equal(t, uint32(17), gotUser.WebauthnCredentials[0].Authenticator.SignCount)
	assert.True(t, gotUser.WebauthnCredentials[0].Authenticator.CloneWarning)

	// Atomic Challenge ConsumeByID: exactly 1 winner out of 8 concurrent racers
	ch := &domain.WebauthnChallenge{
		ID:        "ch-race-1",
		UserID:    uid.String(),
		TenantID:  string(domain.DefaultTenantID),
		Challenge: "nonce",
		Action:    "login",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	require.NoError(t, store.Challenges().Create(ctx, ch))
	var chWinners atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := store.Challenges().ConsumeByIDForUser(ctx, ch.ID, uid.String())
			if err == nil && got != nil {
				chWinners.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), chWinners.Load())

	// Atomic Invite MarkCompleted (active + unexpired)
	inv := &domain.Invite{
		ID:        "inv-1",
		TenantID:  domain.DefaultTenantID,
		Code:      "code-1",
		Status:    domain.InviteStatusActive,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	require.NoError(t, store.Invites().Create(ctx, inv))
	require.NoError(t, store.Invites().MarkCompleted(ctx, domain.DefaultTenantID, "code-1", uid))
	assert.ErrorIs(t, store.Invites().MarkCompleted(ctx, domain.DefaultTenantID, "code-1", uid), storage.ErrNotFound)

	// Atomic AppAttestKey AdvanceCounter
	require.NoError(t, store.AppAttestKeys().Create(ctx, &domain.AppAttestKeyRecord{
		KeyID:       "ak-1",
		PublicKey:   []byte{0x04, 0x01},
		Counter:     0,
		Environment: domain.AppAttestProduction,
		AppID:       "TEAM.app",
		TenantID:    domain.DefaultTenantID,
		Status:      domain.AppAttestKeyActive,
	}))
	require.NoError(t, store.AppAttestKeys().AdvanceCounter(ctx, "ak-1", 5))
	assert.ErrorIs(t, store.AppAttestKeys().AdvanceCounter(ctx, "ak-1", 5), storage.ErrCounterNotAdvanced)
	assert.ErrorIs(t, store.AppAttestKeys().AdvanceCounter(ctx, "ak-1", 3), storage.ErrCounterNotAdvanced)

	// Auxiliary stores: AS sessions, revocations, WIA challenges
	sessStore, err := as.NewPostgresSessionStore(ctx, store.PGXPool())
	require.NoError(t, err)
	require.NoError(t, sessStore.Create(ctx, &as.Session{
		JTI:       "jti-1",
		UserID:    uid.String(),
		TenantID:  string(domain.DefaultTenantID),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}))
	gotSess, err := sessStore.Get(ctx, "jti-1")
	require.NoError(t, err)
	require.NotNil(t, gotSess)
	assert.Equal(t, "jti-1", gotSess.JTI)

	revStore, err := service.NewPostgresRevocationStore(ctx, store.PGXPool())
	require.NoError(t, err)
	require.NoError(t, revStore.Add(ctx, "tok-1", time.Now().Add(time.Hour)))
	has, err := revStore.Has(ctx, "tok-1")
	require.NoError(t, err)
	assert.True(t, has)

	wiaStore, err := service.NewPostgresWIAChallengeStore(ctx, store.PGXPool(), 100, 10)
	require.NoError(t, err)
	ok, err := wiaStore.Put(ctx, domain.DefaultTenantID, "wia-nonce-1", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.True(t, ok)
	consumed, err := wiaStore.Consume(ctx, "wia-nonce-1")
	require.NoError(t, err)
	assert.True(t, consumed)
	consumedAgain, err := wiaStore.Consume(ctx, "wia-nonce-1")
	require.NoError(t, err)
	assert.False(t, consumedAgain)
}
