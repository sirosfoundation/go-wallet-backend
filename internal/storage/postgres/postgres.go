package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

const pgUniqueViolation = "23505"

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation
}

func libpqQuote(v string) string {
	if v == "" || !strings.ContainsAny(v, " '\\") {
		return v
	}
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return "'" + v + "'"
}

// BuildDSN builds a libpq keyword/value connection string from cfg unless
// cfg.DSN is already set.
func BuildDSN(cfg *config.PostgresConfig) string {
	if cfg.DSN != "" {
		return cfg.DSN
	}
	port := cfg.Port
	if port <= 0 {
		port = 5432
	}
	sslMode := cfg.SSLMode
	if sslMode == "" {
		sslMode = "prefer"
	}
	parts := []string{
		"host=" + libpqQuote(cfg.Host),
		"port=" + strconv.Itoa(port),
		"user=" + libpqQuote(cfg.User),
		"dbname=" + libpqQuote(cfg.Database),
		"sslmode=" + libpqQuote(sslMode),
	}
	if cfg.Password != "" {
		parts = append(parts, "password="+libpqQuote(cfg.Password))
	}
	if cfg.CAPath != "" {
		parts = append(parts, "sslrootcert="+libpqQuote(cfg.CAPath))
	}
	if cfg.CertPath != "" {
		parts = append(parts, "sslcert="+libpqQuote(cfg.CertPath))
	}
	if cfg.KeyPath != "" {
		parts = append(parts, "sslkey="+libpqQuote(cfg.KeyPath))
	}
	if cfg.Schema != "" {
		parts = append(parts, "search_path="+libpqQuote(cfg.Schema))
	}
	if cfg.QueryExecMode != "" {
		parts = append(parts, "default_query_exec_mode="+libpqQuote(cfg.QueryExecMode))
	}
	return strings.Join(parts, " ")
}

// Connect opens a pgxpool.Pool for cfg and verifies connectivity with a ping.
func Connect(ctx context.Context, cfg *config.PostgresConfig) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(BuildDSN(cfg))
	if err != nil {
		return nil, fmt.Errorf("failed to parse PostgreSQL config: %w", err)
	}
	if cfg.MaxOpenConns > 0 {
		poolCfg.MaxConns = int32(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		minConns := int32(cfg.MaxIdleConns)
		if poolCfg.MaxConns > 0 && minConns > poolCfg.MaxConns {
			minConns = poolCfg.MaxConns
		}
		poolCfg.MinConns = minConns
	}
	if cfg.Timeout > 0 {
		poolCfg.ConnConfig.ConnectTimeout = time.Duration(cfg.Timeout) * time.Second
	}
	if cfg.QueryExecMode != "" {
		switch cfg.QueryExecMode {
		case "simple_protocol":
			poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		case "exec":
			poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		case "describe_exec":
			poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		case "cache_describe":
			poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
		case "cache_statement":
			poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
		}
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create PostgreSQL pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to ping PostgreSQL: %w", err)
	}
	return pool, nil
}

// Store implements storage.Store backed by PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
	cfg  *config.PostgresConfig

	users           *UserStore
	tenants         *TenantStore
	userTenants     *UserTenantStore
	credentials     *CredentialStore
	presentations   *PresentationStore
	challenges      *ChallengeStore
	issuers         *IssuerStore
	verifiers       *VerifierStore
	invites         *InviteStore
	walletInstances *WalletInstanceStore
	keyAttestations *KeyAttestationStore
	appAttestKeys   *AppAttestKeyStore
}

// NewStore connects to PostgreSQL, ensures the schema exists, initializes the
// default tenant, and returns a ready Store.
func NewStore(ctx context.Context, cfg *config.PostgresConfig) (*Store, error) {
	pool, err := Connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	store, err := NewStoreWithPool(ctx, pool, cfg)
	if err != nil {
		pool.Close()
		return nil, err
	}
	return store, nil
}

// NewStoreWithPool constructs a Store over an existing pgxpool.Pool.
func NewStoreWithPool(ctx context.Context, pool *pgxpool.Pool, cfg *config.PostgresConfig) (*Store, error) {
	if err := EnsureSchema(ctx, pool); err != nil {
		return nil, fmt.Errorf("failed to ensure PostgreSQL schema: %w", err)
	}

	s := &Store{
		pool:            pool,
		cfg:             cfg,
		users:           &UserStore{pool: pool},
		tenants:         &TenantStore{pool: pool},
		userTenants:     &UserTenantStore{pool: pool},
		credentials:     &CredentialStore{pool: pool},
		presentations:   &PresentationStore{pool: pool},
		challenges:      &ChallengeStore{pool: pool},
		issuers:         &IssuerStore{pool: pool},
		verifiers:       &VerifierStore{pool: pool},
		invites:         &InviteStore{pool: pool},
		walletInstances: &WalletInstanceStore{pool: pool},
		keyAttestations: &KeyAttestationStore{pool: pool},
		appAttestKeys:   &AppAttestKeyStore{pool: pool},
	}

	if err := s.initializeDefaultTenant(ctx); err != nil {
		return nil, fmt.Errorf("failed to initialize default tenant: %w", err)
	}

	return s, nil
}

func (s *Store) initializeDefaultTenant(ctx context.Context) error {
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO tenants (id, name, display_name, enabled, require_invite, trust_config, oidc_gate, created_at, updated_at)
		VALUES ($1, 'default', 'Default Tenant', TRUE, FALSE, '{}'::jsonb, '{}'::jsonb, $2, $2)
		ON CONFLICT (id) DO NOTHING
	`, string(domain.DefaultTenantID), now)
	return err
}

func (s *Store) Users() storage.UserStore                     { return s.users }
func (s *Store) Tenants() storage.TenantStore                 { return s.tenants }
func (s *Store) UserTenants() storage.UserTenantStore         { return s.userTenants }
func (s *Store) Credentials() storage.CredentialStore         { return s.credentials }
func (s *Store) Presentations() storage.PresentationStore     { return s.presentations }
func (s *Store) Challenges() storage.ChallengeStore           { return s.challenges }
func (s *Store) Issuers() storage.IssuerStore                 { return s.issuers }
func (s *Store) Verifiers() storage.VerifierStore             { return s.verifiers }
func (s *Store) Invites() storage.InviteStore                 { return s.invites }
func (s *Store) WalletInstances() storage.WalletInstanceStore { return s.walletInstances }
func (s *Store) KeyAttestations() storage.KeyAttestationStore { return s.keyAttestations }
func (s *Store) AppAttestKeys() storage.AppAttestKeyStore     { return s.appAttestKeys }

// PGXPool returns the underlying PostgreSQL pool for auxiliary shared stores
// (AS sessions, token revocation blacklist, WIA challenges).
func (s *Store) PGXPool() *pgxpool.Pool { return s.pool }

func (s *Store) Close() error {
	if s.pool != nil {
		s.pool.Close()
	}
	return nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// UserStore implements storage.UserStore using PostgreSQL.
type UserStore struct {
	pool *pgxpool.Pool
}

func marshalJSONOrDefault(v any, def string) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if string(b) == "null" {
		return []byte(def), nil
	}
	return b, nil
}

func scanUser(row pgx.Row, withPrivateData bool) (*domain.User, error) {
	var (
		id             string
		u              domain.User
		walletType     string
		credsJSON      []byte
		identitiesJSON []byte
	)
	var err error
	if withPrivateData {
		err = row.Scan(
			&id,
			&u.Username,
			&u.DisplayName,
			&u.DID,
			&u.PrivateData,
			&u.Keys,
			&walletType,
			&u.PrivateDataETag,
			&credsJSON,
			&identitiesJSON,
			&u.OpenIDRefreshTokenMaxAge,
			&u.Version,
			&u.CreatedAt,
			&u.UpdatedAt,
		)
	} else {
		err = row.Scan(
			&id,
			&u.Username,
			&u.DisplayName,
			&u.DID,
			&u.Keys,
			&walletType,
			&u.PrivateDataETag,
			&credsJSON,
			&identitiesJSON,
			&u.OpenIDRefreshTokenMaxAge,
			&u.Version,
			&u.CreatedAt,
			&u.UpdatedAt,
		)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	u.UUID = domain.UserIDFromString(id)
	u.WalletType = domain.WalletType(walletType)
	if len(credsJSON) > 0 && string(credsJSON) != "[]" && string(credsJSON) != "null" {
		if err := json.Unmarshal(credsJSON, &u.WebauthnCredentials); err != nil {
			return nil, fmt.Errorf("failed to decode webauthn_credentials: %w", err)
		}
	}
	if len(identitiesJSON) > 0 && string(identitiesJSON) != "[]" && string(identitiesJSON) != "null" {
		if err := json.Unmarshal(identitiesJSON, &u.EnterpriseIdentities); err != nil {
			return nil, fmt.Errorf("failed to decode enterprise_identities: %w", err)
		}
	}
	return &u, nil
}

const userSelectAllCols = `id, username, display_name, did, private_data, keys, wallet_type, private_data_etag, webauthn_credentials, enterprise_identities, openid_refresh_token_max_age, version, created_at, updated_at`
const userSelectNoPrivateCols = `id, username, display_name, did, keys, wallet_type, private_data_etag, webauthn_credentials, enterprise_identities, openid_refresh_token_max_age, version, created_at, updated_at`

func (s *UserStore) Create(ctx context.Context, user *domain.User) error {
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now

	credsJSON, err := marshalJSONOrDefault(user.WebauthnCredentials, "[]")
	if err != nil {
		return fmt.Errorf("failed to encode webauthn_credentials: %w", err)
	}
	identitiesJSON, err := marshalJSONOrDefault(user.EnterpriseIdentities, "[]")
	if err != nil {
		return fmt.Errorf("failed to encode enterprise_identities: %w", err)
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO users (
			id, username, display_name, did, private_data, keys, wallet_type,
			private_data_etag, webauthn_credentials, enterprise_identities,
			openid_refresh_token_max_age, version, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11, $12, $13, $14)
	`,
		user.UUID.String(),
		user.Username,
		user.DisplayName,
		user.DID,
		user.PrivateData,
		user.Keys,
		string(user.WalletType),
		user.PrivateDataETag,
		credsJSON,
		identitiesJSON,
		user.OpenIDRefreshTokenMaxAge,
		user.Version,
		user.CreatedAt,
		user.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create user: %w", err)
	}
	return nil
}

func (s *UserStore) GetByID(ctx context.Context, id domain.UserID) (*domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userSelectAllCols+` FROM users WHERE id = $1`, id.String())
	return scanUser(row, true)
}

func (s *UserStore) GetByIDWithoutPrivateData(ctx context.Context, id domain.UserID) (*domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userSelectNoPrivateCols+` FROM users WHERE id = $1`, id.String())
	return scanUser(row, false)
}

func (s *UserStore) GetPrivateDataETag(ctx context.Context, id domain.UserID) (string, error) {
	var etag string
	err := s.pool.QueryRow(ctx, `SELECT private_data_etag FROM users WHERE id = $1`, id.String()).Scan(&etag)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", storage.ErrNotFound
		}
		return "", fmt.Errorf("failed to get private data etag: %w", err)
	}
	return etag, nil
}

func (s *UserStore) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userSelectAllCols+` FROM users WHERE username = $1`, username)
	return scanUser(row, true)
}

func (s *UserStore) GetByDID(ctx context.Context, did string) (*domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userSelectAllCols+` FROM users WHERE did = $1`, did)
	return scanUser(row, true)
}

const (
	maxModifyAttempts = 20
	modifyBaseBackoff = 2 * time.Millisecond
	modifyMaxBackoff  = 100 * time.Millisecond
)

func modifyBackoff(attempt int) time.Duration {
	d := modifyBaseBackoff << min(attempt, 6)
	if d > modifyMaxBackoff {
		d = modifyMaxBackoff
	}
	return time.Duration(rand.Int64N(int64(d)) + 1)
}

var modifySleep = func(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *UserStore) Modify(ctx context.Context, id domain.UserID, fn storage.UserModifier) (*domain.User, error) {
	for attempt := 0; attempt < maxModifyAttempts; attempt++ {
		current, err := s.GetByID(ctx, id)
		if err != nil {
			return nil, err
		}

		readVersion := current.Version
		if err := fn(current); err != nil {
			return nil, err
		}
		current.UUID = id
		current.Version = readVersion + 1
		current.UpdatedAt = time.Now().UTC()

		credsJSON, err := marshalJSONOrDefault(current.WebauthnCredentials, "[]")
		if err != nil {
			return nil, fmt.Errorf("failed to encode webauthn_credentials: %w", err)
		}
		identitiesJSON, err := marshalJSONOrDefault(current.EnterpriseIdentities, "[]")
		if err != nil {
			return nil, fmt.Errorf("failed to encode enterprise_identities: %w", err)
		}

		tag, err := s.pool.Exec(ctx, `
			UPDATE users SET
				username = $2,
				display_name = $3,
				did = $4,
				private_data = $5,
				keys = $6,
				wallet_type = $7,
				private_data_etag = $8,
				webauthn_credentials = $9::jsonb,
				enterprise_identities = $10::jsonb,
				openid_refresh_token_max_age = $11,
				version = $12,
				updated_at = $13
			WHERE id = $1 AND version = $14
		`,
			id.String(),
			current.Username,
			current.DisplayName,
			current.DID,
			current.PrivateData,
			current.Keys,
			string(current.WalletType),
			current.PrivateDataETag,
			credsJSON,
			identitiesJSON,
			current.OpenIDRefreshTokenMaxAge,
			current.Version,
			current.UpdatedAt,
			readVersion,
		)
		if err != nil {
			if isUniqueViolation(err) {
				return nil, storage.ErrAlreadyExists
			}
			return nil, fmt.Errorf("failed to update user: %w", err)
		}
		if tag.RowsAffected() == 1 {
			return current, nil
		}
		if attempt == maxModifyAttempts-1 {
			break
		}
		if err := modifySleep(ctx, modifyBackoff(attempt)); err != nil {
			return nil, err
		}
	}
	return nil, storage.ErrConflict
}

func (s *UserStore) Delete(ctx context.Context, id domain.UserID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id.String())
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// UpdateCredentialAuthenticator atomically locks the user row (FOR UPDATE),
// applies monotonic SignCount and OR-only CloneWarning to the matched
// credential, increments version so concurrent Modify calls retry cleanly,
// and reports whether this call flipped CloneWarning from false to true.
func (s *UserStore) UpdateCredentialAuthenticator(ctx context.Context, id domain.UserID, credentialID string, signCount uint32, cloneWarning bool) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to begin authenticator update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var credsJSON []byte
	err = tx.QueryRow(ctx, `SELECT webauthn_credentials FROM users WHERE id = $1 FOR UPDATE`, id.String()).Scan(&credsJSON)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, storage.ErrNotFound
		}
		return false, fmt.Errorf("failed to lock user for authenticator update: %w", err)
	}

	var creds []domain.WebauthnCredential
	if len(credsJSON) > 0 && string(credsJSON) != "[]" && string(credsJSON) != "null" {
		if err := json.Unmarshal(credsJSON, &creds); err != nil {
			return false, fmt.Errorf("failed to decode webauthn_credentials: %w", err)
		}
	}

	transitioned := false
	for i := range creds {
		if creds[i].ID == credentialID {
			if signCount > creds[i].Authenticator.SignCount {
				creds[i].Authenticator.SignCount = signCount
			}
			if cloneWarning {
				if !creds[i].Authenticator.CloneWarning {
					transitioned = true
				}
				creds[i].Authenticator.CloneWarning = true
			}
			break
		}
	}

	updatedJSON, err := marshalJSONOrDefault(creds, "[]")
	if err != nil {
		return false, fmt.Errorf("failed to encode webauthn_credentials: %w", err)
	}

	_, err = tx.Exec(ctx, `
		UPDATE users
		SET webauthn_credentials = $2::jsonb,
		    version = version + 1,
		    updated_at = $3
		WHERE id = $1
	`, id.String(), updatedJSON, time.Now().UTC())
	if err != nil {
		return false, fmt.Errorf("failed to update credential authenticator: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("failed to commit authenticator update: %w", err)
	}
	return transitioned, nil
}
