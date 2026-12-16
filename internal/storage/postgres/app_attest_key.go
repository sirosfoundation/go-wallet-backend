package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
)

// AppAttestKeyStore implements storage.AppAttestKeyStore using PostgreSQL.
type AppAttestKeyStore struct {
	pool *pgxpool.Pool
}

func (s *AppAttestKeyStore) Create(ctx context.Context, rec *domain.AppAttestKeyRecord) error {
	created := rec.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO app_attest_keys (
			key_id, public_key, counter, environment, app_id, chain_verified,
			tenant_id, user_id, wallet_instance_id, status, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
	`,
		rec.KeyID,
		rec.PublicKey,
		int64(rec.Counter),
		string(rec.Environment),
		rec.AppID,
		rec.ChainVerified,
		string(rec.TenantID),
		nullableUserID(rec.UserID),
		rec.WalletInstanceID,
		string(rec.Status),
		created,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("%w: create app attest key: %v", storage.ErrDatabase, err)
	}
	return nil
}

func (s *AppAttestKeyStore) Get(ctx context.Context, keyID string) (*domain.AppAttestKeyRecord, error) {
	var (
		rec     domain.AppAttestKeyRecord
		counter int64
		env     string
		tid     string
		uid     *string
		status  string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT key_id, public_key, counter, environment, app_id, chain_verified,
		       tenant_id, user_id, wallet_instance_id, status, created_at, updated_at
		FROM app_attest_keys
		WHERE key_id = $1
	`, keyID).Scan(
		&rec.KeyID,
		&rec.PublicKey,
		&counter,
		&env,
		&rec.AppID,
		&rec.ChainVerified,
		&tid,
		&uid,
		&rec.WalletInstanceID,
		&status,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("%w: get app attest key: %v", storage.ErrDatabase, err)
	}
	if counter < 0 {
		counter = 0
	}
	if counter > int64(^uint32(0)) {
		counter = int64(^uint32(0))
	}
	rec.Counter = uint32(counter)
	rec.Environment = domain.AppAttestEnvironment(env)
	rec.TenantID = domain.TenantID(tid)
	if uid != nil {
		u := domain.UserIDFromString(*uid)
		rec.UserID = &u
	}
	rec.Status = domain.AppAttestKeyStatus(status)
	return &rec, nil
}

func (s *AppAttestKeyStore) AdvanceCounter(ctx context.Context, keyID string, next uint32) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE app_attest_keys
		SET counter = $2, updated_at = $3
		WHERE key_id = $1 AND status = $4 AND counter < $2
	`, keyID, int64(next), time.Now().UTC(), string(domain.AppAttestKeyActive))
	if err != nil {
		return fmt.Errorf("%w: advance app attest counter: %v", storage.ErrDatabase, err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if cerr := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM app_attest_keys WHERE key_id = $1)`, keyID).Scan(&exists); cerr != nil {
		return fmt.Errorf("%w: advance app attest counter: %v", storage.ErrDatabase, cerr)
	}
	if !exists {
		return storage.ErrNotFound
	}
	return storage.ErrCounterNotAdvanced
}

func (s *AppAttestKeyStore) Revoke(ctx context.Context, keyID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE app_attest_keys
		SET status = $2, updated_at = $3
		WHERE key_id = $1
	`, keyID, string(domain.AppAttestKeyRevoked), time.Now().UTC())
	if err != nil {
		return fmt.Errorf("%w: revoke app attest key: %v", storage.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}
