package service

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type postgresPoolProvider interface {
	PGXPool() *pgxpool.Pool
}

// postgresRevocationStore is a RevocationStore shared by every process using
// the same PostgreSQL database, surviving restarts.
type postgresRevocationStore struct {
	pool *pgxpool.Pool
}

// NewPostgresRevocationStore ensures the revocation tables exist and returns a
// PostgreSQL-backed RevocationStore.
func NewPostgresRevocationStore(ctx context.Context, pool *pgxpool.Pool) (RevocationStore, error) {
	ctx, cancel := context.WithTimeout(ctx, RevocationInitTimeout)
	defer cancel()

	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("init postgres revocation tables: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('go_wallet_backend_revocation_v1'))`); err != nil {
		return nil, fmt.Errorf("lock postgres revocation tables: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS revoked_tokens (
			jti        TEXT PRIMARY KEY,
			expires_at TIMESTAMPTZ NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens (expires_at);
		CREATE TABLE IF NOT EXISTS revoked_users (
			user_id    TEXT PRIMARY KEY,
			revoked_at TIMESTAMPTZ NOT NULL
		);
	`); err != nil {
		return nil, fmt.Errorf("create postgres revocation tables: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit postgres revocation tables: %w", err)
	}
	return &postgresRevocationStore{pool: pool}, nil
}

// Add records jti until expiry. Re-adding never shortens an existing entry.
func (s *postgresRevocationStore) Add(ctx context.Context, jti string, expiry time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, revocationOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO revoked_tokens (jti, expires_at)
		VALUES ($1, $2)
		ON CONFLICT (jti) DO UPDATE
		SET expires_at = GREATEST(revoked_tokens.expires_at, EXCLUDED.expires_at)
	`, jti, expiry.UTC())
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

func (s *postgresRevocationStore) Has(ctx context.Context, jti string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, revocationOpTimeout)
	defer cancel()
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM revoked_tokens WHERE jti = $1 AND expires_at > $2)
	`, jti, time.Now().UTC()).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check token revocation: %w", err)
	}
	return exists, nil
}

func (s *postgresRevocationStore) Remove(ctx context.Context, jti string) error {
	ctx, cancel := context.WithTimeout(ctx, revocationOpTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `DELETE FROM revoked_tokens WHERE jti = $1`, jti); err != nil {
		return fmt.Errorf("remove token revocation: %w", err)
	}
	return nil
}

func (s *postgresRevocationStore) RevokeUser(ctx context.Context, userID string) error {
	ctx, cancel := context.WithTimeout(ctx, revocationOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO revoked_users (user_id, revoked_at)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO NOTHING
	`, userID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("revoke user: %w", err)
	}
	return nil
}

func (s *postgresRevocationStore) IsUserRevoked(ctx context.Context, userID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, revocationOpTimeout)
	defer cancel()
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM revoked_users WHERE user_id = $1)
	`, userID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check user revocation: %w", err)
	}
	return exists, nil
}
