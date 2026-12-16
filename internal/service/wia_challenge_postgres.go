package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

// postgresWIAChallengeStore implements WIAChallengeStore using PostgreSQL.
type postgresWIAChallengeStore struct {
	pool             *pgxpool.Pool
	maxSize          int
	maxSizePerTenant int
}

// NewPostgresWIAChallengeStore ensures the wia_challenges table exists and
// returns a PostgreSQL-backed WIAChallengeStore.
func NewPostgresWIAChallengeStore(ctx context.Context, pool *pgxpool.Pool, maxSize, maxSizePerTenant int) (*postgresWIAChallengeStore, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("init postgres wia_challenges table: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('go_wallet_backend_wia_challenges_v1'))`); err != nil {
		return nil, fmt.Errorf("lock postgres wia_challenges table: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS wia_challenges (
			challenge  TEXT PRIMARY KEY,
			tenant_id  TEXT NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_wia_challenges_expires_at ON wia_challenges (expires_at);
		CREATE INDEX IF NOT EXISTS idx_wia_challenges_tenant_expires ON wia_challenges (tenant_id, expires_at);
	`); err != nil {
		return nil, fmt.Errorf("create postgres wia_challenges table: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit postgres wia_challenges table: %w", err)
	}

	return &postgresWIAChallengeStore{
		pool:             pool,
		maxSize:          maxSize,
		maxSizePerTenant: maxSizePerTenant,
	}, nil
}

func (s *postgresWIAChallengeStore) Put(ctx context.Context, tenantID domain.TenantID, challenge string, expiresAt time.Time) (bool, error) {
	now := time.Now().UTC()

	// Opportunistically clean expired rows so table stays bounded without a
	// background sweeper.
	_, _ = s.pool.Exec(ctx, `DELETE FROM wia_challenges WHERE expires_at <= $1`, now)

	var count int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM wia_challenges WHERE expires_at > $1`, now).Scan(&count); err != nil {
		return false, err
	}
	if count >= int64(s.maxSize) {
		return false, nil
	}

	if s.maxSizePerTenant > 0 {
		var tenantCount int64
		if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM wia_challenges WHERE tenant_id = $1 AND expires_at > $2`,
			string(tenantID), now).Scan(&tenantCount); err != nil {
			return false, err
		}
		if tenantCount >= int64(s.maxSizePerTenant) {
			return false, nil
		}
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO wia_challenges (challenge, tenant_id, expires_at)
		VALUES ($1, $2, $3)
	`, challenge, string(tenantID), expiresAt.UTC())
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *postgresWIAChallengeStore) Consume(ctx context.Context, challenge string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM wia_challenges
		WHERE challenge = $1 AND expires_at > $2
	`, challenge, time.Now().UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *postgresWIAChallengeStore) Len(ctx context.Context) (int, error) {
	var count int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM wia_challenges WHERE expires_at > $1`, time.Now().UTC()).Scan(&count); err != nil {
		return 0, err
	}
	return int(count), nil
}
