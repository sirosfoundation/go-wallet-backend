package as

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresSessionStore is a SessionStore backed by PostgreSQL so AS sessions
// survive restarts and are shared across replicas.
type PostgresSessionStore struct {
	pool *pgxpool.Pool
}

// NewPostgresSessionStore ensures the as_sessions table exists and returns a
// PostgreSQL-backed SessionStore.
func NewPostgresSessionStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresSessionStore, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("init postgres as_sessions table: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('go_wallet_backend_as_sessions_v1'))`); err != nil {
		return nil, fmt.Errorf("lock postgres as_sessions table: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS as_sessions (
			id         TEXT PRIMARY KEY,
			user_id    TEXT NOT NULL,
			did        TEXT NOT NULL DEFAULT '',
			tenant_id  TEXT NOT NULL,
			acr        TEXT NOT NULL DEFAULT '',
			max_tac    TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			revoked    BOOLEAN NOT NULL DEFAULT FALSE
		);
		CREATE INDEX IF NOT EXISTS idx_as_sessions_expires_at ON as_sessions (expires_at);
		CREATE INDEX IF NOT EXISTS idx_as_sessions_user_id ON as_sessions (user_id);
	`); err != nil {
		return nil, fmt.Errorf("create postgres as_sessions table: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit postgres as_sessions table: %w", err)
	}

	s := &PostgresSessionStore{pool: pool}
	go s.cleanupLoop(ctx)
	return s, nil
}

func (s *PostgresSessionStore) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, _ = s.pool.Exec(cctx, `DELETE FROM as_sessions WHERE expires_at <= $1`, time.Now().UTC())
			cancel()
		}
	}
}

func (s *PostgresSessionStore) Create(ctx context.Context, session *Session) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO as_sessions (id, user_id, did, tenant_id, acr, max_tac, created_at, expires_at, revoked)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`,
		HashSessionID(session.JTI),
		session.UserID,
		session.DID,
		session.TenantID,
		session.ACR,
		string(session.MaxTAC),
		session.CreatedAt.UTC(),
		session.ExpiresAt.UTC(),
		session.Revoked,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("session %s already exists", session.JTI)
		}
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

func (s *PostgresSessionStore) Get(ctx context.Context, jti string) (*Session, error) {
	var (
		sess   Session
		maxTAC string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT user_id, did, tenant_id, acr, max_tac, created_at, expires_at, revoked
		FROM as_sessions
		WHERE id = $1
	`, HashSessionID(jti)).Scan(
		&sess.UserID,
		&sess.DID,
		&sess.TenantID,
		&sess.ACR,
		&maxTAC,
		&sess.CreatedAt,
		&sess.ExpiresAt,
		&sess.Revoked,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get session: %w", err)
	}
	sess.JTI = jti
	sess.MaxTAC = TAC(maxTAC)
	return &sess, nil
}

func (s *PostgresSessionStore) Revoke(ctx context.Context, jti string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE as_sessions SET revoked = TRUE WHERE id = $1`, HashSessionID(jti))
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *PostgresSessionStore) Delete(ctx context.Context, jti string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM as_sessions WHERE id = $1`, HashSessionID(jti)); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func (s *PostgresSessionStore) DeleteByUser(ctx context.Context, userID string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE as_sessions SET revoked = TRUE WHERE user_id = $1 AND revoked = FALSE`, userID); err != nil {
		return fmt.Errorf("revoke sessions for user: %w", err)
	}
	return nil
}
