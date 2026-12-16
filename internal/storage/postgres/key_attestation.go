package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
)

// KeyAttestationStore implements storage.KeyAttestationStore using PostgreSQL.
type KeyAttestationStore struct {
	pool *pgxpool.Pool
}

const markKeyAttestedMaxTries = 32

func scanKeyAttestationRow(row pgx.Row) (domain.KeyAttestationRecord, int64, error) {
	var (
		recJSON       []byte
		revokedAt     *time.Time
		revokedReason string
		rev           int64
	)
	if err := row.Scan(&recJSON, &revokedAt, &revokedReason, &rev); err != nil {
		return domain.KeyAttestationRecord{}, 0, err
	}
	var rec domain.KeyAttestationRecord
	if err := json.Unmarshal(recJSON, &rec); err != nil {
		return domain.KeyAttestationRecord{}, 0, fmt.Errorf("decode key attestation: %w", err)
	}
	if revokedAt != nil {
		rec.RevokedAt = *revokedAt
		rec.RevokedReason = revokedReason
	}
	rec.Normalize()
	return rec, rev, nil
}

func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *KeyAttestationStore) MarkKeyAttested(ctx context.Context, rec *domain.KeyAttestationRecord) error {
	next := *rec
	next.Normalize()

	for try := 0; try < markKeyAttestedMaxTries; try++ {
		row := s.pool.QueryRow(ctx, `
			SELECT record, revoked_at, revoked_reason, rev
			FROM key_attestations
			WHERE key_thumbprint = $1
		`, rec.KeyThumbprint)
		cur, curRev, err := scanKeyAttestationRow(row)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: mark key attested: %v", storage.ErrDatabase, err)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			if next.CreatedAt.IsZero() {
				next.CreatedAt = time.Now().UTC()
			}
			recJSON, merr := json.Marshal(next)
			if merr != nil {
				return fmt.Errorf("%w: encode key attestation: %v", storage.ErrDatabase, merr)
			}
			_, ierr := s.pool.Exec(ctx, `
				INSERT INTO key_attestations (
					key_thumbprint, wallet_instance_id, tenant_id, chain_fingerprint,
					revoked_at, revoked_reason, record, rev
				) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, 1)
			`,
				next.KeyThumbprint,
				next.WalletInstanceID,
				string(next.TenantID),
				next.ChainFingerprint,
				nullableTime(next.RevokedAt),
				next.RevokedReason,
				recJSON,
			)
			if ierr == nil {
				rec.CreatedAt = next.CreatedAt
				return nil
			}
			if isUniqueViolation(ierr) {
				continue
			}
			return fmt.Errorf("%w: mark key attested: %v", storage.ErrDatabase, ierr)
		}

		if !next.Supersedes(&cur) {
			return nil
		}
		next.CreatedAt = cur.CreatedAt
		recJSON, merr := json.Marshal(next)
		if merr != nil {
			return fmt.Errorf("%w: encode key attestation: %v", storage.ErrDatabase, merr)
		}
		tag, uerr := s.pool.Exec(ctx, `
			UPDATE key_attestations
			SET wallet_instance_id = $2,
			    tenant_id = $3,
			    chain_fingerprint = $4,
			    revoked_at = $5,
			    revoked_reason = $6,
			    record = $7::jsonb,
			    rev = $8
			WHERE key_thumbprint = $1 AND rev = $9
		`,
			next.KeyThumbprint,
			next.WalletInstanceID,
			string(next.TenantID),
			next.ChainFingerprint,
			nullableTime(next.RevokedAt),
			next.RevokedReason,
			recJSON,
			curRev+1,
			curRev,
		)
		if uerr != nil {
			return fmt.Errorf("%w: mark key attested: %v", storage.ErrDatabase, uerr)
		}
		if tag.RowsAffected() == 1 {
			rec.CreatedAt = next.CreatedAt
			return nil
		}
	}
	return fmt.Errorf("%w: mark key attested: too much contention", storage.ErrDatabase)
}

func (s *KeyAttestationStore) GetByKeyThumbprint(ctx context.Context, thumbprint string) (*domain.KeyAttestationRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT record, revoked_at, revoked_reason, rev
		FROM key_attestations
		WHERE key_thumbprint = $1
	`, thumbprint)
	rec, _, err := scanKeyAttestationRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("%w: get key attestation: %v", storage.ErrDatabase, err)
	}
	return &rec, nil
}

func (s *KeyAttestationStore) MarkKeyRevoked(ctx context.Context, thumbprint, chainFingerprint, reason string, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE key_attestations
		SET revoked_at = $3,
		    revoked_reason = $4,
		    rev = rev + 1
		WHERE key_thumbprint = $1
		  AND chain_fingerprint = $2
		  AND revoked_at IS NULL
	`, thumbprint, chainFingerprint, at.UTC(), reason)
	if err != nil {
		return false, fmt.Errorf("%w: mark key revoked: %v", storage.ErrDatabase, err)
	}
	return tag.RowsAffected() == 1, nil
}

func (s *KeyAttestationStore) ReplaceKeyEvidence(ctx context.Context, rec *domain.KeyAttestationRecord, staleChainFingerprint string) (bool, error) {
	next := *rec
	next.Normalize()

	for try := 0; try < markKeyAttestedMaxTries; try++ {
		row := s.pool.QueryRow(ctx, `
			SELECT record, revoked_at, revoked_reason, rev
			FROM key_attestations
			WHERE key_thumbprint = $1
		`, rec.KeyThumbprint)
		cur, curRev, err := scanKeyAttestationRow(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("%w: replace key evidence: %v", storage.ErrDatabase, err)
		}
		if cur.ChainFingerprint != staleChainFingerprint {
			return false, nil
		}
		next.CreatedAt = cur.CreatedAt
		recJSON, merr := json.Marshal(next)
		if merr != nil {
			return false, fmt.Errorf("%w: encode key attestation: %v", storage.ErrDatabase, merr)
		}
		tag, uerr := s.pool.Exec(ctx, `
			UPDATE key_attestations
			SET wallet_instance_id = $2,
			    tenant_id = $3,
			    chain_fingerprint = $4,
			    revoked_at = $5,
			    revoked_reason = $6,
			    record = $7::jsonb,
			    rev = $8
			WHERE key_thumbprint = $1 AND rev = $9
		`,
			next.KeyThumbprint,
			next.WalletInstanceID,
			string(next.TenantID),
			next.ChainFingerprint,
			nullableTime(next.RevokedAt),
			next.RevokedReason,
			recJSON,
			curRev+1,
			curRev,
		)
		if uerr != nil {
			return false, fmt.Errorf("%w: replace key evidence: %v", storage.ErrDatabase, uerr)
		}
		if tag.RowsAffected() == 1 {
			rec.CreatedAt = next.CreatedAt
			return true, nil
		}
	}
	return false, fmt.Errorf("%w: replace key evidence: too much contention", storage.ErrDatabase)
}
