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

// InviteStore implements storage.InviteStore using PostgreSQL.
type InviteStore struct {
	pool *pgxpool.Pool
}

const inviteSelectCols = `id, tenant_id, code, status, metadata, used_by, expires_at, created_at, updated_at`

func scanInvite(row pgx.Row) (*domain.Invite, error) {
	var (
		inv      domain.Invite
		tid      string
		status   string
		metadata []byte
		usedBy   *string
	)
	err := row.Scan(
		&inv.ID,
		&tid,
		&inv.Code,
		&status,
		&metadata,
		&usedBy,
		&inv.ExpiresAt,
		&inv.CreatedAt,
		&inv.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan invite: %w", err)
	}
	inv.TenantID = domain.TenantID(tid)
	inv.Status = domain.InviteStatus(status)
	if len(metadata) > 0 {
		inv.Metadata = json.RawMessage(metadata)
	}
	if usedBy != nil {
		uid := domain.UserIDFromString(*usedBy)
		inv.UsedBy = &uid
	}
	return &inv, nil
}

func nullableUserID(u *domain.UserID) *string {
	if u == nil {
		return nil
	}
	s := u.String()
	return &s
}

func nullableJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return nil
	}
	return raw
}

func (s *InviteStore) Create(ctx context.Context, invite *domain.Invite) error {
	now := time.Now().UTC()
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = now
	}
	if invite.UpdatedAt.IsZero() {
		invite.UpdatedAt = now
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO invites (id, tenant_id, code, status, metadata, used_by, expires_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9)
	`,
		invite.ID,
		string(invite.TenantID),
		invite.Code,
		string(invite.Status),
		nullableJSON(invite.Metadata),
		nullableUserID(invite.UsedBy),
		invite.ExpiresAt,
		invite.CreatedAt,
		invite.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create invite: %w", err)
	}
	return nil
}

func (s *InviteStore) GetByCode(ctx context.Context, tenantID domain.TenantID, code string) (*domain.Invite, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+inviteSelectCols+` FROM invites WHERE tenant_id = $1 AND code = $2`,
		string(tenantID), code)
	return scanInvite(row)
}

func (s *InviteStore) GetByID(ctx context.Context, id string) (*domain.Invite, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+inviteSelectCols+` FROM invites WHERE id = $1`, id)
	return scanInvite(row)
}

func (s *InviteStore) GetAllByTenant(ctx context.Context, tenantID domain.TenantID) ([]*domain.Invite, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+inviteSelectCols+`
		FROM invites
		WHERE tenant_id = $1
		ORDER BY created_at DESC
	`, string(tenantID))
	if err != nil {
		return nil, fmt.Errorf("failed to list invites: %w", err)
	}
	defer rows.Close()

	var invites []*domain.Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		invites = append(invites, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate invites: %w", err)
	}
	return invites, nil
}

func (s *InviteStore) MarkCompleted(ctx context.Context, tenantID domain.TenantID, code string, usedBy domain.UserID) error {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE invites
		SET status = $4, used_by = $5, updated_at = $3
		WHERE tenant_id = $1 AND code = $2 AND status = $6 AND expires_at > $3
	`,
		string(tenantID),
		code,
		now,
		string(domain.InviteStatusCompleted),
		usedBy.String(),
		string(domain.InviteStatusActive),
	)
	if err != nil {
		return fmt.Errorf("failed to mark invite completed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *InviteStore) Update(ctx context.Context, invite *domain.Invite) error {
	invite.UpdatedAt = time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE invites
		SET tenant_id = $2, code = $3, status = $4, metadata = $5::jsonb,
		    used_by = $6, expires_at = $7, updated_at = $8
		WHERE id = $1
	`,
		invite.ID,
		string(invite.TenantID),
		invite.Code,
		string(invite.Status),
		nullableJSON(invite.Metadata),
		nullableUserID(invite.UsedBy),
		invite.ExpiresAt,
		invite.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to update invite: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *InviteStore) Delete(ctx context.Context, tenantID domain.TenantID, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM invites WHERE id = $1 AND tenant_id = $2`, id, string(tenantID))
	if err != nil {
		return fmt.Errorf("failed to delete invite: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *InviteStore) ClearUsedBy(ctx context.Context, userID domain.UserID) error {
	_, err := s.pool.Exec(ctx, `UPDATE invites SET used_by = NULL WHERE used_by = $1`, userID.String())
	if err != nil {
		return fmt.Errorf("failed to clear used_by for user: %w", err)
	}
	return nil
}
