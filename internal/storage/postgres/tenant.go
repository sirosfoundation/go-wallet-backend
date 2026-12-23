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

// TenantStore implements storage.TenantStore using PostgreSQL.
type TenantStore struct {
	pool *pgxpool.Pool
}

func scanTenant(row pgx.Row) (*domain.Tenant, error) {
	var (
		id        string
		t         domain.Tenant
		trustJSON []byte
		oidcJSON  []byte
	)
	err := row.Scan(
		&id,
		&t.Name,
		&t.DisplayName,
		&t.Enabled,
		&t.RequireInvite,
		&trustJSON,
		&oidcJSON,
		&t.CreatedAt,
		&t.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan tenant: %w", err)
	}
	t.ID = domain.TenantID(id)
	if len(trustJSON) > 0 {
		if err := json.Unmarshal(trustJSON, &t.TrustConfig); err != nil {
			return nil, fmt.Errorf("failed to decode trust_config: %w", err)
		}
	}
	if len(oidcJSON) > 0 {
		if err := json.Unmarshal(oidcJSON, &t.OIDCGate); err != nil {
			return nil, fmt.Errorf("failed to decode oidc_gate: %w", err)
		}
	}
	return &t, nil
}

const tenantSelectCols = `id, name, display_name, enabled, require_invite, trust_config, oidc_gate, created_at, updated_at`

func (s *TenantStore) Create(ctx context.Context, tenant *domain.Tenant) error {
	now := time.Now().UTC()
	tenant.CreatedAt = now
	tenant.UpdatedAt = now

	trustJSON, err := marshalJSONOrDefault(tenant.TrustConfig, "{}")
	if err != nil {
		return fmt.Errorf("failed to encode trust_config: %w", err)
	}
	oidcJSON, err := marshalJSONOrDefault(tenant.OIDCGate, "{}")
	if err != nil {
		return fmt.Errorf("failed to encode oidc_gate: %w", err)
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO tenants (id, name, display_name, enabled, require_invite, trust_config, oidc_gate, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9)
	`,
		string(tenant.ID),
		tenant.Name,
		tenant.DisplayName,
		tenant.Enabled,
		tenant.RequireInvite,
		trustJSON,
		oidcJSON,
		tenant.CreatedAt,
		tenant.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create tenant: %w", err)
	}
	return nil
}

func (s *TenantStore) GetByID(ctx context.Context, id domain.TenantID) (*domain.Tenant, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+tenantSelectCols+` FROM tenants WHERE id = $1`, string(id))
	return scanTenant(row)
}

func (s *TenantStore) queryTenants(ctx context.Context, query string, args ...any) ([]*domain.Tenant, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query tenants: %w", err)
	}
	defer rows.Close()

	tenants := make([]*domain.Tenant, 0)
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		tenants = append(tenants, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate tenants: %w", err)
	}
	return tenants, nil
}

func (s *TenantStore) GetAll(ctx context.Context) ([]*domain.Tenant, error) {
	return s.queryTenants(ctx, `SELECT `+tenantSelectCols+` FROM tenants`)
}

func (s *TenantStore) GetAllEnabled(ctx context.Context) ([]*domain.Tenant, error) {
	return s.queryTenants(ctx, `SELECT `+tenantSelectCols+` FROM tenants WHERE enabled = TRUE`)
}

func (s *TenantStore) Update(ctx context.Context, tenant *domain.Tenant) error {
	tenant.UpdatedAt = time.Now().UTC()
	trustJSON, err := marshalJSONOrDefault(tenant.TrustConfig, "{}")
	if err != nil {
		return fmt.Errorf("failed to encode trust_config: %w", err)
	}
	oidcJSON, err := marshalJSONOrDefault(tenant.OIDCGate, "{}")
	if err != nil {
		return fmt.Errorf("failed to encode oidc_gate: %w", err)
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE tenants
		SET name = $2, display_name = $3, enabled = $4, require_invite = $5,
		    trust_config = $6::jsonb, oidc_gate = $7::jsonb, updated_at = $8
		WHERE id = $1
	`,
		string(tenant.ID),
		tenant.Name,
		tenant.DisplayName,
		tenant.Enabled,
		tenant.RequireInvite,
		trustJSON,
		oidcJSON,
		tenant.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to update tenant: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *TenantStore) Delete(ctx context.Context, id domain.TenantID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, string(id))
	if err != nil {
		return fmt.Errorf("failed to delete tenant: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// UserTenantStore implements storage.UserTenantStore using PostgreSQL.
type UserTenantStore struct {
	pool *pgxpool.Pool
}

func (s *UserTenantStore) AddMembership(ctx context.Context, membership *domain.UserTenantMembership) error {
	membership.CreatedAt = time.Now().UTC()
	role := membership.Role
	if role == "" {
		role = domain.TenantRoleUser
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO user_tenants (user_id, tenant_id, role, created_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id
	`, membership.UserID.String(), string(membership.TenantID), role, membership.CreatedAt).Scan(&membership.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to add membership: %w", err)
	}
	return nil
}

func (s *UserTenantStore) RemoveMembership(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_tenants WHERE user_id = $1 AND tenant_id = $2`,
		userID.String(), string(tenantID))
	if err != nil {
		return fmt.Errorf("failed to remove membership: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *UserTenantStore) GetUserTenants(ctx context.Context, userID domain.UserID) ([]domain.TenantID, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1`, userID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get user tenants: %w", err)
	}
	defer rows.Close()

	tenantIDs := make([]domain.TenantID, 0)
	for rows.Next() {
		var tid string
		if err := rows.Scan(&tid); err != nil {
			return nil, fmt.Errorf("failed to scan tenant_id: %w", err)
		}
		tenantIDs = append(tenantIDs, domain.TenantID(tid))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate user tenants: %w", err)
	}
	return tenantIDs, nil
}

func (s *UserTenantStore) GetTenantUsers(ctx context.Context, tenantID domain.TenantID) ([]domain.UserID, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_id FROM user_tenants WHERE tenant_id = $1`, string(tenantID))
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant users: %w", err)
	}
	defer rows.Close()

	userIDs := make([]domain.UserID, 0)
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("failed to scan user_id: %w", err)
		}
		userIDs = append(userIDs, domain.UserIDFromString(uid))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate tenant users: %w", err)
	}
	return userIDs, nil
}

func (s *UserTenantStore) IsMember(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = $2)
	`, userID.String(), string(tenantID)).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check membership: %w", err)
	}
	return exists, nil
}

func (s *UserTenantStore) GetMembership(ctx context.Context, userID domain.UserID, tenantID domain.TenantID) (*domain.UserTenantMembership, error) {
	var (
		m   domain.UserTenantMembership
		uid string
		tid string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id, user_id, tenant_id, role, created_at
		FROM user_tenants
		WHERE user_id = $1 AND tenant_id = $2
	`, userID.String(), string(tenantID)).Scan(&m.ID, &uid, &tid, &m.Role, &m.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to get membership: %w", err)
	}
	m.UserID = domain.UserIDFromString(uid)
	m.TenantID = domain.TenantID(tid)
	return &m, nil
}
