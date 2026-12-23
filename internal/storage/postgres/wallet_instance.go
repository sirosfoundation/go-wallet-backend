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

// WalletInstanceStore implements storage.WalletInstanceStore using PostgreSQL.
type WalletInstanceStore struct {
	pool *pgxpool.Pool
}

const walletInstanceSelectCols = `id, tenant_id, user_id, status, wscd_type, credential_id, r2ps_client_id, device_info, attestation_source, verified_app_id, security_properties, last_attested_at, attestation_count, created_at, updated_at, deactivated_at, deactivation_reason`

func scanWalletInstance(row pgx.Row) (*domain.WalletInstance, error) {
	var (
		inst       domain.WalletInstance
		tid        string
		userID     *string
		status     string
		wscdType   string
		deviceJSON []byte
		secJSON    []byte
	)
	err := row.Scan(
		&inst.ID,
		&tid,
		&userID,
		&status,
		&wscdType,
		&inst.CredentialID,
		&inst.R2PSClientID,
		&deviceJSON,
		&inst.AttestationSource,
		&inst.VerifiedAppID,
		&secJSON,
		&inst.LastAttestedAt,
		&inst.AttestationCount,
		&inst.CreatedAt,
		&inst.UpdatedAt,
		&inst.DeactivatedAt,
		&inst.DeactivationReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("%w: scan wallet instance: %v", storage.ErrDatabase, err)
	}
	inst.TenantID = domain.TenantID(tid)
	inst.Status = domain.InstanceStatus(status)
	inst.WSCDType = domain.WSCDType(wscdType)
	if userID != nil {
		uid := domain.UserIDFromString(*userID)
		inst.UserID = &uid
	}
	if len(deviceJSON) > 0 {
		var di domain.DeviceInfo
		if err := json.Unmarshal(deviceJSON, &di); err != nil {
			return nil, fmt.Errorf("%w: decode device_info: %v", storage.ErrDatabase, err)
		}
		inst.DeviceInfo = &di
	}
	if len(secJSON) > 0 {
		var sp domain.SecurityProperties
		if err := json.Unmarshal(secJSON, &sp); err != nil {
			return nil, fmt.Errorf("%w: decode security_properties: %v", storage.ErrDatabase, err)
		}
		inst.SecurityProperties = &sp
	}
	return &inst, nil
}

func (s *WalletInstanceStore) Upsert(ctx context.Context, instance *domain.WalletInstance) error {
	var deviceJSON, secJSON []byte
	var err error
	if instance.DeviceInfo != nil {
		deviceJSON, err = json.Marshal(instance.DeviceInfo)
		if err != nil {
			return fmt.Errorf("%w: encode device_info: %v", storage.ErrDatabase, err)
		}
	}
	if instance.SecurityProperties != nil {
		secJSON, err = json.Marshal(instance.SecurityProperties)
		if err != nil {
			return fmt.Errorf("%w: encode security_properties: %v", storage.ErrDatabase, err)
		}
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO wallet_instances (
			id, tenant_id, user_id, status, wscd_type, credential_id, r2ps_client_id,
			device_info, attestation_source, verified_app_id, security_properties,
			last_attested_at, attestation_count, created_at, updated_at,
			deactivated_at, deactivation_reason
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8::jsonb, $9, $10, $11::jsonb,
			$12, 1, $13, $14,
			$15, $16
		)
		ON CONFLICT (id) DO UPDATE SET
			tenant_id = EXCLUDED.tenant_id,
			attestation_source = EXCLUDED.attestation_source,
			verified_app_id = EXCLUDED.verified_app_id,
			last_attested_at = EXCLUDED.last_attested_at,
			updated_at = EXCLUDED.updated_at,
			attestation_count = wallet_instances.attestation_count + 1,
			wscd_type = CASE WHEN EXCLUDED.wscd_type <> '' THEN EXCLUDED.wscd_type ELSE wallet_instances.wscd_type END,
			user_id = COALESCE(EXCLUDED.user_id, wallet_instances.user_id),
			device_info = COALESCE(EXCLUDED.device_info, wallet_instances.device_info)
	`,
		instance.ID,
		string(instance.TenantID),
		nullableUserID(instance.UserID),
		string(instance.Status),
		string(instance.WSCDType),
		instance.CredentialID,
		instance.R2PSClientID,
		deviceJSON,
		instance.AttestationSource,
		instance.VerifiedAppID,
		secJSON,
		instance.LastAttestedAt,
		instance.CreatedAt,
		instance.UpdatedAt,
		instance.DeactivatedAt,
		instance.DeactivationReason,
	)
	if err != nil {
		return fmt.Errorf("%w: upsert wallet instance: %v", storage.ErrDatabase, err)
	}
	return nil
}

func (s *WalletInstanceStore) GetByID(ctx context.Context, id string) (*domain.WalletInstance, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+walletInstanceSelectCols+` FROM wallet_instances WHERE id = $1`, id)
	return scanWalletInstance(row)
}

func (s *WalletInstanceStore) GetAllByTenant(ctx context.Context, tenantID domain.TenantID) ([]*domain.WalletInstance, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+walletInstanceSelectCols+` FROM wallet_instances WHERE tenant_id = $1`, string(tenantID))
	if err != nil {
		return nil, fmt.Errorf("%w: list wallet instances: %v", storage.ErrDatabase, err)
	}
	defer rows.Close()

	var instances []*domain.WalletInstance
	for rows.Next() {
		inst, err := scanWalletInstance(rows)
		if err != nil {
			return nil, err
		}
		instances = append(instances, inst)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate wallet instances: %v", storage.ErrDatabase, err)
	}
	return instances, nil
}

func (s *WalletInstanceStore) GetByUser(ctx context.Context, tenantID domain.TenantID, userID domain.UserID) ([]*domain.WalletInstance, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+walletInstanceSelectCols+`
		FROM wallet_instances
		WHERE tenant_id = $1 AND user_id = $2
	`, string(tenantID), userID.String())
	if err != nil {
		return nil, fmt.Errorf("%w: list wallet instances by user: %v", storage.ErrDatabase, err)
	}
	defer rows.Close()

	var instances []*domain.WalletInstance
	for rows.Next() {
		inst, err := scanWalletInstance(rows)
		if err != nil {
			return nil, err
		}
		instances = append(instances, inst)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate wallet instances: %v", storage.ErrDatabase, err)
	}
	return instances, nil
}

func (s *WalletInstanceStore) UpdateStatus(ctx context.Context, id string, status domain.InstanceStatus, reason string) error {
	now := time.Now().UTC()

	var (
		allowedFrom  []string
		deactivated  *time.Time
		storedReason string
	)
	switch status {
	case domain.InstanceStatusActive:
		allowedFrom = []string{string(domain.InstanceStatusSuspended)}
		deactivated = nil
		storedReason = ""
	case domain.InstanceStatusSuspended:
		allowedFrom = []string{string(domain.InstanceStatusActive)}
		deactivated = &now
		storedReason = reason
	case domain.InstanceStatusRevoked:
		allowedFrom = []string{string(domain.InstanceStatusActive), string(domain.InstanceStatusSuspended)}
		deactivated = &now
		storedReason = reason
	default:
		return fmt.Errorf("%w: unknown wallet instance status %q", domain.ErrInvalidStatusTransition, status)
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE wallet_instances
		SET status = $2,
		    deactivation_reason = $3,
		    deactivated_at = $4,
		    updated_at = $5
		WHERE id = $1 AND status = ANY($6)
	`, id, string(status), storedReason, deactivated, now, allowedFrom)
	if err != nil {
		return fmt.Errorf("%w: update wallet instance status: %v", storage.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if cerr := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wallet_instances WHERE id = $1)`, id).Scan(&exists); cerr != nil || !exists {
			return storage.ErrNotFound
		}
		return domain.ErrInvalidStatusTransition
	}
	return nil
}

func (s *WalletInstanceStore) IncrementAttestation(ctx context.Context, id string) error {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE wallet_instances
		SET attestation_count = attestation_count + 1,
		    last_attested_at = $2,
		    updated_at = $2
		WHERE id = $1
	`, id, now)
	if err != nil {
		return fmt.Errorf("%w: increment attestation: %v", storage.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *WalletInstanceStore) Delete(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM wallet_instances WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("%w: delete wallet instance: %v", storage.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}
