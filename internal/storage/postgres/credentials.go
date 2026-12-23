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

// CredentialStore implements storage.CredentialStore using PostgreSQL.
type CredentialStore struct {
	pool *pgxpool.Pool
}

const credentialSelectCols = `id, tenant_id, holder_did, credential_identifier, credential, format, credential_configuration_id, credential_issuer_identifier, instance_id, sig_count, created_at, updated_at`

func scanCredential(row pgx.Row) (*domain.VerifiableCredential, error) {
	var (
		c      domain.VerifiableCredential
		tid    string
		format string
	)
	err := row.Scan(
		&c.ID,
		&tid,
		&c.HolderDID,
		&c.CredentialIdentifier,
		&c.Credential,
		&format,
		&c.CredentialConfigurationID,
		&c.CredentialIssuerIdentifier,
		&c.InstanceID,
		&c.SigCount,
		&c.CreatedAt,
		&c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan credential: %w", err)
	}
	c.TenantID = domain.TenantID(tid)
	c.Format = domain.CredentialFormat(format)
	return &c, nil
}

func (s *CredentialStore) Create(ctx context.Context, credential *domain.VerifiableCredential) error {
	now := time.Now().UTC()
	credential.CreatedAt = now
	credential.UpdatedAt = now

	err := s.pool.QueryRow(ctx, `
		INSERT INTO credentials (
			tenant_id, holder_did, credential_identifier, credential, format,
			credential_configuration_id, credential_issuer_identifier,
			instance_id, sig_count, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id
	`,
		string(credential.TenantID),
		credential.HolderDID,
		credential.CredentialIdentifier,
		credential.Credential,
		string(credential.Format),
		credential.CredentialConfigurationID,
		credential.CredentialIssuerIdentifier,
		credential.InstanceID,
		credential.SigCount,
		credential.CreatedAt,
		credential.UpdatedAt,
	).Scan(&credential.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create credential: %w", err)
	}
	return nil
}

func (s *CredentialStore) GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.VerifiableCredential, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+credentialSelectCols+` FROM credentials WHERE id = $1 AND tenant_id = $2`,
		id, string(tenantID))
	return scanCredential(row)
}

func (s *CredentialStore) GetByIdentifier(ctx context.Context, tenantID domain.TenantID, holderDID, credentialIdentifier string) (*domain.VerifiableCredential, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+credentialSelectCols+`
		FROM credentials
		WHERE tenant_id = $1 AND holder_did = $2 AND credential_identifier = $3
	`, string(tenantID), holderDID, credentialIdentifier)
	return scanCredential(row)
}

func (s *CredentialStore) GetAllByHolder(ctx context.Context, tenantID domain.TenantID, holderDID string) ([]*domain.VerifiableCredential, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+credentialSelectCols+`
		FROM credentials
		WHERE tenant_id = $1 AND holder_did = $2
	`, string(tenantID), holderDID)
	if err != nil {
		return nil, fmt.Errorf("failed to get credentials: %w", err)
	}
	defer rows.Close()

	creds := make([]*domain.VerifiableCredential, 0)
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		creds = append(creds, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate credentials: %w", err)
	}
	return creds, nil
}

func (s *CredentialStore) Update(ctx context.Context, credential *domain.VerifiableCredential) error {
	credential.UpdatedAt = time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE credentials
		SET tenant_id = $2, holder_did = $3, credential_identifier = $4,
		    credential = $5, format = $6, credential_configuration_id = $7,
		    credential_issuer_identifier = $8, instance_id = $9, sig_count = $10,
		    updated_at = $11
		WHERE id = $1
	`,
		credential.ID,
		string(credential.TenantID),
		credential.HolderDID,
		credential.CredentialIdentifier,
		credential.Credential,
		string(credential.Format),
		credential.CredentialConfigurationID,
		credential.CredentialIssuerIdentifier,
		credential.InstanceID,
		credential.SigCount,
		credential.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to update credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *CredentialStore) Delete(ctx context.Context, tenantID domain.TenantID, holderDID, credentialIdentifier string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM credentials
		WHERE tenant_id = $1 AND holder_did = $2 AND credential_identifier = $3
	`, string(tenantID), holderDID, credentialIdentifier)
	if err != nil {
		return fmt.Errorf("failed to delete credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// PresentationStore implements storage.PresentationStore using PostgreSQL.
type PresentationStore struct {
	pool *pgxpool.Pool
}

const presentationSelectCols = `id, tenant_id, holder_did, presentation_identifier, presentation, presentation_submission, included_vc_identifiers, audience, issuance_date`

func scanPresentation(row pgx.Row) (*domain.VerifiablePresentation, error) {
	var (
		p   domain.VerifiablePresentation
		tid string
	)
	err := row.Scan(
		&p.ID,
		&tid,
		&p.HolderDID,
		&p.PresentationIdentifier,
		&p.Presentation,
		&p.PresentationSubmission,
		&p.IncludedVerifiableCredentialIdentifiers,
		&p.Audience,
		&p.IssuanceDate,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan presentation: %w", err)
	}
	p.TenantID = domain.TenantID(tid)
	return &p, nil
}

func (s *PresentationStore) Create(ctx context.Context, presentation *domain.VerifiablePresentation) error {
	if presentation.IssuanceDate.IsZero() {
		presentation.IssuanceDate = time.Now().UTC()
	}
	vcIDs := presentation.IncludedVerifiableCredentialIdentifiers
	if vcIDs == nil {
		vcIDs = []string{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO presentations (
			tenant_id, holder_did, presentation_identifier, presentation,
			presentation_submission, included_vc_identifiers, audience, issuance_date
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`,
		string(presentation.TenantID),
		presentation.HolderDID,
		presentation.PresentationIdentifier,
		presentation.Presentation,
		presentation.PresentationSubmission,
		vcIDs,
		presentation.Audience,
		presentation.IssuanceDate,
	).Scan(&presentation.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create presentation: %w", err)
	}
	return nil
}

func (s *PresentationStore) GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.VerifiablePresentation, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+presentationSelectCols+` FROM presentations WHERE id = $1 AND tenant_id = $2`,
		id, string(tenantID))
	return scanPresentation(row)
}

func (s *PresentationStore) GetByIdentifier(ctx context.Context, tenantID domain.TenantID, holderDID, presentationIdentifier string) (*domain.VerifiablePresentation, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+presentationSelectCols+`
		FROM presentations
		WHERE tenant_id = $1 AND holder_did = $2 AND presentation_identifier = $3
	`, string(tenantID), holderDID, presentationIdentifier)
	return scanPresentation(row)
}

func (s *PresentationStore) GetAllByHolder(ctx context.Context, tenantID domain.TenantID, holderDID string) ([]*domain.VerifiablePresentation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+presentationSelectCols+`
		FROM presentations
		WHERE tenant_id = $1 AND holder_did = $2
	`, string(tenantID), holderDID)
	if err != nil {
		return nil, fmt.Errorf("failed to get presentations: %w", err)
	}
	defer rows.Close()

	presentations := make([]*domain.VerifiablePresentation, 0)
	for rows.Next() {
		p, err := scanPresentation(rows)
		if err != nil {
			return nil, err
		}
		presentations = append(presentations, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate presentations: %w", err)
	}
	return presentations, nil
}

func (s *PresentationStore) DeleteByCredentialID(ctx context.Context, tenantID domain.TenantID, holderDID, credentialID string) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM presentations
		WHERE tenant_id = $1 AND holder_did = $2 AND $3 = ANY(included_vc_identifiers)
	`, string(tenantID), holderDID, credentialID)
	if err != nil {
		return fmt.Errorf("failed to delete presentations: %w", err)
	}
	return nil
}

func (s *PresentationStore) Delete(ctx context.Context, tenantID domain.TenantID, holderDID, presentationIdentifier string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM presentations
		WHERE tenant_id = $1 AND holder_did = $2 AND presentation_identifier = $3
	`, string(tenantID), holderDID, presentationIdentifier)
	if err != nil {
		return fmt.Errorf("failed to delete presentation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}
