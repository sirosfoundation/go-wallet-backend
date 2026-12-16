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

// ChallengeStore implements storage.ChallengeStore using PostgreSQL.
type ChallengeStore struct {
	pool *pgxpool.Pool
}

const challengeSelectCols = `id, user_id, tenant_id, challenge, action, invite_code, code_verifier, expires_at, created_at`

func scanChallenge(row pgx.Row) (*domain.WebauthnChallenge, error) {
	var c domain.WebauthnChallenge
	err := row.Scan(
		&c.ID,
		&c.UserID,
		&c.TenantID,
		&c.Challenge,
		&c.Action,
		&c.InviteCode,
		&c.CodeVerifier,
		&c.ExpiresAt,
		&c.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan challenge: %w", err)
	}
	return &c, nil
}

func (s *ChallengeStore) Create(ctx context.Context, challenge *domain.WebauthnChallenge) error {
	if challenge.CreatedAt.IsZero() {
		challenge.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO challenges (id, user_id, tenant_id, challenge, action, invite_code, code_verifier, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`,
		challenge.ID,
		challenge.UserID,
		challenge.TenantID,
		challenge.Challenge,
		challenge.Action,
		challenge.InviteCode,
		challenge.CodeVerifier,
		challenge.ExpiresAt,
		challenge.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create challenge: %w", err)
	}
	return nil
}

func (s *ChallengeStore) GetByID(ctx context.Context, id string) (*domain.WebauthnChallenge, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+challengeSelectCols+` FROM challenges WHERE id = $1`, id)
	return scanChallenge(row)
}

func (s *ChallengeStore) ConsumeByID(ctx context.Context, id string) (*domain.WebauthnChallenge, error) {
	row := s.pool.QueryRow(ctx, `DELETE FROM challenges WHERE id = $1 RETURNING `+challengeSelectCols, id)
	return scanChallenge(row)
}

func (s *ChallengeStore) ConsumeByIDForUser(ctx context.Context, id string, userID string) (*domain.WebauthnChallenge, error) {
	row := s.pool.QueryRow(ctx, `DELETE FROM challenges WHERE id = $1 AND user_id = $2 RETURNING `+challengeSelectCols, id, userID)
	return scanChallenge(row)
}

func (s *ChallengeStore) ConsumeByIDForTenant(ctx context.Context, id string, expectedTenantID string) (*domain.WebauthnChallenge, error) {
	if expectedTenantID == "" {
		return s.ConsumeByID(ctx, id)
	}
	row := s.pool.QueryRow(ctx, `DELETE FROM challenges WHERE id = $1 AND tenant_id = $2 RETURNING `+challengeSelectCols, id, expectedTenantID)
	return scanChallenge(row)
}

func (s *ChallengeStore) Delete(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM challenges WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to delete challenge: %w", err)
	}
	return nil
}

func (s *ChallengeStore) DeleteExpired(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM challenges WHERE expires_at < $1`, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("failed to delete expired challenges: %w", err)
	}
	return nil
}

func (s *ChallengeStore) DeleteByUserID(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM challenges WHERE user_id = $1`, userID)
	if err != nil {
		return fmt.Errorf("failed to delete challenges for user: %w", err)
	}
	return nil
}

// IssuerStore implements storage.IssuerStore using PostgreSQL.
type IssuerStore struct {
	pool *pgxpool.Pool
}

const issuerSelectCols = `id, tenant_id, credential_issuer_identifier, client_id, client_jwk, visible, trust_status, trust_framework, trust_evaluated_at`

func scanIssuer(row pgx.Row) (*domain.CredentialIssuer, error) {
	var (
		iss    domain.CredentialIssuer
		tid    string
		status string
	)
	err := row.Scan(
		&iss.ID,
		&tid,
		&iss.CredentialIssuerIdentifier,
		&iss.ClientID,
		&iss.ClientJWK,
		&iss.Visible,
		&status,
		&iss.TrustFramework,
		&iss.TrustEvaluatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan issuer: %w", err)
	}
	iss.TenantID = domain.TenantID(tid)
	iss.TrustStatus = domain.TrustStatus(status)
	return &iss, nil
}

func (s *IssuerStore) Create(ctx context.Context, issuer *domain.CredentialIssuer) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO issuers (
			tenant_id, credential_issuer_identifier, client_id, client_jwk,
			visible, trust_status, trust_framework, trust_evaluated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`,
		string(issuer.TenantID),
		issuer.CredentialIssuerIdentifier,
		issuer.ClientID,
		issuer.ClientJWK,
		issuer.Visible,
		string(issuer.TrustStatus),
		issuer.TrustFramework,
		issuer.TrustEvaluatedAt,
	).Scan(&issuer.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create issuer: %w", err)
	}
	return nil
}

func (s *IssuerStore) GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.CredentialIssuer, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+issuerSelectCols+` FROM issuers WHERE id = $1 AND tenant_id = $2`,
		id, string(tenantID))
	return scanIssuer(row)
}

func (s *IssuerStore) GetByIdentifier(ctx context.Context, tenantID domain.TenantID, identifier string) (*domain.CredentialIssuer, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+issuerSelectCols+`
		FROM issuers
		WHERE tenant_id = $1 AND credential_issuer_identifier = $2
	`, string(tenantID), identifier)
	return scanIssuer(row)
}

func (s *IssuerStore) GetAll(ctx context.Context, tenantID domain.TenantID) ([]*domain.CredentialIssuer, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+issuerSelectCols+` FROM issuers WHERE tenant_id = $1`, string(tenantID))
	if err != nil {
		return nil, fmt.Errorf("failed to get issuers: %w", err)
	}
	defer rows.Close()

	issuers := make([]*domain.CredentialIssuer, 0)
	for rows.Next() {
		iss, err := scanIssuer(rows)
		if err != nil {
			return nil, err
		}
		issuers = append(issuers, iss)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate issuers: %w", err)
	}
	return issuers, nil
}

func (s *IssuerStore) Update(ctx context.Context, issuer *domain.CredentialIssuer) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE issuers
		SET tenant_id = $2, credential_issuer_identifier = $3, client_id = $4,
		    client_jwk = $5, visible = $6, trust_status = $7,
		    trust_framework = $8, trust_evaluated_at = $9
		WHERE id = $1
	`,
		issuer.ID,
		string(issuer.TenantID),
		issuer.CredentialIssuerIdentifier,
		issuer.ClientID,
		issuer.ClientJWK,
		issuer.Visible,
		string(issuer.TrustStatus),
		issuer.TrustFramework,
		issuer.TrustEvaluatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to update issuer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *IssuerStore) Delete(ctx context.Context, tenantID domain.TenantID, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM issuers WHERE id = $1 AND tenant_id = $2`, id, string(tenantID))
	if err != nil {
		return fmt.Errorf("failed to delete issuer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// VerifierStore implements storage.VerifierStore using PostgreSQL.
type VerifierStore struct {
	pool *pgxpool.Pool
}

const verifierSelectCols = `id, tenant_id, name, url, client_id, client_id_scheme, trust_status, trust_framework, trust_evaluated_at`

func scanVerifier(row pgx.Row) (*domain.Verifier, error) {
	var (
		v      domain.Verifier
		tid    string
		status string
	)
	err := row.Scan(
		&v.ID,
		&tid,
		&v.Name,
		&v.URL,
		&v.ClientID,
		&v.ClientIDScheme,
		&status,
		&v.TrustFramework,
		&v.TrustEvaluatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan verifier: %w", err)
	}
	v.TenantID = domain.TenantID(tid)
	v.TrustStatus = domain.TrustStatus(status)
	return &v, nil
}

func (s *VerifierStore) Create(ctx context.Context, verifier *domain.Verifier) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO verifiers (
			tenant_id, name, url, client_id, client_id_scheme,
			trust_status, trust_framework, trust_evaluated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`,
		string(verifier.TenantID),
		verifier.Name,
		verifier.URL,
		verifier.ClientID,
		verifier.ClientIDScheme,
		string(verifier.TrustStatus),
		verifier.TrustFramework,
		verifier.TrustEvaluatedAt,
	).Scan(&verifier.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to create verifier: %w", err)
	}
	return nil
}

func (s *VerifierStore) GetByID(ctx context.Context, tenantID domain.TenantID, id int64) (*domain.Verifier, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+verifierSelectCols+` FROM verifiers WHERE id = $1 AND tenant_id = $2`,
		id, string(tenantID))
	return scanVerifier(row)
}

func (s *VerifierStore) GetAll(ctx context.Context, tenantID domain.TenantID) ([]*domain.Verifier, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+verifierSelectCols+` FROM verifiers WHERE tenant_id = $1`, string(tenantID))
	if err != nil {
		return nil, fmt.Errorf("failed to get verifiers: %w", err)
	}
	defer rows.Close()

	verifiers := make([]*domain.Verifier, 0)
	for rows.Next() {
		v, err := scanVerifier(rows)
		if err != nil {
			return nil, err
		}
		verifiers = append(verifiers, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate verifiers: %w", err)
	}
	return verifiers, nil
}

func (s *VerifierStore) Update(ctx context.Context, verifier *domain.Verifier) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE verifiers
		SET tenant_id = $2, name = $3, url = $4, client_id = $5,
		    client_id_scheme = $6, trust_status = $7, trust_framework = $8,
		    trust_evaluated_at = $9
		WHERE id = $1
	`,
		verifier.ID,
		string(verifier.TenantID),
		verifier.Name,
		verifier.URL,
		verifier.ClientID,
		verifier.ClientIDScheme,
		string(verifier.TrustStatus),
		verifier.TrustFramework,
		verifier.TrustEvaluatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("failed to update verifier: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *VerifierStore) Delete(ctx context.Context, tenantID domain.TenantID, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM verifiers WHERE id = $1 AND tenant_id = $2`, id, string(tenantID))
	if err != nil {
		return fmt.Errorf("failed to delete verifier: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *VerifierStore) GetByClientID(ctx context.Context, tenantID domain.TenantID, clientID string) (*domain.Verifier, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+verifierSelectCols+`
		FROM verifiers
		WHERE tenant_id = $1 AND client_id = $2
	`, string(tenantID), clientID)
	return scanVerifier(row)
}

func (s *VerifierStore) GetByURL(ctx context.Context, tenantID domain.TenantID, url string) (*domain.Verifier, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+verifierSelectCols+`
		FROM verifiers
		WHERE tenant_id = $1 AND url = $2
	`, string(tenantID), url)
	return scanVerifier(row)
}

func (s *VerifierStore) Upsert(ctx context.Context, verifier *domain.Verifier) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO verifiers (
			tenant_id, name, url, client_id, client_id_scheme,
			trust_status, trust_framework, trust_evaluated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (url, tenant_id) DO UPDATE SET
			name = EXCLUDED.name,
			client_id = CASE WHEN EXCLUDED.client_id = '' THEN verifiers.client_id ELSE EXCLUDED.client_id END,
			client_id_scheme = CASE WHEN EXCLUDED.client_id_scheme = '' THEN verifiers.client_id_scheme ELSE EXCLUDED.client_id_scheme END,
			trust_status = EXCLUDED.trust_status,
			trust_framework = EXCLUDED.trust_framework,
			trust_evaluated_at = EXCLUDED.trust_evaluated_at
		RETURNING id, client_id, client_id_scheme
	`,
		string(verifier.TenantID),
		verifier.Name,
		verifier.URL,
		verifier.ClientID,
		verifier.ClientIDScheme,
		string(verifier.TrustStatus),
		verifier.TrustFramework,
		verifier.TrustEvaluatedAt,
	).Scan(&verifier.ID, &verifier.ClientID, &verifier.ClientIDScheme)
	if err != nil {
		return fmt.Errorf("failed to upsert verifier: %w", err)
	}
	return nil
}
