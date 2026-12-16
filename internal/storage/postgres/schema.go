package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// schemaSQL defines all PostgreSQL tables and indexes for go-wallet-backend.
// All identifiers are unqualified so they are created in the role's current
// search_path schema (e.g., wallet_backend). No superuser extensions are used.
const schemaSQL = `
CREATE TABLE IF NOT EXISTS tenants (
	id             TEXT PRIMARY KEY,
	name           TEXT NOT NULL UNIQUE,
	display_name   TEXT NOT NULL DEFAULT '',
	enabled        BOOLEAN NOT NULL DEFAULT TRUE,
	require_invite BOOLEAN NOT NULL DEFAULT FALSE,
	trust_config   JSONB NOT NULL DEFAULT '{}'::jsonb,
	oidc_gate      JSONB NOT NULL DEFAULT '{}'::jsonb,
	created_at     TIMESTAMPTZ NOT NULL,
	updated_at     TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS user_tenants (
	id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	user_id    TEXT NOT NULL,
	tenant_id  TEXT NOT NULL,
	role       TEXT NOT NULL DEFAULT 'user',
	created_at TIMESTAMPTZ NOT NULL,
	UNIQUE (user_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_user_tenants_user_id ON user_tenants (user_id);
CREATE INDEX IF NOT EXISTS idx_user_tenants_tenant_id ON user_tenants (tenant_id);

CREATE TABLE IF NOT EXISTS users (
	id                           TEXT PRIMARY KEY,
	username                     TEXT,
	display_name                 TEXT,
	did                          TEXT NOT NULL UNIQUE,
	private_data                 BYTEA,
	keys                         BYTEA,
	wallet_type                  TEXT NOT NULL,
	private_data_etag            TEXT NOT NULL DEFAULT '',
	webauthn_credentials         JSONB NOT NULL DEFAULT '[]'::jsonb,
	enterprise_identities        JSONB NOT NULL DEFAULT '[]'::jsonb,
	openid_refresh_token_max_age BIGINT NOT NULL DEFAULT 0,
	version                      BIGINT NOT NULL DEFAULT 0,
	created_at                   TIMESTAMPTZ NOT NULL,
	updated_at                   TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users (username) WHERE username IS NOT NULL;

CREATE TABLE IF NOT EXISTS credentials (
	id                           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	tenant_id                    TEXT NOT NULL,
	holder_did                   TEXT NOT NULL,
	credential_identifier        TEXT NOT NULL,
	credential                   TEXT NOT NULL,
	format                       TEXT NOT NULL,
	credential_configuration_id  TEXT NOT NULL,
	credential_issuer_identifier TEXT NOT NULL,
	instance_id                  INTEGER NOT NULL DEFAULT 0,
	sig_count                    INTEGER NOT NULL DEFAULT 0,
	created_at                   TIMESTAMPTZ NOT NULL,
	updated_at                   TIMESTAMPTZ NOT NULL,
	UNIQUE (holder_did, credential_identifier)
);
CREATE INDEX IF NOT EXISTS idx_credentials_holder ON credentials (tenant_id, holder_did);

CREATE TABLE IF NOT EXISTS presentations (
	id                      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	tenant_id               TEXT NOT NULL,
	holder_did              TEXT NOT NULL,
	presentation_identifier TEXT NOT NULL,
	presentation            TEXT NOT NULL,
	presentation_submission TEXT NOT NULL DEFAULT '{}',
	included_vc_identifiers TEXT[] NOT NULL DEFAULT '{}'::text[],
	audience                TEXT NOT NULL DEFAULT '',
	issuance_date           TIMESTAMPTZ NOT NULL,
	UNIQUE (holder_did, presentation_identifier)
);
CREATE INDEX IF NOT EXISTS idx_presentations_holder ON presentations (tenant_id, holder_did);
CREATE INDEX IF NOT EXISTS idx_presentations_vc_ids ON presentations USING GIN (included_vc_identifiers);

CREATE TABLE IF NOT EXISTS challenges (
	id            TEXT PRIMARY KEY,
	user_id       TEXT NOT NULL DEFAULT '',
	tenant_id     TEXT NOT NULL DEFAULT '',
	challenge     TEXT NOT NULL,
	action        TEXT NOT NULL,
	invite_code   TEXT NOT NULL DEFAULT '',
	code_verifier TEXT NOT NULL DEFAULT '',
	expires_at    TIMESTAMPTZ NOT NULL,
	created_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_challenges_expires_at ON challenges (expires_at);
CREATE INDEX IF NOT EXISTS idx_challenges_user_id ON challenges (user_id);

CREATE TABLE IF NOT EXISTS issuers (
	id                           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	tenant_id                    TEXT NOT NULL,
	credential_issuer_identifier TEXT NOT NULL,
	client_id                    TEXT NOT NULL DEFAULT '',
	client_jwk                   TEXT NOT NULL DEFAULT '',
	visible                      BOOLEAN NOT NULL DEFAULT FALSE,
	trust_status                 TEXT NOT NULL DEFAULT 'unknown',
	trust_framework              TEXT NOT NULL DEFAULT '',
	trust_evaluated_at           TIMESTAMPTZ,
	UNIQUE (credential_issuer_identifier, tenant_id)
);

CREATE TABLE IF NOT EXISTS verifiers (
	id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	tenant_id          TEXT NOT NULL,
	name               TEXT NOT NULL,
	url                TEXT NOT NULL,
	client_id          TEXT NOT NULL DEFAULT '',
	client_id_scheme   TEXT NOT NULL DEFAULT '',
	trust_status       TEXT NOT NULL DEFAULT 'unknown',
	trust_framework    TEXT NOT NULL DEFAULT '',
	trust_evaluated_at TIMESTAMPTZ,
	UNIQUE (url, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_verifiers_tenant_client_id ON verifiers (tenant_id, client_id);

CREATE TABLE IF NOT EXISTS invites (
	id         TEXT PRIMARY KEY,
	tenant_id  TEXT NOT NULL,
	code       TEXT NOT NULL,
	status     TEXT NOT NULL,
	metadata   JSONB,
	used_by    TEXT,
	expires_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE (tenant_id, code)
);
CREATE INDEX IF NOT EXISTS idx_invites_tenant_status ON invites (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_invites_used_by ON invites (used_by) WHERE used_by IS NOT NULL;

CREATE TABLE IF NOT EXISTS wallet_instances (
	id                  TEXT PRIMARY KEY,
	tenant_id           TEXT NOT NULL,
	user_id             TEXT,
	status              TEXT NOT NULL,
	wscd_type           TEXT NOT NULL DEFAULT '',
	credential_id       TEXT NOT NULL DEFAULT '',
	r2ps_client_id      TEXT NOT NULL DEFAULT '',
	device_info         JSONB,
	attestation_source  TEXT NOT NULL DEFAULT '',
	verified_app_id     TEXT NOT NULL DEFAULT '',
	security_properties JSONB,
	last_attested_at    TIMESTAMPTZ NOT NULL,
	attestation_count   BIGINT NOT NULL DEFAULT 1,
	created_at          TIMESTAMPTZ NOT NULL,
	updated_at          TIMESTAMPTZ NOT NULL,
	deactivated_at      TIMESTAMPTZ,
	deactivation_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_wallet_instances_tenant_status ON wallet_instances (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_wallet_instances_tenant_user ON wallet_instances (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS key_attestations (
	key_thumbprint    TEXT PRIMARY KEY,
	wallet_instance_id TEXT NOT NULL DEFAULT '',
	tenant_id         TEXT NOT NULL DEFAULT '',
	chain_fingerprint TEXT NOT NULL DEFAULT '',
	revoked_at        TIMESTAMPTZ,
	revoked_reason    TEXT NOT NULL DEFAULT '',
	record            JSONB NOT NULL,
	rev               BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_key_attestations_instance ON key_attestations (wallet_instance_id);
CREATE INDEX IF NOT EXISTS idx_key_attestations_tenant ON key_attestations (tenant_id);

CREATE TABLE IF NOT EXISTS app_attest_keys (
	key_id             TEXT PRIMARY KEY,
	public_key         BYTEA NOT NULL,
	counter            BIGINT NOT NULL DEFAULT 0,
	environment        TEXT NOT NULL,
	app_id             TEXT NOT NULL,
	chain_verified     BOOLEAN NOT NULL DEFAULT FALSE,
	tenant_id          TEXT NOT NULL,
	user_id            TEXT,
	wallet_instance_id TEXT NOT NULL DEFAULT '',
	status             TEXT NOT NULL,
	created_at         TIMESTAMPTZ NOT NULL,
	updated_at         TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_app_attest_keys_tenant ON app_attest_keys (tenant_id);
CREATE INDEX IF NOT EXISTS idx_app_attest_keys_instance ON app_attest_keys (wallet_instance_id);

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

CREATE TABLE IF NOT EXISTS revoked_tokens (
	jti        TEXT PRIMARY KEY,
	expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens (expires_at);

CREATE TABLE IF NOT EXISTS revoked_users (
	user_id    TEXT PRIMARY KEY,
	revoked_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS wia_challenges (
	challenge  TEXT PRIMARY KEY,
	tenant_id  TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wia_challenges_expires_at ON wia_challenges (expires_at);
CREATE INDEX IF NOT EXISTS idx_wia_challenges_tenant_expires ON wia_challenges (tenant_id, expires_at);
`

// EnsureSchema idempotently creates all tables and indexes inside a single
// transaction serialized by a transaction-scoped advisory lock, which is safe
// under both direct PostgreSQL and PgBouncer transaction pooling.
func EnsureSchema(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin schema migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('go_wallet_backend_schema_v1'))`); err != nil {
		return fmt.Errorf("acquire schema advisory lock: %w", err)
	}
	if _, err := tx.Exec(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema DDL: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit schema migration tx: %w", err)
	}
	return nil
}
