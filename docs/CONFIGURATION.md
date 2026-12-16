<!-- Regenerate with: go run developer_tools/scripts/gen_config_docs/main.go -->

# Configuration Reference

This document describes all configuration options for go-wallet-backend.
Configuration is loaded from a YAML file and can be overridden by environment variables.

Environment variables use the prefix `WALLET_` (the registry role's settings are `WALLET_REGISTRY_*`).

## Table of Contents

- [server](#server)
- [storage](#storage)
- [logging](#logging)
- [jwt](#jwt)
- [as](#as)
- [wallet_provider](#wallet_provider)
- [trust](#trust)
- [session_store](#session_store)
- [features](#features)
- [security](#security)
- [http_client](#http_client)
- [authzen_proxy](#authzen_proxy)
- [audit](#audit)
- [presentation](#presentation)
- [status_check](#status_check)
- [registry](#registry)

---

## server

Environment prefix: `WALLET_SERVER`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `server.host` | `WALLET_SERVER_HOST` | string |  |
| `server.port` | `WALLET_SERVER_PORT` | integer |  |
| `server.admin_host` | `WALLET_SERVER_ADMIN_HOST` | string | Admin API bind address (defaults to Host) |
| `server.admin_port` | `WALLET_SERVER_ADMIN_PORT` | integer | Internal admin API port (0 to disable) |
| `server.engine_host` | `WALLET_SERVER_ENGINE_HOST` | string | WebSocket engine bind address (defaults to Host) |
| `server.engine_port` | `WALLET_SERVER_ENGINE_PORT` | integer | WebSocket engine port (defaults to Port if 0) |
| `server.trusted_proxies` | `WALLET_SERVER_TRUSTED_PROXIES` | string list | TrustedProxies lists the proxy addresses or CIDRs whose X-Forwarded-For (and X-Real-IP) headers are believed when determining the client IP, which the per-IP rate limits depend on. Use ["none"] to trust no proxy (the client IP is then the TCP peer, which is right when clients connect directly). BACKWARDS COMPATIBILITY: when unset, gin's original behaviour is kept and every peer is trusted. That lets any direct caller choose its own client IP by sending X-Forwarded-For, so the per-IP limits can be bypassed (the per-tenant limit still holds), and a warning is logged at startup while per-IP limiting is enabled. It stays the default so an upgrade does not put every client behind a load balancer into one rate-limit bucket. Production deployments should set this: to the load balancer's addresses behind one, or ["none"] without one. Env: WALLET_SERVER_TRUSTED_PROXIES (comma-separated) |
| `server.engine_ws_ping_interval` | `WALLET_SERVER_ENGINE_WS_PING_INTERVAL` | duration | EngineWSPingInterval is how often the server sends a WebSocket ping to the client, and (via HandshakeCompleteMessage.Config) the interval the client is told to use for its own pings - see that message's doc comment for why both directions need to agree on this rather than each hardcoding its own guess. Defaults to 3s: found empirically (raw idle-TLS-connection tests against production Fly.io apps, not documentation - Fly's own docs don't state a number) that Fly.io's edge closes a connection with no traffic on it after ~5-6s, far sooner than the 30s this used to be hardcoded to, which is why every engine WebSocket on Fly was silently reconnecting every few seconds. Deployments behind a more permissive proxy/LB can raise this. |
| `server.engine_ws_pong_timeout` | `WALLET_SERVER_ENGINE_WS_PONG_TIMEOUT` | duration | EngineWSPongTimeout is how long the server waits for a pong after sending a ping before treating the connection as dead. Unlike EngineWSPingInterval, this doesn't need to be short to keep an intermediary from seeing the connection go idle - the ping itself is what does that - so it stays generous. |
| `server.engine_issuance_selection_policy` | `WALLET_SERVER_ENGINE_ISSUANCE_SELECTION_POLICY` | string | EngineIssuanceSelectionPolicy decides who selects the credential configurations a multi-configuration offer issues (go-wallet-backend#549, Platform-Epics#63):   "issue_all" (the default) - every offered configuration issues,   with no user-selection step at all;   "user_selects" - the awaiting_selection progress +   select_credential action run, and the answer carries a SET of   configuration ids: a subset of the offer (one, several, or all). A single-configuration offer issues unchanged under either policy (the auto-select-when-one rule). |
| `server.registry_host` | `WALLET_SERVER_REGISTRY_HOST` | string | Registry bind address (defaults to Host) |
| `server.registry_port` | `WALLET_SERVER_REGISTRY_PORT` | integer | VCTM registry port (defaults to 8097) |
| `server.wp_host` | `WALLET_SERVER_WP_HOST` | string | Wallet-provider bind address (defaults to Host) |
| `server.wp_port` | `WALLET_SERVER_WP_PORT` | integer | Wallet-provider port (0 = co-hosted with backend) |
| `server.admin_token` | `WALLET_SERVER_ADMIN_TOKEN` | string | Bearer token for admin API (auto-generated if empty) |
| `server.admin_token_path` | `WALLET_SERVER_ADMIN_TOKEN_PATH` | string | Path to file containing admin token |
| `server.rp_id` | `WALLET_SERVER_RP_ID` | string |  |
| `server.rp_origin` | `WALLET_SERVER_RP_ORIGIN` | string | RPOrigin is the legacy single-origin setting. Kept for backward compatibility. New deployments should use RPOrigins. When both are set, RPOrigin is prepended. |
| `server.rp_origins` | `WALLET_SERVER_RP_ORIGINS` | string list |  |
| `server.rp_name` | `WALLET_SERVER_RP_NAME` | string |  |
| `server.passkey_algorithms` | `WALLET_SERVER_PASSKEY_ALGORITHMS` | string list | PasskeyAlgorithms lists the signature algorithms a passkey may use, most preferred first. Names: ES256, Ed25519, ES384, ES512, ML-DSA-44, ML-DSA-65, ML-DSA-87, RS256, and Ed448, BP384R1 and BP512R1. An algorithm the WebAuthn library cannot verify yet is not offered to clients even when listed. Empty means every listed algorithm the library verifies, Brainpool left out. This list covers passkeys only. |
| `server.base_url` | `WALLET_SERVER_BASE_URL` | string |  |
| `server.cors.allowed_origins` | `WALLET_SERVER_CORS_ALLOWED_ORIGINS` | string list | AllowedOrigins is a list of origins that may access the resource. Use "*" to allow all origins (default for development). |
| `server.cors.allowed_methods` | `WALLET_SERVER_CORS_ALLOWED_METHODS` | string list | AllowedMethods is a list of HTTP methods allowed for cross-origin requests. |
| `server.cors.allowed_headers` | `WALLET_SERVER_CORS_ALLOWED_HEADERS` | string list | AllowedHeaders is a list of request headers allowed in cross-origin requests. An explicit list replaces the defaults, so it must include X-Token-Mode (mandatory on /auth/passkey/*) and the other headers clients send. The private-data sync headers (If-None-Match, X-Private-Data-If-Match, X-Private-Data-If-None-Match) are always added when missing. |
| `server.cors.exposed_headers` | `WALLET_SERVER_CORS_EXPOSED_HEADERS` | string list | ExposedHeaders is a list of headers that browsers are allowed to access. Default: X-Private-Data-ETag and Retry-After (sent with every 429). An explicit list replaces the defaults, so it must keep Retry-After for cross-origin clients to read it. X-Private-Data-ETag is always added when missing. |
| `server.cors.allow_credentials` | `WALLET_SERVER_CORS_ALLOW_CREDENTIALS` | boolean | AllowCredentials indicates whether the request can include credentials. Cannot be true when AllowedOrigins is "*". |
| `server.cors.max_age` | `WALLET_SERVER_CORS_MAX_AGE` | integer | MaxAge indicates how long (in seconds) the results of a preflight request can be cached. |
| `server.external_urls.backend_url` | `WALLET_SERVER_EXTERNAL_URLS_BACKEND_URL` | string | BackendURL is the external URL for the backend service (for engine → backend calls) |
| `server.external_urls.engine_url` | `WALLET_SERVER_EXTERNAL_URLS_ENGINE_URL` | string | EngineURL is the external URL for the engine service (for WebSocket connections) |
| `server.external_urls.registry_url` | `WALLET_SERVER_EXTERNAL_URLS_REGISTRY_URL` | string | RegistryURL is the external URL for the registry service (for VCTM lookups) |
| `server.external_urls.admin_url` | `WALLET_SERVER_EXTERNAL_URLS_ADMIN_URL` | string | AdminURL is the external URL for the admin API (for inter-service admin calls) |
| `server.served_by_header` | `WALLET_SERVER_SERVED_BY_HEADER` | string | ServedByHeader sets the X-Served-By response header value. If nil (not configured), defaults to the system hostname. If set to empty string, the header is disabled. |
| `server.tls.enabled` | `WALLET_SERVER_TLS_ENABLED` | boolean | Enabled enables TLS for the HTTP listeners |
| `server.tls.cert_file` | `WALLET_SERVER_TLS_CERT_FILE` | string | CertFile is the path to the TLS certificate file |
| `server.tls.key_file` | `WALLET_SERVER_TLS_KEY_FILE` | string | KeyFile is the path to the TLS private key file |
| `server.tls.min_version` | `WALLET_SERVER_TLS_MIN_VERSION` | string | MinVersion is the minimum TLS version (tls12 or tls13, default: tls12) |
| `server.admin_tls.enabled` | `WALLET_SERVER_ADMIN_TLS_ENABLED` | boolean | Enabled enables TLS for the HTTP listeners |
| `server.admin_tls.cert_file` | `WALLET_SERVER_ADMIN_TLS_CERT_FILE` | string | CertFile is the path to the TLS certificate file |
| `server.admin_tls.key_file` | `WALLET_SERVER_ADMIN_TLS_KEY_FILE` | string | KeyFile is the path to the TLS private key file |
| `server.admin_tls.min_version` | `WALLET_SERVER_ADMIN_TLS_MIN_VERSION` | string | MinVersion is the minimum TLS version (tls12 or tls13, default: tls12) |

## storage

Environment prefix: `WALLET_STORAGE`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `storage.type` | `WALLET_STORAGE_TYPE` | string | memory, sqlite, mongodb, postgres |
| `storage.sqlite.path` | `WALLET_STORAGE_SQLITE_DB_PATH` | string |  |
| `storage.mongodb.uri` | `WALLET_STORAGE_MONGODB_URI` | string |  |
| `storage.mongodb.database` | `WALLET_STORAGE_MONGODB_DATABASE` | string |  |
| `storage.mongodb.timeout` | `WALLET_STORAGE_MONGODB_TIMEOUT` | integer | seconds |
| `storage.mongodb.password_path` | `WALLET_STORAGE_MONGODB_PASSWORD_PATH` | string | Path to file containing MongoDB password |
| `storage.mongodb.tls_enabled` | `WALLET_STORAGE_MONGODB_TLS_ENABLED` | boolean | TLS/mTLS configuration |
| `storage.mongodb.ca_path` | `WALLET_STORAGE_MONGODB_CA_PATH` | string | Path to CA certificate for server verification |
| `storage.mongodb.cert_path` | `WALLET_STORAGE_MONGODB_CERT_PATH` | string | Path to client certificate for mTLS |
| `storage.mongodb.key_path` | `WALLET_STORAGE_MONGODB_KEY_PATH` | string | Path to client key for mTLS |
| `storage.postgres.dsn` | `WALLET_STORAGE_POSTGRES_DSN` | string | Full PostgreSQL connection URI (alternative to discrete host/port/user/database fields) |
| `storage.postgres.host` | `WALLET_STORAGE_POSTGRES_HOST` | string | PostgreSQL server hostname (used when dsn is empty) |
| `storage.postgres.port` | `WALLET_STORAGE_POSTGRES_PORT` | integer | PostgreSQL server port (default: 5432) |
| `storage.postgres.user` | `WALLET_STORAGE_POSTGRES_USER` | string | PostgreSQL username |
| `storage.postgres.password` | `WALLET_STORAGE_POSTGRES_PASSWORD` | string | PostgreSQL password |
| `storage.postgres.password_path` | `WALLET_STORAGE_POSTGRES_PASSWORD_PATH` | string | Path to file containing PostgreSQL password |
| `storage.postgres.database` | `WALLET_STORAGE_POSTGRES_DATABASE` | string | PostgreSQL database name (default: wallet) |
| `storage.postgres.schema` | `WALLET_STORAGE_POSTGRES_SCHEMA` | string | Dedicated PostgreSQL schema name (auto-created if absent) |
| `storage.postgres.ssl_mode` | `WALLET_STORAGE_POSTGRES_SSL_MODE` | string | TLS mode: disable, allow, prefer, require, verify-ca, verify-full |
| `storage.postgres.ca_path` | `WALLET_STORAGE_POSTGRES_CA_PATH` | string | Path to CA certificate for server verification |
| `storage.postgres.cert_path` | `WALLET_STORAGE_POSTGRES_CERT_PATH` | string | Path to client certificate for mTLS |
| `storage.postgres.key_path` | `WALLET_STORAGE_POSTGRES_KEY_PATH` | string | Path to client key for mTLS |
| `storage.postgres.max_open_conns` | `WALLET_STORAGE_POSTGRES_MAX_OPEN_CONNS` | integer | Maximum open pool connections (default: 25) |
| `storage.postgres.max_idle_conns` | `WALLET_STORAGE_POSTGRES_MAX_IDLE_CONNS` | integer | Minimum idle pool connections (default: 2) |
| `storage.postgres.timeout` | `WALLET_STORAGE_POSTGRES_TIMEOUT` | integer | Connect/ping timeout in seconds (default: 10) |
| `storage.postgres.query_exec_mode` | `WALLET_STORAGE_POSTGRES_QUERY_EXEC_MODE` | string | pgx query exec mode (e.g. simple_protocol for PgBouncer transaction pooling) |

## logging

Environment prefix: `WALLET_LOGGING`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `logging.level` | `WALLET_LOGGING_LEVEL` | string | debug, info, warn, error |
| `logging.format` | `WALLET_LOGGING_FORMAT` | string | json, text |

## jwt

Environment prefix: `WALLET_JWT`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `jwt.secret` | `WALLET_JWT_SECRET` | string | Secret is a server-side secret of at least 32 bytes. It keys the HMAC that binds the OIDC state parameter to the browser and authenticates OID4VCI authorization resumption contexts using a domain-separated key. Required; share across engine replicas. |
| `jwt.secret_path` | `WALLET_JWT_SECRET_PATH` | string | SecretPath is the path to a file containing the secret (alternative to Secret). |
| `jwt.expiry_hours` | `WALLET_JWT_EXPIRY_HOURS` | integer | REMOVED and ignored (startup warning). AS token lifetimes are as.default_token_ttl / as.audience_ttls.  Deprecated: no effect. |
| `jwt.refresh_days` | `WALLET_JWT_REFRESH_DAYS` | integer | REMOVED and ignored (startup warning). AS sessions live as.session_ttl.  Deprecated: no effect. |
| `jwt.issuer` | `WALLET_JWT_ISSUER` | string | Issuer is the fallback for as.issuer (the "iss" of AS-issued access tokens). Default: "wallet-backend". |

## as

Environment prefix: `WALLET_AS`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `as.enabled` | `WALLET_AS_ENABLED` | boolean | Enabled controls whether the new AS is active. |
| `as.signing_key_path` | `WALLET_AS_SIGNING_KEY_PATH` | string | SigningKeyPath is the path to a PEM-encoded private key (ECDSA P-256, P-384 or P-521, Ed25519, or ML-DSA) used to sign access tokens. Mutually exclusive with SigningKeyPKCS11. |
| `as.signing_key_pkcs11.module_path` | `WALLET_AS_SIGNING_KEY_PKCS11_MODULE_PATH` | string |  |
| `as.signing_key_pkcs11.slot_id` | `WALLET_AS_SIGNING_KEY_PKCS11_SLOT_ID` | uint |  |
| `as.signing_key_pkcs11.pin` | `WALLET_AS_SIGNING_KEY_PKCS11_PIN` | string |  |
| `as.signing_key_pkcs11.pin_path` | `WALLET_AS_SIGNING_KEY_PKCS11_PIN_PATH` | string | Path to file containing PIN (preferred over inline PIN). Read at startup by Load for wallet_provider.pkcs11; for as.signing_key_pkcs11 it is read only when the AS signer is constructed, not by Load. |
| `as.signing_key_pkcs11.key_label` | `WALLET_AS_SIGNING_KEY_PKCS11_KEY_LABEL` | string |  |
| `as.signing_key_pkcs11.pool_size` | `WALLET_AS_SIGNING_KEY_PKCS11_POOL_SIZE` | integer | Session pool size (default 4) |
| `as.issuer` | `WALLET_AS_ISSUER` | string | Issuer is the value of the "iss" claim in issued access tokens. Defaults to JWT.Issuer if not set. |
| `as.default_token_ttl` | `WALLET_AS_DEFAULT_TOKEN_TTL` | duration | DefaultTokenTTL is the default access token lifetime. Default: 2m |
| `as.audience_ttls` | `WALLET_AS_AUDIENCE_TTLS` | map[string]time.Duration | AudienceTTLs allows per-audience TTL overrides. Keys are audience strings, values are durations. |
| `as.audiences` | `WALLET_AS_AUDIENCES` | string list | Audiences lists the accepted audience values for token validation. Tokens must contain at least one of these in their "aud" claim. Required when AS is enabled, but an empty list is filled with the documented defaults ("wallet-backend", "wallet-engine", "wallet-registry") before validation, so configs that never set it keep working. Validate() rejects an empty list only if that defaulting was skipped. go-tokenauth v0.5.0 made this mandatory at the validator level too (both its validation paths now refuse to validate at all when their own configured Audiences is empty, closing a fail-open audience-confusion gap - a deployment upgraded past that version with no audiences configured would otherwise reject every request silently at runtime instead of failing to start). Documented values: "wallet-backend", "wallet-engine", "wallet-registry". |
| `as.rules_dir` | `WALLET_AS_RULES_DIR` | string | RulesDir is the path to a directory containing SPOCP policy rule files. |
| `as.session_ttl` | `WALLET_AS_SESSION_TTL` | duration | SessionTTL is the maximum session lifetime before re-authentication. Default: 24h |
| `as.session_store` | `WALLET_AS_SESSION_STORE` | string | SessionStore selects where AS sessions (the cookie-bound server-side sessions that mint access tokens) are kept: "mongodb", "postgres", "memory" or "auto". "auto" (the default when empty) means "mongodb" when the storage backend is MongoDB, "postgres" when it is PostgreSQL, and "memory" otherwise. Memory sessions are lost on restart and are not shared between instances; use "mongodb" or "postgres" for high availability. |
| `as.default_max_tac` | `WALLET_AS_DEFAULT_MAX_TAC` | string | DefaultMaxTAC is the default maximum TAC for sessions created via passkey auth. Admin sessions (e.g. via OIDC) may get a different MaxTAC per policy. It is also what /auth/token issues when no tac is requested. Default: "rwlid" (read, write, list, insert, delete): adding a passkey needs i, and removing a passkey or deleting the account needs d. Delegation (k) and admin (a) are never granted by default. |
| `as.legacy.enabled` | `WALLET_AS_LEGACY_ENABLED` | boolean | REMOVED. true makes startup fail; false is ignored with a startup warning. A pointer so that unset and explicit false differ. |
| `as.legacy.deprecation_header` | `WALLET_AS_LEGACY_DEPRECATION_HEADER` | boolean | REMOVED and ignored (startup warning). |
| `as.legacy.sunset_date` | `WALLET_AS_LEGACY_SUNSET_DATE` | string | REMOVED and ignored (startup warning). |
| `as.external_url` | `WALLET_AS_EXTERNAL_URL` | string | ExternalURL is the public-facing base URL of the AS (e.g. "https://wallet.example.com"). Used for OIDC redirect URIs and, in an isolated wallet-provider or standalone engine, to locate the AS JWKS. Must be an absolute http(s) URL without a query or fragment; a path prefix is allowed. Required whenever the AS is enabled, including the backend role (config validation fails without it).  A standalone engine (--mode=engine) has no revocation source: a token stays valid there until it expires, even after logout. Use short access token TTLs, or co-host the engine with the backend. |
| `as.insecure_cookies` | `WALLET_AS_INSECURE_COOKIES` | boolean | InsecureCookies disables the __Host- prefix and Secure flag on session cookies. Required for local development over HTTP. NEVER enable in production. |

## wallet_provider

Environment prefix: `WALLET_WALLET_PROVIDER`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `wallet_provider.private_key_path` | `WALLET_WALLET_PROVIDER_PRIVATE_KEY_PATH` | string |  |
| `wallet_provider.certificate_path` | `WALLET_WALLET_PROVIDER_CERTIFICATE_PATH` | string |  |
| `wallet_provider.ca_cert_path` | `WALLET_WALLET_PROVIDER_CA_CERT_PATH` | string |  |
| `wallet_provider.pkcs11.module_path` | `WALLET_WALLET_PROVIDER_PKCS11_MODULE_PATH` | string |  |
| `wallet_provider.pkcs11.slot_id` | `WALLET_WALLET_PROVIDER_PKCS11_SLOT_ID` | uint |  |
| `wallet_provider.pkcs11.pin` | `WALLET_WALLET_PROVIDER_PKCS11_PIN` | string |  |
| `wallet_provider.pkcs11.pin_path` | `WALLET_WALLET_PROVIDER_PKCS11_PIN_PATH` | string | Path to file containing PIN (preferred over inline PIN). Read at startup by Load for wallet_provider.pkcs11; for as.signing_key_pkcs11 it is read only when the AS signer is constructed, not by Load. |
| `wallet_provider.pkcs11.key_label` | `WALLET_WALLET_PROVIDER_PKCS11_KEY_LABEL` | string |  |
| `wallet_provider.pkcs11.pool_size` | `WALLET_WALLET_PROVIDER_PKCS11_POOL_SIZE` | integer | Session pool size (default 4) |
| `wallet_provider.signing_algorithms` | `WALLET_WALLET_PROVIDER_SIGNING_ALGORITHMS` | string list | SigningAlgorithms lists the signature algorithms the wallet provider's own key may sign with (WIAs, key attestations, status lists). The algorithm follows the key; a key whose algorithm is not listed is refused at startup. Names as for wallet_provider.wia.pop_algorithms. Empty means every algorithm with an IANA-registered JWS name. The Brainpool algorithms are verified only and are refused in this list. The PKCS#11 key loader (wallet_provider.pkcs11) reads P-256, P-384 and P-521 keys. This list covers the provider's key only: instance keys and attested keys have their own lists. The authorization server signs with ES256, ES384, ES512, EdDSA or ML-DSA: with a provider key of another algorithm, give it its own key in as.signing_key_path. |
| `wallet_provider.wia.enabled` | `WALLET_WALLET_PROVIDER_WIA_ENABLED` | boolean | Enabled controls whether WIA endpoints are registered |
| `wallet_provider.wia.issuer` | `WALLET_WALLET_PROVIDER_WIA_ISSUER` | string | Issuer is the `iss` claim in WIA JWTs. Required when Mode is "ietf" (it's the only way a relying party can locate the JWKS to verify the WIA); unused/omitted when Mode is "etsi". |
| `wallet_provider.wia.mode` | `WALLET_WALLET_PROVIDER_WIA_MODE` | string | Mode selects which WIA trust model this wallet provider issues:    - "etsi" (default): the EUDI ARF v3.0 / EC TS03 v1.5.2 / ETSI TS 119     472-3 V1.1.1 model. The WIA always carries the signing certificate     chain in the `x5c` JOSE header; relying parties verify it against     the Trusted List for Wallet Providers (ETSI TS 119 472-3     AUTH-REQ-PROC-4.4.3-01 / TOKEN-REQ-PROC-4.5.2-01). No `iss` or     `kid` is set — TS03 v1.5 explicitly removed `iss` from the WIA;     Wallet Provider identity is inferred solely from the x5c signing     certificate. This is the only mode with a defined trust path under     the current EUDI/ARF/ETSI specs; use it when interoperating with     ARF-conformant PID/EAA Providers.    - "ietf": the generic IETF draft-ietf-oauth-attestation-based-client-auth     model, with no ARF/ETSI counterpart. The WIA always carries a     `kid` header plus the `iss` claim (required), and also includes     `x5c` when a certificate chain is configured so consumers can     resolve trust either from the header or via JWKS discovery at     "<issuer>/.well-known/jwks.json" (see     RegisterWalletProviderJWKSRoute). Only meaningful for non-EUDI,     generic-OAuth ecosystems — an ARF-conformant PID/EAA Provider has     no spec-defined way to resolve trust via this path.  Note SUNET/vc's parseAttestationIdentity treats x5c as authoritative and `iss` as a secondary consistency check only when both are present, so "etsi" mode (no iss) remains unambiguous and "ietf" mode can offer both trust-resolution paths to that consumer. |
| `wallet_provider.wia.pop_algorithms` | `WALLET_WALLET_PROVIDER_WIA_POP_ALGORITHMS` | string list | PopAlgorithms lists the signature algorithms a wallet instance key may prove possession with (the WIA-PoP). Names: ES256, ES384, ES512, Ed25519, Ed448, ML-DSA-44, ML-DSA-65, ML-DSA-87, and the Brainpool algorithms BP384R1 and BP512R1. Empty means every algorithm with an IANA-registered JWS name, which leaves Brainpool out; list it to opt in. This list covers the instance key only: the wallet provider's own signing key and attested keys have their own lists. |
| `wallet_provider.wia.wallet_provider_uri` | `WALLET_WALLET_PROVIDER_WIA_WALLET_PROVIDER_URI` | string | WalletProviderURI is the expected `aud` in WIA-PoP JWTs (wallet provider identifier) |
| `wallet_provider.wia.wallet_name` | `WALLET_WALLET_PROVIDER_WIA_WALLET_NAME` | string | WalletName is the wallet_name claim in WIA JWT. REQUIRED by EC TS03 v1.5.2 §2.3.1 when Mode is "etsi" — Validate() enforces this (defaults to "SIROS ID" so it's populated out of the box). |
| `wallet_provider.wia.wallet_version` | `WALLET_WALLET_PROVIDER_WIA_WALLET_VERSION` | string | WalletVersion is the wallet_version claim. REQUIRED by EC TS03 v1.5.2 §2.3.1 ("Added `wallet_version` (REQUIRED) to the WIA") when Mode is "etsi" — Validate() enforces this; there is no sensible built-in default (it must reflect this deployment's actual released version). |
| `wallet_provider.wia.wallet_link` | `WALLET_WALLET_PROVIDER_WIA_WALLET_LINK` | string | WalletLink is the wallet download/info URI. SHOULD per TS03 §2.3.1; not enforced by Validate(). |
| `wallet_provider.wia.certification_info` | `WALLET_WALLET_PROVIDER_WIA_CERTIFICATIONINFO` | map[string]interface{} | CertificationInfo is the wallet_solution_certification_information claim. Free-form map included as-is in the WIA JWT. SHALL-required by TS03 §2.3.1 when Mode is "etsi", but TS03 itself notes the certification scheme is not yet finalized ("the exact content of wallet_solution_certification_information is undefined") — Validate() only warns (via the WIA service logger at startup) rather than hard failing, unlike WalletVersion. |
| `wallet_provider.wia.max_expiry_seconds` | `WALLET_WALLET_PROVIDER_WIA_MAX_EXPIRY_SECONDS` | integer | MaxExpirySeconds is the maximum WIA lifetime in seconds (CS-04 requires < 24h) |
| `wallet_provider.wia.challenge_ttl_seconds` | `WALLET_WALLET_PROVIDER_WIA_CHALLENGE_TTL_SECONDS` | integer | ChallengeTTLSeconds is the lifetime of WIA challenge nonces in seconds |
| `wallet_provider.wia.rate_limit.enabled` | `WALLET_WALLET_PROVIDER_WIA_RATE_LIMIT_ENABLED` | boolean | Enabled controls whether rate limiting is active |
| `wallet_provider.wia.rate_limit.max_attempts` | `WALLET_WALLET_PROVIDER_WIA_RATE_LIMIT_MAX_ATTEMPTS` | integer | MaxAttempts is the maximum number of login/registration attempts per window Default: 10 |
| `wallet_provider.wia.rate_limit.window_seconds` | `WALLET_WALLET_PROVIDER_WIA_RATE_LIMIT_WINDOW_SECONDS` | integer | WindowSeconds is the time window for rate limiting (in seconds) Default: 60 (1 minute) |
| `wallet_provider.wia.rate_limit.lockout_seconds` | `WALLET_WALLET_PROVIDER_WIA_RATE_LIMIT_LOCKOUT_SECONDS` | integer | LockoutSeconds is how long to lock out after exceeding the limit Default: 300 (5 minutes) |
| `wallet_provider.attestation.lifetime_seconds` | `WALLET_WALLET_PROVIDER_ATTESTATION_LIFETIME_SECONDS` | integer | LifetimeSeconds is the WIA lifetime. TS03 v1.5.2 caps this at < 24h (86400); this wallet provider defaults far below that (300s / 5 min) specifically so that WIA lifetime — not revocation-list checking — is the mechanism that bounds exposure from a compromised/revoked wallet instance. See the type-level comment above. |
| `wallet_provider.attestation.ka_expiry_seconds` | `WALLET_WALLET_PROVIDER_ATTESTATION_KA_EXPIRY_SECONDS` | integer | KAExpirySeconds is the key attestation JWT expiry. Short-lived by default (15s) for single-use credential issuance. |
| `wallet_provider.attestation.native_attestation.enabled` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_ENABLED` | boolean | Enabled controls whether native platform attestation is required. |
| `wallet_provider.attestation.native_attestation.apple_app_attest_environment` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_APPLE_APP_ATTEST_ENVIRONMENT` | string | AppleAppAttestEnvironment: "production" or "development" |
| `wallet_provider.attestation.native_attestation.apple_app_id` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_APPLE_APP_ID` | string | AppleAppID is the full App ID (TeamID.BundleID) for Apple App Attest. |
| `wallet_provider.attestation.native_attestation.google_package_name` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_GOOGLE_PACKAGE_NAME` | string | GooglePackageName is the Android package name for Play Integrity. |
| `wallet_provider.attestation.native_attestation.google_play_integrity_decryption_key` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_GOOGLE_PLAY_INTEGRITY_DECRYPTION_KEY` | string | GooglePlayIntegrityDecryptionKey is the base64-encoded decryption key. Prefer GooglePlayIntegrityDecryptionKeyPath for production deployments. |
| `wallet_provider.attestation.native_attestation.google_play_integrity_decryption_key_path` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_GOOGLE_PLAY_INTEGRITY_DECRYPTION_KEY_PATH` | string | GooglePlayIntegrityDecryptionKeyPath is a path to a file containing the decryption key (preferred over the inline value — same pattern as PKCS11.PINPath / JWT.SecretPath, so this AES key material can be mounted from a secret store instead of living in plain env vars/YAML). |
| `wallet_provider.attestation.native_attestation.google_play_integrity_verification_key` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_GOOGLE_PLAY_INTEGRITY_VERIFICATION_KEY` | string | GooglePlayIntegrityVerificationKey is the base64-encoded verification key. Prefer GooglePlayIntegrityVerificationKeyPath for production deployments. |
| `wallet_provider.attestation.native_attestation.google_play_integrity_verification_key_path` | `WALLET_WALLET_PROVIDER_ATTESTATION_NATIVE_ATTESTATION_GOOGLE_PLAY_INTEGRITY_VERIFICATION_KEY_PATH` | string | GooglePlayIntegrityVerificationKeyPath is a path to a file containing the verification key (preferred over the inline value). |
| `wallet_provider.attestation.fido2_attestation.enabled` | `WALLET_WALLET_PROVIDER_ATTESTATION_FIDO2_ATTESTATION_ENABLED` | boolean | Enabled controls whether the FIDO2 key-attestation registration endpoint accepts and verifies attestation objects. Off by default — like NativeAttestation, this is an explicit opt-in trust decision. |
| `wallet_provider.attestation.fido2_attestation.key_algorithms` | `WALLET_WALLET_PROVIDER_ATTESTATION_FIDO2_ATTESTATION_KEY_ALGORITHMS` | string list | KeyAlgorithms lists the signature algorithms an attested FIDO2 credential key may be for. Names as for wallet_provider.wia.pop_algorithms. Empty means every algorithm with an IANA-registered JWS name. This list covers FIDO2-attested keys only. |
| `wallet_provider.attestation.android_key_attestation.key_algorithms` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_KEY_ALGORITHMS` | string list | KeyAlgorithms lists the signature algorithms an attested Android key may be for: ES256, ES384 and ES512, the curves KeyMint attests. Empty means ES256 and ES384. This list covers Android-attested keys only, so hardware keys can stay on ES256 while other uses of keys move on. |
| `wallet_provider.attestation.android_key_attestation.trust_anchors_path` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_TRUST_ANCHORS_PATH` | string | TrustAnchorsPath is a file of PEM CERTIFICATE blocks: the pinned roots an attestation chain must end in. Unset and empty TrustAnchorsPEM mean no anchors, so nothing verifies. |
| `wallet_provider.attestation.android_key_attestation.trust_anchors_pem` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_TRUST_ANCHORS_PEM` | string | TrustAnchorsPEM is the same list given inline (for example from a mounted secret exposed as an environment variable). It is added to the anchors read from TrustAnchorsPath. |
| `wallet_provider.attestation.android_key_attestation.allowed_app_digests` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_ALLOWED_APP_DIGESTS` | string list | AllowedAppDigests are the SHA-256 digests (hex, optionally colon separated) of the signing certificates of the wallet apps whose keys are accepted. Every digest the chain reports for the app must be on the list. Empty: no app is accepted. |
| `wallet_provider.attestation.android_key_attestation.allowed_packages` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_ALLOWED_PACKAGES` | string list | AllowedPackages optionally narrows the accepted Android package names. Empty: any package whose signing digests are allowed. |
| `wallet_provider.attestation.android_key_attestation.status_list_url` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_STATUS_LIST_URL` | string | StatusListURL is Google's attestation revocation list. Default https://android.googleapis.com/attestation/status. |
| `wallet_provider.attestation.android_key_attestation.status_list_default_ttl_seconds` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_STATUS_LIST_DEFAULT_TTL_SECONDS` | integer | StatusListDefaultTTLSeconds is how long a fetched list is trusted when the response carries no Cache-Control max-age. Default 3600. The list is never used past its freshness: when it has expired and cannot be fetched, evidence is refused (fail closed). |
| `wallet_provider.attestation.android_key_attestation.enforcement` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_ENFORCEMENT` | string | Enforcement says what happens to evidence that is well formed but does not qualify (no trust anchors or app digests configured, a chain that does not end in a pinned anchor, a software security level, a key not generated in the keystore, no SIGN purpose, an app that is not allowed, and the boot-state requirements below):  	ignore (default)  the WIA issues and the instance key home stays 	                  unknown; a metric and a log line record the reason. 	reject            the request fails with 400 KEY_ATTESTATION_NOT_QUALIFYING 	                  and a machine-readable reason; nothing is recorded.  Evidence that is invalid (malformed, wrong key or challenge, revoked) is always refused whatever this says. |
| `wallet_provider.attestation.android_key_attestation.require_verified_boot` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_REQUIRE_VERIFIED_BOOT` | boolean | RequireVerifiedBoot, in reject mode, requires the attested verified boot state to be "verified". Unset means true; set false to switch it off. Ignored in ignore mode (the state is recorded either way). |
| `wallet_provider.attestation.android_key_attestation.require_locked_bootloader` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_REQUIRE_LOCKED_BOOTLOADER` | boolean | RequireLockedBootloader, in reject mode, requires the attested bootloader to be locked. Unset means true; set false to switch it off. |
| `wallet_provider.attestation.android_key_attestation.min_patch_level` | `WALLET_WALLET_PROVIDER_ATTESTATION_ANDROID_KEY_ATTESTATION_MIN_PATCH_LEVEL` | integer | MinPatchLevel, in reject mode, is the oldest accepted OS patch level as YYYYMM (for example 202601). 0 (default) means no requirement. |
| `wallet_provider.attestation.status_list.enabled` | `WALLET_WALLET_PROVIDER_ATTESTATION_STATUS_LIST_ENABLED` | boolean | Enabled controls whether `client_status`/`key_storage_status` are emitted at all. Defaults to true (CS-04 conformance); set false to go back to omitting them. |
| `wallet_provider.attestation.status_list.uri` | `WALLET_WALLET_PROVIDER_ATTESTATION_STATUS_LIST_URI` | string | URI overrides the status list URI the claims reference. Defaults to this wallet provider's own endpoint, "<server.base_url>/wallet-provider/status-list". Set it only when the list is published somewhere else (e.g. behind a CDN on a different host than server.base_url). |
| `wallet_provider.attestation.status_list.maintenance_period_seconds` | `WALLET_WALLET_PROVIDER_ATTESTATION_STATUS_LIST_MAINTENANCE_PERIOD_SECONDS` | integer | MaintenancePeriodSeconds is how far ahead of issuance the claims' `exp` — the revocation *maintenance* commitment, independent of the token's own `exp` (CS-04 §7.2's note; TS-03 clause 2.4.1) — is set. CS-04 §7.2.2 requires at least 31 days remaining at presentation; this defaults to 45 days so a WUA still satisfies that after sitting unused for a fortnight. Values below 31 days are rejected by Validate() when StatusList is enabled. |
| `wallet_provider.attestation.assurance.enabled` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_ENABLED` | boolean | Enabled switches the policy engine on. Default false. |
| `wallet_provider.attestation.assurance.rules_file` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_RULES_FILE` | string | RulesFile is the path to the SPOCP rules file (advanced form, one rule per line, each preceded by a "# id: <name>" comment line). Required when Enabled; an existing but empty file is valid and means every dimension resolves to its floor. The name must not end in .spocp or .bin (go-spocp auto-detects those as binary); use ".rules". |
| `wallet_provider.attestation.assurance.level_schemes` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_LEVEL_SCHEMES` | LevelSchemeList | LevelSchemes are the named level schemes available to the dimensions. The built-in "iso_18045" scheme is always available unless a scheme with that id is configured here. |
| `wallet_provider.attestation.assurance.key_storage_scheme` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_KEY_STORAGE_SCHEME` | string | KeyStorageScheme and UserAuthenticationScheme select the scheme (by id) used for each dimension. Default "iso_18045". |
| `wallet_provider.attestation.assurance.user_authentication_scheme` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_USER_AUTHENTICATION_SCHEME` | string |  |
| `wallet_provider.attestation.assurance.lower_by_claims_key_storage` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_LOWER_BY_CLAIMS_KEY_STORAGE` | boolean | LowerByClaims, per dimension: when true (default) the result is min(level the client claimed, level the rules grant) whenever the client sent a claim for that dimension; with no claim nothing is lowered. When false the rules are the sole authority and claims matter only through (claimed ...) groups in rules. |
| `wallet_provider.attestation.assurance.lower_by_claims_user_authentication` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_LOWER_BY_CLAIMS_USER_AUTHENTICATION` | boolean |  |
| `wallet_provider.attestation.assurance.certification.scheme` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_CERTIFICATION_SCHEME` | string | Scheme is the default certification scheme name for derived entries. |
| `wallet_provider.attestation.assurance.certification.levels` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_CERTIFICATION_LEVELS` | string list | Levels are the assurance levels of Scheme, strongest first. When Entries is empty one entry per level is derived, named after the level. |
| `wallet_provider.attestation.assurance.certification.entries` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_CERTIFICATION_ENTRIES` | CertificationEntryList | Entries are the named certifications, probed in order (list the strongest first); the first one a rule permits wins. |
| `wallet_provider.attestation.assurance.certification_basis_in_claim` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_CERTIFICATION_BASIS_IN_CLAIM` | boolean | CertificationBasisInClaim, when true, adds a "basis" member ({policy, rules}) to an object-valued certification claim. Default false and NOT spec-supported: OpenID4VCI 1.0/1.1 Appendix D defines certification as a URL string. See docs/assurance-policy.md. |
| `wallet_provider.attestation.assurance.wia_profile_schemes` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_WIA_PROFILE_SCHEMES` | WIAProfileSchemeList | WIAProfileSchemes are the named S-profile schemes available to the Wallet Instance Attestation (WIA) decision (assure-wia). The built-in "cs04_annex_c" scheme is always available unless one with that id is configured here. |
| `wallet_provider.attestation.assurance.wia_profile_scheme` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_WIA_PROFILE_SCHEME` | string | WIAProfileScheme selects the scheme (by id) the WIA profile is decided in. Default "cs04_annex_c". |
| `wallet_provider.attestation.assurance.wia_certification.entries` | `WALLET_WALLET_PROVIDER_ATTESTATION_ASSURANCE_WIA_CERTIFICATION_ENTRIES` | WIACertificationEntryList | Entries are probed in order (list the strongest first); the first one a rule permits wins. |

## trust

Environment prefix: `WALLET_TRUST`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `trust.pdp_url` | `WALLET_TRUST_PDP_URL` | string | PDPURL is the URL of the AuthZEN PDP (Policy Decision Point) for trust evaluation. When set, operates in "default deny" mode - trust decisions require PDP approval. When empty, trust evaluation is skipped by the flows (not supported outside development/testing); a direct trust.Service call with no PDP denies. |
| `trust.default_endpoint` | `WALLET_TRUST_DEFAULT_ENDPOINT` | string | DefaultEndpoint is deprecated. Use PDPURL instead. Retained for backward compatibility - if PDPURL is empty and DefaultEndpoint is set, DefaultEndpoint is used. Deprecated: This field will be removed in a future release. |
| `trust.registry_url` | `WALLET_TRUST_REGISTRY_URL` | string | RegistryURL is the URL for the VCTM registry service. |
| `trust.timeout` | `WALLET_TRUST_TIMEOUT` | integer | Timeout is the HTTP timeout for trust evaluation requests (seconds). |
| `trust.insecure_skip_verify` | `WALLET_TRUST_INSECURE_SKIP_VERIFY` | boolean | InsecureSkipVerify disables TLS certificate verification for PDP requests. Use only in development or when the PDP uses a self-signed certificate. |
| `trust.ca_cert_path` | `WALLET_TRUST_CA_CERT_PATH` | string | CACertPath is the path to a PEM-encoded CA certificate used to verify the PDP's TLS certificate. Set this when the PDP is signed by an internal/private CA. |
| `trust.jwt_algorithms` | `WALLET_TRUST_JWT_ALGORITHMS` | string list | JWTAlgorithms lists the signature algorithms accepted on the JWTs verified before a trust decision: signed issuer metadata, request objects and status list tokens. Names as for wallet_provider.wia.pop_algorithms. Empty means every algorithm with an IANA-registered JWS name, which leaves Brainpool out. RSA keys are not governed by this list. A key in an x5c certificate chain is an ECDSA (NIST curves), RSA, Ed25519, Ed448 or ML-DSA key; a Brainpool key is read from a JWK. |
| `trust.cache_disabled` | `WALLET_TRUST_CACHE_DISABLED` | boolean | CacheDisabled turns the engine's in-memory verifier trust cache off, so every flow asks the PDP again.  For testing, not for production. A trust decision - including a denial - is otherwise reused for CacheTTLSeconds, which makes iterating on trust configuration nearly impossible: fix the whitelist or the keys, redeploy the PDP, retry, and the wallet is still refused by a cached answer, with nothing in any log to say the answer was stale. It also means a PDP that is briefly unreachable takes a verifier down for the rest of the TTL. |
| `trust.cache_ttl_seconds` | `WALLET_TRUST_CACHE_TTL_SECONDS` | integer | CacheTTLSeconds is how long a verifier trust decision is reused. Zero selects the default of one hour. Ignored when CacheDisabled. |
| `trust.issuer.pdp_url` | `WALLET_TRUST_ISSUER_PDP_URL` | string | PDPURL overrides the global PDP URL for this specific flow. Empty inherits from global. Set to "none" to explicitly disable trust. |
| `trust.verifier.pdp_url` | `WALLET_TRUST_VERIFIER_PDP_URL` | string | PDPURL overrides the global PDP URL for this specific flow. Empty inherits from global. Set to "none" to explicitly disable trust. |

## session_store

Environment prefix: `WALLET_SESSION_STORE`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `session_store.type` | `WALLET_SESSION_STORE_TYPE` | string | Type is the session store type: "memory" or "redis" |
| `session_store.redis.address` | `WALLET_SESSION_STORE_REDIS_ADDRESS` | string |  |
| `session_store.redis.password` | `WALLET_SESSION_STORE_REDIS_PASSWORD` | string |  |
| `session_store.redis.db` | `WALLET_SESSION_STORE_REDIS_DB` | integer |  |
| `session_store.redis.key_prefix` | `WALLET_SESSION_STORE_REDIS_KEY_PREFIX` | string |  |
| `session_store.default_ttl_hours` | `WALLET_SESSION_STORE_DEFAULT_TTL_HOURS` | integer | DefaultTTL is the default session TTL in hours |

## features

Environment prefix: `WALLET_FEATURES`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `features.disable_opportunistic_request_encryption` | `WALLET_FEATURES_DISABLE_OPPORTUNISTIC_REQUEST_ENCRYPTION` | boolean | DisableOpportunisticRequestEncryption disables optional OID4VCI credential request encryption, including deferred requests, for issuer compatibility. Required request encryption and encryption needed for an encrypted response are unaffected. Default: false (opportunistic encryption enabled). |
| `features.proxy_enabled` | `WALLET_FEATURES_PROXY_ENABLED` | boolean | ProxyEnabled controls whether the /proxy endpoint is available. Set to false to disable the proxy (requires WebSocket engine for flows). Default: true (for backward compatibility) |
| `features.websocket_required` | `WALLET_FEATURES_WEBSOCKET_REQUIRED` | boolean | WebSocketRequired forces WebSocket transport for credential flows. When true, the proxy endpoint will return an error directing clients to use the WebSocket transport instead. Default: false |
| `features.credential_storage_enabled` | `WALLET_FEATURES_CREDENTIAL_STORAGE_ENABLED` | boolean | CredentialStorageEnabled controls whether server-side credential storage endpoints (/storage/vc/*) are available. By default, credentials are stored exclusively in the encrypted client-side private_data blob and the server-side storage path is unused. Set to true only if you need backward-compatible server-side credential storage. Default: false (server-side credential storage disabled) |

## security

Environment prefix: `WALLET_SECURITY`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `security.require_authorization_response_issuer` | `WALLET_SECURITY_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER` | boolean | RequireAuthorizationResponseIssuer enforces RFC 9207 issuer presence for OID4VCI authorization responses even when AS metadata omits support. Enable for FAPI deployments. Default: false. Advertised support always requires iss; any supplied issuer must match the original AS exactly. |
| `security.auth_rate_limit.enabled` | `WALLET_SECURITY_AUTH_RATE_LIMIT_ENABLED` | boolean | Enabled controls whether rate limiting is active |
| `security.auth_rate_limit.max_attempts` | `WALLET_SECURITY_AUTH_RATE_LIMIT_MAX_ATTEMPTS` | integer | MaxAttempts is the maximum number of login/registration attempts per window Default: 10 |
| `security.auth_rate_limit.window_seconds` | `WALLET_SECURITY_AUTH_RATE_LIMIT_WINDOW_SECONDS` | integer | WindowSeconds is the time window for rate limiting (in seconds) Default: 60 (1 minute) |
| `security.auth_rate_limit.lockout_seconds` | `WALLET_SECURITY_AUTH_RATE_LIMIT_LOCKOUT_SECONDS` | integer | LockoutSeconds is how long to lock out after exceeding the limit Default: 300 (5 minutes) |
| `security.oidc_gate_rate_limit.per_ip.enabled` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_IP_ENABLED` | boolean | Enabled controls whether the per-IP limit is active. Default: true |
| `security.oidc_gate_rate_limit.per_ip.max_attempts` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_IP_MAX_ATTEMPTS` | integer | MaxAttempts is the number of token-bearing gate requests one client IP may make per window. Default: 30 |
| `security.oidc_gate_rate_limit.per_ip.window_seconds` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_IP_WINDOW_SECONDS` | integer | WindowSeconds is the rate-limit window in seconds. Default: 60 |
| `security.oidc_gate_rate_limit.per_ip.lockout_seconds` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_IP_LOCKOUT_SECONDS` | integer | LockoutSeconds is how long a client IP is refused after exceeding the limit, and the Retry-After it is sent. Default: 60 |
| `security.oidc_gate_rate_limit.per_tenant.enabled` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_TENANT_ENABLED` | boolean | Enabled controls whether the per-tenant limit is active. Default: true |
| `security.oidc_gate_rate_limit.per_tenant.max_attempts` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_TENANT_MAX_ATTEMPTS` | integer | MaxAttempts is the number of token-bearing gate requests one tenant may receive per window, across all clients. Default: 300 |
| `security.oidc_gate_rate_limit.per_tenant.window_seconds` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_TENANT_WINDOW_SECONDS` | integer | WindowSeconds is the rate-limit window in seconds. Default: 60 |
| `security.oidc_gate_rate_limit.per_tenant.lockout_seconds` | `WALLET_SECURITY_OIDC_GATE_RATE_LIMIT_PER_TENANT_LOCKOUT_SECONDS` | integer | LockoutSeconds is how long a tenant is refused after exceeding the limit, and the Retry-After it is sent. Default: 60 |
| `security.aaguid_blacklist.enabled` | `WALLET_SECURITY_AAGUID_BLACKLIST_ENABLED` | boolean | Enabled controls whether AAGUID blacklist checking is active |
| `security.aaguid_blacklist.aaguids` | `WALLET_SECURITY_AAGUID_BLACKLIST_AAGUIDS` | string list | AAGUIDs is a list of blocked AAGUIDs (hex-encoded UUIDs without dashes) Example: ["00000000000000000000000000000000"] to block zero AAGUID |
| `security.aaguid_blacklist.reject_unknown` | `WALLET_SECURITY_AAGUID_BLACKLIST_REJECT_UNKNOWN` | boolean | RejectUnknown rejects authenticators with zero/unknown AAGUIDs Default: false (permissive - allows unknown authenticators) |
| `security.challenge_cleanup.enabled` | `WALLET_SECURITY_CHALLENGE_CLEANUP_ENABLED` | boolean | Enabled controls whether the cleanup worker runs |
| `security.challenge_cleanup.interval_seconds` | `WALLET_SECURITY_CHALLENGE_CLEANUP_INTERVAL_SECONDS` | integer | IntervalSeconds is how often to run cleanup (in seconds) Default: 300 (5 minutes) |
| `security.token_blacklist.enabled` | `WALLET_SECURITY_TOKEN_BLACKLIST_ENABLED` | boolean | Enabled controls whether token blacklist checking is active |
| `security.token_blacklist.cleanup_interval_seconds` | `WALLET_SECURITY_TOKEN_BLACKLIST_CLEANUP_INTERVAL_SECONDS` | integer | CleanupIntervalSeconds is how often to clean up expired blacklist entries Default: 3600 (1 hour) |
| `security.token_blacklist.backend` | `WALLET_SECURITY_TOKEN_BLACKLIST_BACKEND` | string | Backend selects where revoked access-token jtis and revoked users are kept: "memory" (per process; lost on restart, not seen by other replicas) or "storage" (the shared MongoDB or PostgreSQL storage backend; shared by all replicas and survives restarts). Empty means "storage" when storage.type is mongodb or postgres and "memory" otherwise. |
| `security.webauthn.attestation_conveyance` | `WALLET_SECURITY_WEBAUTHN_ATTESTATION_CONVEYANCE` | string | AttestationConveyance controls how the RP requests attestation from authenticators. Valid values: "none", "indirect", "direct", "enterprise" Default: "none" (recommended for most deployments - avoids certificate validation issues) Use "direct" only if you need to verify authenticator makes/models. |

## http_client

Environment prefix: `WALLET_HTTP_CLIENT`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `http_client.proxy_url` | `WALLET_HTTP_CLIENT_PROXY_URL` | string | ProxyURL is the URL of the HTTP proxy for egress requests (e.g., http://proxy:8080) |
| `http_client.timeout` | `WALLET_HTTP_CLIENT_TIMEOUT` | integer | Timeout is the timeout for HTTP requests in seconds (default: 30) |
| `http_client.insecure_skip_verify` | `WALLET_HTTP_CLIENT_INSECURE_SKIP_VERIFY` | boolean | InsecureSkipVerify disables TLS certificate verification (not recommended for production) |
| `http_client.allow_private_ips` | `WALLET_HTTP_CLIENT_ALLOW_PRIVATE_IPS` | boolean | AllowPrivateIPs permits outbound requests to private/internal/loopback/link-local ranges. Required when credential issuers run on Docker, k8s internal networks, or localhost. Default: false (private/loopback/cloud-metadata IPs are blocked by the SSRF DialContext). Set to true when issuers are hosted on internal networks (dev/staging environments). Env: WALLET_HTTP_CLIENT_ALLOW_PRIVATE_IPS |
| `http_client.allow_http` | `WALLET_HTTP_CLIENT_ALLOW_HTTP` | boolean | AllowHTTP permits non-TLS (plain HTTP) for every fetch that goes through the client this configuration builds - request objects, issuer and verifier metadata, JWKS, logos, registry and proxy calls and Token Status List fetches (status_check) - not only for metadata resolution, which was its scope while the resolver was the sole consumer. Code that builds its own client rather than taking this one is not governed by it; see NewHTTPClient for which paths those are. Default: false (HTTPS required). Use only for local development. It is not the only setting that permits plaintext: see AllowsPlaintext, which is what every check in the codebase actually consults. Env: WALLET_HTTP_CLIENT_ALLOW_HTTP |
| `http_client.metadata_type` | `WALLET_HTTP_CLIENT_METADATA_TYPE` | string | MetadataType selects which representation of OpenID4VCI issuer metadata the wallet requests and accepts (OpenID4VCI 12.2.2). One of: "prefer-signed" (default), "require-signed", "prefer-unsigned", "require-unsigned", "any". Each request carries one Accept value. A compliant issuer answers 406 when it cannot serve it. prefer-signed asks for application/jwt, and after a 406 (and only a 406; every other status is terminal) retries once with application/json; prefer-unsigned is the mirror image. A signed response that is present but fails verification is always an error and never triggers the fallback. require-signed asks only for application/jwt and rejects unsigned metadata; require-unsigned asks only for application/json and rejects application/jwt; neither falls back. any sends one request accepting both and takes what the issuer serves. The prefer-* modes retry the other form only after an HTTP 406. An issuer that answers a different 4xx (400, 415, ...) to an Accept header it cannot satisfy is not negotiating, so the wallet does not retry; serve such issuers with "any", which sends a single request with Accept: application/jwt, application/json and needs no retry. Unknown values are rejected at startup. Env: WALLET_HTTP_CLIENT_METADATA_TYPE Read only by the issuer-metadata resolvers, which the backend role (for AuthZEN proxy URL resolution) and the engine role build. The registry role builds no resolver and ignores the field. |
| `http_client.metadata_cache_disabled` | `WALLET_HTTP_CLIENT_METADATA_CACHE_DISABLED` | boolean | MetadataCacheDisabled turns off caching of OpenID4VCI issuer metadata, so every resolution fetches it afresh. This covers the issuer-metadata resolvers (engine and AuthZEN proxy) and the backend's GET /issuer/:id/metadata endpoint cache. Useful for testing scenarios where the same issuer URL is reused with different metadata. Env: WALLET_HTTP_CLIENT_METADATA_CACHE_DISABLED |
| `http_client.trusted_idp_hosts` | `WALLET_HTTP_CLIENT_TRUSTED_IDP_HOSTS` | string list | TrustedIdPHosts lists hostnames of operator-configured OIDC identity providers that may resolve to private/loopback/link-local addresses. It applies only to the client NewIdPHTTPClient builds (the AS's OIDC discovery, token exchange and JWKS fetches), never to the client used for issuers, verifiers and other counterparties. Matching is by exact, case-insensitive hostname of every request, redirect hops and the token_endpoint/jwks_uri named by a discovery document included, so a discovery document cannot steer the request to an unlisted internal host. Cloud metadata endpoints stay blocked regardless. Only the wallet server's AS reads this setting; the registry has no identity-provider client and ignores it. Env: WALLET_HTTP_CLIENT_TRUSTED_IDP_HOSTS (comma-separated) |

## authzen_proxy

Environment prefix: `WALLET_AUTHZEN_PROXY`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `authzen_proxy.enabled` | `WALLET_AUTHZEN_PROXY_ENABLED` | boolean | Enabled controls whether the /v1/evaluate endpoint is available. Default: true (set in defaultConfig) |
| `authzen_proxy.pdp_url` | `WALLET_AUTHZEN_PROXY_PDP_URL` | string | PDPURL is the backend PDP URL to proxy requests to. If empty, uses the global trust.pdp_url configuration. |
| `authzen_proxy.timeout` | `WALLET_AUTHZEN_PROXY_TIMEOUT` | integer | Timeout is the timeout for PDP requests in seconds. Default: 30 |
| `authzen_proxy.rules_file` | `WALLET_AUTHZEN_PROXY_RULES_FILE` | string | RulesFile is the path to a SPOCP rules file for query authorization. If empty, default wallet rules are used. |
| `authzen_proxy.issuer_entitlement_mode` | `WALLET_AUTHZEN_PROXY_ISSUER_ENTITLEMENT_MODE` | string | IssuerEntitlementMode decides what happens when a PID or attestation provider is not registered for what it is offering: "warn" (default, report and continue), "fail" (refuse), or "off" (do not check).  The default is warn, not fail, because the ARF obligation to verify registration certificates applies 24 months after the amending Regulation enters into force. Until then, refusing a provider that has simply not been registered yet would break issuance that is currently legitimate. An unrecognised value is treated as warn rather than off, so a typo cannot silently disable the check. |
| `authzen_proxy.allow_resolution` | `WALLET_AUTHZEN_PROXY_ALLOW_RESOLUTION` | boolean | AllowResolution controls whether resolution-only requests are allowed. Resolution requests fetch metadata (DID documents, entity configs) without key validation. Default: true |
| `authzen_proxy.fail_open_on_tenant_lookup_error` | `WALLET_AUTHZEN_PROXY_FAIL_OPEN_ON_TENANT_LOOKUP_ERROR` | boolean | FailOpenOnTenantLookupError controls behavior when per-tenant PDP lookup fails. If false (default), tenant lookup errors return an error to the client. If true, falls back to the global PDP URL on lookup errors. Security note: fail-closed (false) prevents bypassing per-tenant security policies. |

## audit

Environment prefix: `WALLET_AUDIT`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `audit.enabled` | `WALLET_AUDIT_ENABLED` | boolean | Enabled enables SET audit event emission. |
| `audit.issuer` | `WALLET_AUDIT_ISSUER` | string | Issuer is the iss claim in SET records (e.g. "https://wallet.siros.org"). |
| `audit.key_path` | `WALLET_AUDIT_KEY_PATH` | string | KeyPath is the path to a PEM-encoded EC private key for signing SET records. |
| `audit.key_id` | `WALLET_AUDIT_KEY_ID` | string | KeyID is the kid used in SET JWS headers. |
| `audit.identity_events` | `WALLET_AUDIT_IDENTITY_EVENTS` | string list | IdentityEvents selects which enterprise-identity (OIDC gate) audit events are emitted, by short name: bound, verified, mismatch, gate_bypass. Default: none. Requires enabled. The subject is only ever emitted as a hash. Unknown names are rejected at startup. Env: WALLET_AUDIT_IDENTITY_EVENTS (comma-separated) |

## presentation

Environment prefix: `WALLET_PRESENTATION`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `presentation.dcql_consent_check` | `WALLET_PRESENTATION_DCQL_CONSENT_CHECK` | DCQLConsentCheckMode | DCQLConsentCheck compares the user's consent (selected credential query ids and disclosed claims) with the DCQL query the backend sent to the client, before any signing. The frontend is not trusted to have honoured the query. Values: `off` (no check); `warn` (default: log a warning with the reason class and query id, never refuse; claim-path matching can disagree with a real verifier's notion of a path, so a deployer opts into enforcement); `enforce` (refuse with PRESENTATION_ERROR and answer the verifier access_denied, without signing). Nothing about claim names or values is logged. Not enforced: credential_sets satisfaction (only that no query outside every option is selected), `values` constraints, and the contents of the resulting vp_token. Unknown values fail at startup. Env: WALLET_PRESENTATION_DCQL_CONSENT_CHECK |

## status_check

Environment prefix: `WALLET_STATUS_CHECK`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `status_check.enabled` | `WALLET_STATUS_CHECK_ENABLED` | boolean | Enabled turns the API on; when false the route answers 503 STATUS_NOT_SUPPORTED. Default: true. Status list URIs are chosen by the caller, so lists are fetched like any other untrusted URL, under the http_client policy: HTTPS only and no private, loopback, link-local or cloud-metadata addresses unless http_client.allow_http or http_client.allow_private_ips (or insecure_skip_verify) is set, e.g. for a local test issuer. Fetched lists are always signature-verified and their signer trust-evaluated. Env: WALLET_STATUS_CHECK_ENABLED |
| `status_check.status_list_signer_fallback` | `WALLET_STATUS_CHECK_STATUS_LIST_SIGNER_FALLBACK` | boolean | StatusListSignerFallback: when go-trust errors on the `status-list-signer` evaluation and this is true (default), ask once more as `credential-issuer`; when false the list is undetermined (trust_unavailable). A genuine negative never falls back. Env: WALLET_STATUS_CHECK_STATUS_LIST_SIGNER_FALLBACK |
| `status_check.status_list_min_entries` | `WALLET_STATUS_CHECK_STATUS_LIST_MIN_ENTRIES` | integer | StatusListMinEntries rejects a list with fewer entries once inflated (bytes*8/bits) as undetermined (list_too_small). Default 0: no minimum, as the draft sets none; set e.g. 131072 only if every status issuer you rely on publishes at least that. Must not be negative. Env: WALLET_STATUS_CHECK_STATUS_LIST_MIN_ENTRIES |
| `status_check.status_list_max_concurrent_loads` | `WALLET_STATUS_CHECK_STATUS_LIST_MAX_CONCURRENT_LOADS` | integer | StatusListMaxConcurrentLoads bounds concurrent list fetch-and-inflate loads across all requests; each can hold up to 36 MiB, which the cache limit does not cover. A request waiting for a slot gives up at its deadline (budget_exhausted). 0 (default) means 8. Must not be negative. Env: WALLET_STATUS_CHECK_STATUS_LIST_MAX_CONCURRENT_LOADS |
| `status_check.max_lists_per_request` | `WALLET_STATUS_CHECK_MAX_LISTS_PER_REQUEST` | integer | MaxListsPerRequest caps the lists per request (over it: 400 TOO_MANY_URIS). Clients should ask for 1-3 to limit what the server learns. 0 (default) means 20. Env: WALLET_STATUS_CHECK_MAX_LISTS_PER_REQUEST |
| `status_check.request_timeout_seconds` | `WALLET_STATUS_CHECK_REQUEST_TIMEOUT_SECONDS` | integer | RequestTimeoutSeconds is the deadline of one request, covering all its lists; unfinished lists are undetermined (budget_exhausted). Must stay under the 15 s HTTP write timeout. 0 (default) means 8; at most 12. Env: WALLET_STATUS_CHECK_REQUEST_TIMEOUT_SECONDS |
| `status_check.max_list_bytes` | `WALLET_STATUS_CHECK_MAX_LIST_BYTES` | integer | MaxListBytes caps one returned compressed `lst`; a larger list is undetermined (too_large). 0 (default) means 2097152 (2 MiB). Must not be negative. Env: WALLET_STATUS_CHECK_MAX_LIST_BYTES |
| `status_check.rate_limit.enabled` | `WALLET_STATUS_CHECK_RATE_LIMIT_ENABLED` | boolean | Enabled controls whether rate limiting is active |
| `status_check.rate_limit.max_attempts` | `WALLET_STATUS_CHECK_RATE_LIMIT_MAX_ATTEMPTS` | integer | MaxAttempts is the maximum number of login/registration attempts per window Default: 10 |
| `status_check.rate_limit.window_seconds` | `WALLET_STATUS_CHECK_RATE_LIMIT_WINDOW_SECONDS` | integer | WindowSeconds is the time window for rate limiting (in seconds) Default: 60 (1 minute) |
| `status_check.rate_limit.lockout_seconds` | `WALLET_STATUS_CHECK_RATE_LIMIT_LOCKOUT_SECONDS` | integer | LockoutSeconds is how long to lock out after exceeding the limit Default: 300 (5 minutes) |

## registry

Registry configures the VCTM registry role (--mode=registry). It replaces the retired standalone registry configuration file (configs/registry.yaml, REGISTRY_* environment variables).

Environment prefix: `WALLET_REGISTRY`

| YAML Key | Env Variable | Type | Description |
|----------|-------------|------|-------------|
| `registry.source.url` | `WALLET_REGISTRY_SOURCE_URL` | string | URL of the upstream registry. The actual endpoint is determined by the Mode setting. |
| `registry.source.mode` | `WALLET_REGISTRY_SOURCE_MODE` | RegistryAPIMode | Mode selects which API endpoint to use: "ts11" (default) or "registry" (all credentials). |
| `registry.source.local_overrides` | `WALLET_REGISTRY_SOURCE_LOCAL_OVERRIDES` | string list | LocalOverrides is a list of local file or directory paths containing VCTM JSON files. These are loaded at startup and take priority over entries fetched from the remote registry. Directories are scanned for *.json files. Entries are keyed by their "vct" field. |
| `registry.source.poll_interval` | `WALLET_REGISTRY_SOURCE_POLL_INTERVAL` | duration | PollInterval is how often to poll the upstream registry for updates |
| `registry.source.timeout` | `WALLET_REGISTRY_SOURCE_TIMEOUT` | duration | Timeout for HTTP requests to the upstream registry |
| `registry.sources` | `WALLET_REGISTRY_SOURCES` | RegistryRemoteSourceConfig list | Sources is an ordered list of remote registry URLs to fetch from. Schemas fetched from later sources in the list overwrite earlier ones, allowing a registry to extend or override another. When non-empty, the Source.URL field is ignored for remote fetching (Source.PollInterval and Source.LocalOverrides remain global settings). |
| `registry.cache.path` | `WALLET_REGISTRY_CACHE_PATH` | string | Path to the cache file (JSON format) |
| `registry.cache.max_age` | `WALLET_REGISTRY_CACHE_MAX_AGE` | duration | MaxAge is the maximum age of cached data before forcing a refresh |
| `registry.dynamic_cache.enabled` | `WALLET_REGISTRY_DYNAMIC_CACHE_ENABLED` | boolean | Enabled controls whether dynamic URL fetching is active |
| `registry.dynamic_cache.default_ttl` | `WALLET_REGISTRY_DYNAMIC_CACHE_DEFAULT_TTL` | duration | DefaultTTL is the default cache TTL for dynamically fetched VCTMs when no HTTP cache headers are present |
| `registry.dynamic_cache.max_ttl` | `WALLET_REGISTRY_DYNAMIC_CACHE_MAX_TTL` | duration | MaxTTL is the maximum cache TTL to respect from HTTP headers Values larger than this will be capped |
| `registry.dynamic_cache.min_ttl` | `WALLET_REGISTRY_DYNAMIC_CACHE_MIN_TTL` | duration | MinTTL is the minimum cache TTL; shorter values from HTTP headers will be bumped up to this value |
| `registry.dynamic_cache.timeout` | `WALLET_REGISTRY_DYNAMIC_CACHE_TIMEOUT` | duration | Timeout for HTTP requests when fetching VCTMs dynamically |
| `registry.dynamic_cache.allowed_hosts` | `WALLET_REGISTRY_DYNAMIC_CACHE_ALLOWED_HOSTS` | string list | AllowedHosts is an optional list of host patterns (regexps) that are allowed for dynamic fetching. If empty, all HTTPS hosts are allowed. |
| `registry.image_embed.enabled` | `WALLET_REGISTRY_IMAGE_EMBED_ENABLED` | boolean | Enabled controls whether image embedding is active |
| `registry.image_embed.max_image_size` | `WALLET_REGISTRY_IMAGE_EMBED_MAX_IMAGE_SIZE` | integer | MaxImageSize is the maximum size in bytes for images to embed Images larger than this will be left as URLs |
| `registry.image_embed.timeout` | `WALLET_REGISTRY_IMAGE_EMBED_TIMEOUT` | duration | Timeout for fetching individual images |
| `registry.image_embed.concurrent_fetches` | `WALLET_REGISTRY_IMAGE_EMBED_CONCURRENT_FETCHES` | integer | ConcurrentFetches is the maximum number of concurrent image fetches |
| `registry.filter.include_patterns` | `WALLET_REGISTRY_FILTER_INCLUDE_PATTERNS` | string list | IncludePatterns are regexps that VCT IDs must match to be included If empty, all VCT IDs are included (unless excluded) |
| `registry.filter.exclude_patterns` | `WALLET_REGISTRY_FILTER_EXCLUDE_PATTERNS` | string list | ExcludePatterns are regexps that cause VCT IDs to be excluded |
| `registry.rate_limit.enabled` | `WALLET_REGISTRY_RATE_LIMIT_ENABLED` | boolean | Enabled controls whether rate limiting is active |
| `registry.rate_limit.authenticated_rpm` | `WALLET_REGISTRY_RATE_LIMIT_AUTHENTICATED_RPM` | integer | AuthenticatedRPM is requests per minute for authenticated clients |
| `registry.rate_limit.unauthenticated_rpm` | `WALLET_REGISTRY_RATE_LIMIT_UNAUTHENTICATED_RPM` | integer | UnauthenticatedRPM is requests per minute for unauthenticated clients |
| `registry.rate_limit.burst_multiplier` | `WALLET_REGISTRY_RATE_LIMIT_BURST_MULTIPLIER` | integer | BurstMultiplier allows bursts of this multiple of the rate limit |
| `registry.require_auth` | `WALLET_REGISTRY_REQUIRE_AUTH` | boolean | RequireAuth requires a valid access token on all registry requests. If false (default), unauthenticated access is allowed (with the lower unauthenticated rate limit); valid tokens are still recognised. Tokens are validated with the same go-tokenauth validator as the other roles; see ValidateRegistry for the as.* fields this needs when the registry runs without the auth role. |

