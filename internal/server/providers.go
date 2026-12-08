// Package server contains RouteProvider implementations for different modes.
// Each provider contributes routes to a shared HTTP server managed by server.Manager.
package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	tokenvalidator "github.com/sirosfoundation/go-tokenauth/validator"

	"github.com/sirosfoundation/go-wallet-backend/internal/api"
	"github.com/sirosfoundation/go-wallet-backend/internal/as"
	"github.com/sirosfoundation/go-wallet-backend/internal/backend"
	wsengine "github.com/sirosfoundation/go-wallet-backend/internal/engine"
	"github.com/sirosfoundation/go-wallet-backend/internal/registry"
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/tokengate"
	"github.com/sirosfoundation/go-wallet-backend/pkg/audit"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/issuermetadata"
	"github.com/sirosfoundation/go-wallet-backend/pkg/middleware"
)

// audienceWalletBackend is the token audience of this backend's own API.
const audienceWalletBackend = "wallet-backend"

// =============================================================================
// Auth Provider - handles authentication routes only
// =============================================================================

// AuthProvider provides authentication routes (WebAuthn, login, register)
type AuthProvider struct {
	cfg            *config.Config
	logger         *zap.Logger
	store          backend.Backend
	services       *service.Services
	handlers       *api.Handlers
	roles          []string
	tokenValidator *tokenvalidator.Validator
	// tenants is the cached tenant lookup of the auth middleware, shared across the process.
	tenants        middleware.TenantLookup
	wiaRateLimiter *middleware.AuthRateLimiter
	// statusRateLimiter limits the status list API per caller (user, else tenant);
	// it holds counters only.
	statusRateLimiter *middleware.AuthRateLimiter
	// gateRateLimiter feeds the AS module's passkey OIDC gates (per-IP and per-tenant buckets).
	gateRateLimiter *middleware.OIDCGateRateLimiter
}

// NewAuthProvider creates a new auth route provider
// newServices is a variable so tests can count constructions: each Services may
// own an HSM-backed wallet-provider signer, so the backend role builds one.
var newServices = service.NewServices

func NewAuthProvider(cfg *config.Config, store backend.Backend, logger *zap.Logger, roles []string) *AuthProvider {
	warnProcessLocalState(cfg, logger, true)
	services := newServices(store, cfg, logger)
	services.Start()
	handlers := api.NewHandlers(services, cfg, logger, roles)
	return &AuthProvider{
		cfg:             cfg,
		logger:          logger,
		store:           store,
		services:        services,
		handlers:        handlers,
		roles:           roles,
		wiaRateLimiter:  middleware.NewAuthRateLimiter(cfg.WalletProvider.WIA.RateLimit, logger.Named("wia")),
		gateRateLimiter: middleware.NewOIDCGateRateLimiter(cfg.Security.OIDCGateRateLimit, logger),

		statusRateLimiter: middleware.NewAuthRateLimiter(cfg.StatusCheck.RateLimit, logger.Named("status")),
	}
}

func (p *AuthProvider) Transport() Transport { return TransportHTTP }
func (p *AuthProvider) Name() string         { return "auth" }

// Services returns the auth provider's service aggregate.
func (p *AuthProvider) Services() *service.Services { return p.services }

// LogLegacyTokenStatus logs the legacy AS removal and warns about settings that no longer have
// effect (Config.DeprecatedSettings). Call it once per process from cmd/server;
// as.legacy.enabled=true never gets this far (Config.Validate refuses it).
func LogLegacyTokenStatus(cfg *config.Config, logger *zap.Logger) {
	for _, name := range cfg.DeprecatedSettings() {
		logger.Warn("Ignoring removed configuration setting: the legacy HMAC authorization server no longer exists; remove this setting",
			zap.String("setting", name))
	}
	logger.Info("The legacy HMAC authorization server has been removed: only AS-issued session tokens (X-Token-Mode: session) are accepted; legacy clients get 410 legacy_tokens_disabled")
}

// Close stops background workers in the auth provider.
func (p *AuthProvider) Close() error {
	p.services.Stop()
	return nil
}

func (p *AuthProvider) RegisterRoutes(router *gin.Engine) {
	// Public auth routes (no authentication required)
	public := router.Group("/")
	{
		// The removed login/registration/refresh endpoints answer 410 legacy_tokens_disabled for one
		// release, pointing at /auth/passkey/* with X-Token-Mode: session.
		removed := public.Group("/user")
		removed.Use(middleware.NoCacheMiddleware(), middleware.LegacyEndpointRemoved())
		{
			removed.POST("/register")
			removed.POST("/login")
			removed.POST("/register-webauthn-begin")
			removed.POST("/register-webauthn-finish")
			removed.POST("/login-webauthn-begin")
			removed.POST("/login-webauthn-finish")
			removed.POST("/session/refresh")
		}

		// Public tenant configuration (for OIDC gate discovery)
		// Two routes for compatibility: legacy /tenant/:id/config and new /api/v1/tenants/:id/config
		tenant := public.Group("/tenant")
		{
			tenant.GET("/:id/config", p.handlers.GetTenantConfig)
		}
		apiV1 := public.Group("/api/v1")
		{
			apiV1.GET("/tenants/:id/config", p.handlers.GetTenantConfig)
		}

		// Auth check helper
		public.GET("/helper/auth-check", p.handlers.AuthCheck)
		public.POST("/helper/auth-check", p.handlers.AuthCheck)
	}

	// Verified status list API. Not in the protected group, whose
	// NoCacheMiddleware would override this response's own Cache-Control.
	// Always registered: when disabled the handler answers 503 STATUS_NOT_SUPPORTED.
	statusGroup := router.Group("/status/v1")
	statusGroup.Use(p.authMiddleware())
	statusGroup.Use(middleware.RequireAudience(audienceWalletBackend))
	statusGroup.POST("/lists",
		requireCallerIdentity(),
		middleware.AuthRateLimitMiddlewareWithResponse(p.statusRateLimiter, wiaCallerIdentifier, gin.H{
			"error":   "RATE_LIMIT_EXCEEDED",
			"message": "Too many status list requests, please retry later",
		}),
		middleware.MustHaveTAC("r"),
		p.handlers.StatusLists)

	// Protected auth routes (session management)
	protected := router.Group("/")
	protected.Use(
		middleware.NoCacheMiddleware(),
		p.authMiddleware(),
		// Account, wallet and tenant-config routes need a user; anonymous tokens
		// are for registry lookups only.
		middleware.RequireUser(),
	)
	// These are general user-facing routes, not the narrow-purpose calls
	// (trust evaluation, engine transport) an identity-free anonymous token
	// is scoped to - reject a wallet-registry-only token here.
	protected.Use(middleware.RequireAudience(audienceWalletBackend))
	{
		// User session routes (authenticated)
		session := protected.Group("/user/session")
		{
			session.GET("/account-info", middleware.MustHaveTAC("r"), p.handlers.GetAccountInfo)
			session.POST("/settings", middleware.MustHaveTAC("w"), p.handlers.UpdateSettings)
			session.GET("/private-data", middleware.MustHaveTAC("r"), p.handlers.GetPrivateData)
			session.POST("/private-data", middleware.MustHaveTAC("w"), p.handlers.UpdatePrivateData)
			session.DELETE("/", requireTACUnlessStepUp("d"), p.handlers.DeleteUser)
			// Step-up for DELETE /user/session: only mints assertion options, so `w` (it
			// stores a short-lived challenge) rather than `d`, which a passkey session
			// holds only under the default max TAC `rwlid`, not when restricted to `rwl`.
			session.POST("/delete-begin", middleware.MustHaveTAC("w"), p.handlers.BeginDeleteAccount)
			// Logout: blacklists the caller's own current token (see
			// api.Handlers.Logout / #382). This handler existed since the
			// blacklist itself was added but was never actually registered
			// on any route - the write side of the blacklist was as
			// unreachable as the read side (AuthMiddleware's hardcoded nil)
			// that #382 is about. No TAC restriction ("" - trivially
			// satisfied): revoking your own already-presented token isn't a
			// read/write/list/insert/delete on any object, just proof you
			// hold a valid token at all.
			session.POST("/logout", middleware.MustHaveTAC(""), p.handlers.Logout)

			// WebAuthn credential management
			session.POST("/webauthn/register-begin", middleware.MustHaveTAC("i"), p.handlers.StartAddWebAuthnCredential)
			session.POST("/webauthn/register-finish", middleware.MustHaveTAC("i"), p.handlers.FinishAddWebAuthnCredential)
			session.POST("/webauthn/credential/:id/rename", middleware.MustHaveTAC("w"), p.handlers.RenameWebAuthnCredential)
			session.POST("/webauthn/credential/:id/delete", middleware.MustHaveTAC("d"), p.handlers.DeleteWebAuthnCredential)
			// Wallet instance lifecycle, self-service (SID-AUTH-06). `l`, not `r`: a
			// listing gated on `r` would let a read-only token enumerate.
			session.GET("/instances", middleware.MustHaveTAC("l"), p.handlers.ListMyWalletInstances)
			// `w`: logout-everywhere changes state but destroys nothing. There is no
			// self-service instance revocation: it is irreversible and could lock a user
			// out behind their last passkey.
			session.POST("/logout-all", middleware.MustHaveTAC("w"), p.handlers.LogoutEverywhere)
		}
		protected.DELETE("/user/session", requireTACUnlessStepUp("d"), p.handlers.DeleteUser)

		// Issuer routes
		issuerGroup := protected.Group("/issuer")
		{
			issuerGroup.GET("/all", middleware.MustHaveTAC("l"), p.handlers.GetAllIssuers)
			issuerGroup.GET("/:id/metadata", middleware.MustHaveTAC("r"), p.handlers.GetIssuerMetadata)
		}

		// Verifier routes
		verifierGroup := protected.Group("/verifier")
		{
			verifierGroup.GET("/all", middleware.MustHaveTAC("l"), p.handlers.GetAllVerifiers)
		}

		// Helper routes
		protected.POST("/helper/get-cert", middleware.MustHaveTAC("r"), p.handlers.GetCertificate)

		// Proxy routes (can be disabled via features.proxy_enabled)
		if p.cfg.Features.ProxyEnabled {
			protected.POST("/proxy", middleware.MustHaveTAC("r"), p.handlers.ProxyRequest)
		}

		// Keystore routes
		keystoreGroup := protected.Group("/keystore")
		{
			keystoreGroup.GET("/status", middleware.MustHaveTAC("r"), p.handlers.KeystoreStatus)
		}

		// Wallet provider routes
		walletProvider := protected.Group("/wallet-provider")
		{
			walletProvider.POST("/key-attestation/generate", middleware.MustHaveTAC("w"), p.handlers.GenerateKeyAttestation)
			// Dry-run of the assurance decisions; verifies a FIDO2 attestation, so
			// it is rate-limited like the WIA routes.
			walletProvider.POST("/assurance-preview", middleware.AuthRateLimitMiddlewareWithIdentifier(p.wiaRateLimiter, wiaCallerIdentifier), middleware.MustHaveTAC("w"), p.handlers.AssurancePreview)
			if p.cfg.WalletProvider.WIA.Enabled && p.services.WIA != nil {
				wiaLimit := middleware.AuthRateLimitMiddlewareWithIdentifier(p.wiaRateLimiter, wiaCallerIdentifier)
				walletProvider.POST("/wia/challenge", wiaLimit, middleware.MustHaveTAC("w"), p.handlers.WIAChallenge)
				walletProvider.POST("/wia/generate", wiaLimit, middleware.MustHaveTAC("w"), p.handlers.WIAGenerate)
			}
			if p.services.FIDO2Attestation != nil && p.services.FIDO2Attestation.IsEnabled() {
				walletProvider.POST("/fido2-attestation/register", middleware.MustHaveTAC("w"), p.handlers.FIDO2AttestationRegister)
			}
		}
	}
}

// wiaCallerIdentifier extracts the authenticated caller's identity (set by the
// auth middleware) to key the WIA per-caller rate limiter. Falls back to the
// tenant, then to the shared anonymous bucket, matching AuthRateLimiter's
// existing privacy-preserving default.
func wiaCallerIdentifier(c *gin.Context) string {
	if userID := c.GetString("user_id"); userID != "" {
		return userID
	}
	if tenantID := c.GetString("tenant_id"); tenantID != "" {
		return tenantID
	}
	return ""
}

// requireCallerIdentity refuses a request whose token carries no user or DID.
// An identity-free anonymous token passes authentication and audience checks
// but must not reach endpoints that are for identified callers only.
func requireCallerIdentity() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("user_id") == "" && c.GetString("did") == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "FORBIDDEN",
				"message": middleware.AnonymousTokenMessage,
			})
			return
		}
		c.Next()
	}
}

// authMiddleware returns the go-tokenauth middleware validating AS-issued
// session tokens. See sessionAuthMiddleware for the no-validator case.
func (p *AuthProvider) authMiddleware() gin.HandlerFunc {
	return sessionAuthMiddleware(p.tokenValidator, p.tenants, p.store, p.services.TokenBlacklist, p.logger)
}

// sessionAuthMiddleware builds the auth middleware shared by every provider. Without a validator
// every protected request gets 401 (fail closed); constructors refuse to start in that state
// (requireSessionAuthMechanism), so this only guards a directly built provider.
//
// tenants is the provider's cached tenant lookup; a directly built provider without one reads the
// store on every request.
func sessionAuthMiddleware(tv *tokenvalidator.Validator, tenants middleware.TenantLookup, store backend.Backend, blacklist *service.TokenBlacklist, logger *zap.Logger) gin.HandlerFunc {
	if tv == nil {
		return func(c *gin.Context) {
			logger.Error("no token validator configured; refusing protected request", zap.String("path", c.FullPath()))
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
		}
	}
	if tenants == nil {
		tenants = store.Tenants()
	}
	return middleware.TokenAuthMiddleware(tv, tenants, blacklist, store.Users(), logger)
}

// maxStepUpBody bounds the body requireTACUnlessStepUp buffers.
const maxStepUpBody = 1 << 20

// requireTACUnlessStepUp is middleware.MustHaveTAC for a route a verified step-up
// assertion authorises. A request with a body is the step-up form: the
// handler must verify the assertion before doing anything (a body never falls
// back to the bodyless path), so the token's TAC is not consulted. A request
// without one is the legacy form and still needs the TAC. The body is buffered
// and restored for the handler.
func requireTACUnlessStepUp(required string) gin.HandlerFunc {
	tac := middleware.MustHaveTAC(required)
	return func(c *gin.Context) {
		var body []byte
		if c.Request.Body != nil {
			var err error
			body, err = io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxStepUpBody))
			if err != nil {
				// Same status and shape as Handlers.requireDeleteStepUp.
				c.JSON(http.StatusBadRequest, gin.H{"error": "STEP_UP_FAILED", "message": "the request body could not be read"})
				c.Abort()
				return
			}
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
		if len(bytes.TrimSpace(body)) > 0 {
			c.Next()
			return
		}
		tac(c)
	}
}

// =============================================================================
// Storage Provider - handles encrypted data storage routes only
// =============================================================================

// StorageProvider provides encrypted storage routes
type StorageProvider struct {
	cfg            *config.Config
	logger         *zap.Logger
	store          backend.Backend
	services       *service.Services
	handlers       *api.Handlers
	tokenValidator *tokenvalidator.Validator
	tenants        middleware.TenantLookup
}

// NewStorageProvider creates a new storage route provider
func NewStorageProvider(cfg *config.Config, store backend.Backend, logger *zap.Logger, roles []string) *StorageProvider {
	services := newServices(store, cfg, logger)
	handlers := api.NewHandlers(services, cfg, logger, roles)
	return &StorageProvider{
		cfg:      cfg,
		logger:   logger,
		store:    store,
		services: services,
		handlers: handlers,
	}
}

// Close releases the wallet-provider signer (a PKCS#11 session pool with an
// HSM). It does not call services.Stop(): the blacklist is the auth provider's,
// which AuthProvider.Close already stops.
func (p *StorageProvider) Close() error {
	if p.services != nil && p.services.WalletProvider != nil {
		p.services.WalletProvider.Close()
	}
	return nil
}

func (p *StorageProvider) Transport() Transport { return TransportHTTP }
func (p *StorageProvider) Name() string         { return "storage" }

func (p *StorageProvider) RegisterRoutes(router *gin.Engine) {
	// Protected storage routes
	protected := router.Group("/storage")
	protected.Use(
		middleware.NoCacheMiddleware(),
		p.authMiddleware(),
		// Stored credentials belong to a user; anonymous tokens are for registry lookups only.
		middleware.RequireUser(),
	)
	// Credential storage is a general user-facing route, not one of the
	// narrow purposes (trust evaluation, engine transport) an anonymous
	// token is scoped to - reject a wallet-registry-only token here.
	protected.Use(middleware.RequireAudience(audienceWalletBackend))
	{
		// Credential storage (gated)
		if p.cfg.Features.CredentialStorageEnabled {
			protected.GET("/vc", middleware.MustHaveTAC("l"), p.handlers.GetAllCredentials)
			protected.POST("/vc", middleware.MustHaveTAC("i"), p.handlers.StoreCredential)
			protected.POST("/vc/update", middleware.MustHaveTAC("w"), p.handlers.UpdateCredential)
			protected.GET("/vc/:credential_identifier", middleware.MustHaveTAC("r"), p.handlers.GetCredentialByIdentifier)
			protected.DELETE("/vc/:credential_identifier", middleware.MustHaveTAC("d"), p.handlers.DeleteCredential)
		}
	}
}

// authMiddleware returns the auth middleware for storage routes. Under BackendProvider,
// p.services.TokenBlacklist is replaced by the AuthProvider's instance so revocation applies here too.
func (p *StorageProvider) authMiddleware() gin.HandlerFunc {
	return sessionAuthMiddleware(p.tokenValidator, p.tenants, p.store, p.services.TokenBlacklist, p.logger)
}

// =============================================================================
// Engine Provider - handles WebSocket flow orchestration
// =============================================================================

// EngineProvider provides WebSocket engine routes
type EngineProvider struct {
	cfg    *config.Config
	logger *zap.Logger
	// metadataResolver is the resolver the flow handlers were registered with,
	// kept the way BackendProvider keeps its own: once it is handed to a
	// handler factory it is otherwise unreachable, and the policy it was built
	// with - AllowsPlaintext - is then only assertable by rebuilding it, which
	// is a restatement of the rule rather than a check of it.
	metadataResolver *issuermetadata.Resolver
	manager          *wsengine.Manager
}

// NewEngineProvider creates a new WebSocket engine route provider.
// If store is non-nil, the engine will cache verifier trust evaluations.
// If sharedResolver is non-nil, it is used for issuer metadata resolution so
// the TTL cache is shared with the HTTP /v1/resolve handler; otherwise a new
// resolver is created from the config.
// If issuerLookup is non-nil, the OID4VCI handler will enrich fetchMetadata results
// with the registered-issuer record from backend storage (same data as /v1/resolve).
func NewEngineProvider(cfg *config.Config, logger *zap.Logger, store storage.VerifierStore, sharedResolver *issuermetadata.Resolver, issuerLookup wsengine.CredentialIssuerLookup) (*EngineProvider, error) {
	// Create WebSocket manager
	manager := wsengine.NewManager(cfg, logger)

	// Wire verifier store for trust caching
	if store != nil {
		manager.SetVerifierStore(store)
	}

	// Configure session store based on config
	if cfg.SessionStore.Type == "redis" {
		redisStore, err := wsengine.NewRedisSessionStore(&wsengine.RedisSessionConfig{
			Address:    cfg.SessionStore.Redis.Address,
			Password:   cfg.SessionStore.Redis.Password,
			DB:         cfg.SessionStore.Redis.DB,
			KeyPrefix:  cfg.SessionStore.Redis.KeyPrefix,
			DefaultTTL: time.Duration(cfg.SessionStore.DefaultTTLHours) * time.Hour,
		}, logger)
		if err != nil {
			logger.Warn("Failed to connect to Redis, falling back to memory store", zap.Error(err))
		} else {
			manager.SetSessionStore(redisStore)
			logger.Info("Using Redis session store", zap.String("address", cfg.SessionStore.Redis.Address))
		}
	}

	// Use the shared resolver when available so the TTL cache is not duplicated.
	// Fall back to creating a local resolver (e.g. when the engine runs without
	// the backend provider, or when resolution is disabled on the backend).
	metadataResolver := sharedResolver
	if metadataResolver == nil {
		r, err := issuermetadata.New(issuermetadata.Config{
			HTTPClient:    cfg.HTTPClient.NewHTTPClient(time.Duration(cfg.HTTPClient.Timeout) * time.Second),
			AllowHTTP:     cfg.HTTPClient.AllowsPlaintext(),
			MetadataType:  issuermetadata.MetadataType(cfg.HTTPClient.MetadataType), // validated by Config.Validate and New
			CacheDisabled: cfg.HTTPClient.MetadataCacheDisabled,
		})
		if err != nil {
			return nil, fmt.Errorf("creating issuer metadata resolver: %w", err)
		}
		metadataResolver = r
	}

	// Register flow handlers
	manager.RegisterFlowHandler(wsengine.ProtocolOID4VCI, wsengine.NewOID4VCIHandlerFactory(metadataResolver, issuerLookup))
	manager.RegisterFlowHandler(wsengine.ProtocolOID4VP, wsengine.NewOID4VPHandler)
	manager.RegisterFlowHandler(wsengine.ProtocolVCTM, wsengine.NewVCTMHandler)

	return &EngineProvider{
		cfg:              cfg,
		logger:           logger,
		metadataResolver: metadataResolver,
		manager:          manager,
	}, nil
}

func (p *EngineProvider) Transport() Transport { return TransportWebSocket }
func (p *EngineProvider) Name() string         { return "engine" }

// SessionStore returns the engine's session store for cross-provider wiring.
func (p *EngineProvider) SessionStore() wsengine.SessionStore {
	return p.manager.SessionStore()
}

// SessionCleaner returns the cleaner that drops a user's engine sessions and live WebSockets.
func (p *EngineProvider) SessionCleaner() service.SessionCleaner {
	return p.manager
}

// Manager returns the engine's WebSocket session manager for cross-provider
// wiring. It duck-types service.SessionCleaner (via its DeleteByUser
// method), so it can be wired into service.MultiSessionCleaner exactly like
// SessionStore() is - see cmd/server/main.go. Unlike SessionStore(), which
// only ever purges the persisted SessionData bookkeeping record, the
// Manager itself closes the live *websocket.Conn* for the deleted user
// (#393).
func (p *EngineProvider) Manager() *wsengine.Manager {
	return p.manager
}

// StandaloneValidator is a token validator owned by a standalone engine
// process; Close stops its JWKS refresh.
type StandaloneValidator struct {
	*tokenvalidator.Validator
}

// Close stops the background JWKS refresh.
func (v StandaloneValidator) Close() error { v.Stop(); return nil }

// NewStandaloneEngineTokenValidator builds the token validator for an engine running without a backend
// provider (--mode=engine). The JWKS comes from as.external_url; without it every connection would be
// rejected, so it returns an error and startup fails.
//
// blacklist is the shared revocation store (see NewSharedBlacklist) when the
// configuration selects it: the validator then checks every token's jti against
// it, so a logged-out token (anonymous ones included) cannot open a connection.
// User-level revocation is checked by the engine itself (see
// EngineProvider.SetTokenBlacklist). With a nil blacklist a standalone engine
// has no revocation source: a token stays valid until it expires, even after
// logout or user revocation. A warning is logged.
func NewStandaloneEngineTokenValidator(cfg *config.Config, logger *zap.Logger, blacklist *service.TokenBlacklist) (*StandaloneValidator, error) {
	if cfg.AS.ExternalURL == "" {
		return nil, fmt.Errorf("standalone engine needs as.external_url to fetch the AS JWKS; refusing to start with no way to authenticate connections (legacy HMAC tokens no longer exist)")
	}
	issuer, err := remoteASIssuer(cfg, "standalone engine")
	if err != nil {
		return nil, err
	}
	jwksURL, err := asJWKSURL(cfg)
	if err != nil {
		return nil, err
	}
	vcfg := tokenvalidator.Config{
		JWKSURL:   jwksURL,
		Issuer:    issuer,
		Audiences: cfg.SessionAudiences(),
	}
	if blacklist != nil {
		vcfg.Revocation = blacklistRevocationChecker{blacklist: blacklist, logger: logger}
	}
	v := tokenvalidator.New(vcfg)
	v.Start(context.Background())
	if blacklist == nil {
		logger.Warn("Standalone engine has no token revocation source: AS session tokens stay valid at this engine until they expire, even after logout or user revocation. Mitigate with short access token TTLs, use the shared MongoDB revocation store, or co-host the engine with the backend.",
			zap.String("jwks_source", "as.external_url"))
	}
	logger.Info("Standalone engine token validator started")
	return &StandaloneValidator{Validator: v}, nil
}

// SetRegistryHandler wires a co-located registry (see
// RegistryProvider.InProcessHandler) into the engine's VCTM client.
func (p *EngineProvider) SetRegistryHandler(h http.Handler) { p.manager.SetRegistryHandler(h) }

// SetTokenValidator passes the go-tokenauth validator to the WebSocket engine
// so it can validate AS-issued session tokens during the handshake.
func (p *EngineProvider) SetTokenValidator(v *tokenvalidator.Validator) {
	p.manager.SetTokenValidator(v)
}

// SetTokenGate passes the SID-AUTH-06 token cut-off check to the engine.
func (p *EngineProvider) SetTokenGate(g *tokengate.Gate) {
	p.manager.SetTokenGate(g)
}

// TokenGate returns the token cut-off check over this backend's user store.
func (p *BackendProvider) TokenGate() *tokengate.Gate {
	return tokengate.New(p.store.Users())
}

// NewStandaloneTokenGate builds the SID-AUTH-06 cut-off check for an engine
// without the backend role, opening storage read-only (the principal needs read
// on users and user_deletion_tombstones; a denied tombstone read refuses the
// token). Memory storage returns a nil gate; the caller must warn.
func NewStandaloneTokenGate(ctx context.Context, cfg *config.Config) (*tokengate.Gate, io.Closer, error) {
	if cfg == nil || cfg.Storage.Type == "" || cfg.Storage.Type == "memory" {
		return nil, nil, nil
	}
	store, err := backend.NewReadOnly(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("open storage for token gate: %w", err)
	}
	return tokengate.New(store.Users()), store, nil
}

// SetTokenBlacklist passes a token blacklist to the WebSocket engine so its handshake honors per-jti
// and per-user revocation like the HTTP middlewares (see wsengine.TokenBlacklistChecker).
func (p *EngineProvider) SetTokenBlacklist(b wsengine.TokenBlacklistChecker) {
	p.manager.SetTokenBlacklist(b)
}

func (p *EngineProvider) RegisterRoutes(router *gin.Engine) {
	// WebSocket v2 endpoint
	router.GET("/api/v2/wallet", func(c *gin.Context) {
		p.manager.HandleConnection(c.Writer, c.Request)
	})
}

// Close shuts down the engine manager
func (p *EngineProvider) Close() {
	if p.manager != nil {
		p.manager.Close()
	}
}

// CheckReady implements health.ReadinessChecker for EngineProvider.
// It verifies the WebSocket engine manager is operational.
func (p *EngineProvider) CheckReady(ctx context.Context) error {
	if p.manager == nil {
		return fmt.Errorf("engine manager not initialized")
	}
	// Check if manager is healthy (not shutting down, accepting connections)
	if !p.manager.IsHealthy() {
		return fmt.Errorf("engine manager not healthy")
	}
	return nil
}

// blacklistRevocationChecker adapts *service.TokenBlacklist to go-tokenauth's revocation.Checker
// (IsRevoked vs IsBlacklisted), so Logout/DeleteUser revocation applies to AS-issued tokens.
type blacklistRevocationChecker struct {
	blacklist *service.TokenBlacklist
	logger    *zap.Logger // optional
}

// IsRevoked implements revocation.Checker. The interface has no error
// return, so a store failure is reported as "revoked": the Validator then
// rejects the token (401) rather than accepting it unchecked.
func (c blacklistRevocationChecker) IsRevoked(ctx context.Context, jti string) bool {
	revoked, err := c.blacklist.IsBlacklisted(ctx, jti)
	if err != nil {
		if c.logger != nil {
			c.logger.Error("Revocation check failed; rejecting token", zap.Error(err))
		}
		return true
	}
	// A logout call may present a token whose jti is already revoked, to
	// complete a logout that was interrupted (see middleware.IsLogout). Only
	// a definite "revoked" answer is relaxed; a store error still rejects.
	return revoked && !middleware.IsLogoutCompletion(ctx)
}

// =============================================================================
// Combined Backend Provider - combines auth + storage (backward compatible)
// =============================================================================

// BackendProvider provides the full backend API (auth + storage combined)
type BackendProvider struct {
	auth             *AuthProvider
	storage          *StorageProvider
	store            backend.Backend
	cfg              *config.Config
	authzenHandler   *api.AuthZENProxyHandler
	metadataResolver *issuermetadata.Resolver
	asModule         *as.ASModule
	tokenValidator   *tokenvalidator.Validator
	tenants          middleware.TenantLookup
	auditor          *audit.Emitter
	logger           *zap.Logger
}

// warnIfMemoryStorage logs a warning when in-memory storage is in use. Each
// process holds its own copy of the data, so running more than one replica
// gives every request a different view of users and private data (and
// therefore different ETags), which the frontend reports as sync failures.
func warnIfMemoryStorage(cfg *config.Config, logger *zap.Logger) {
	switch backend.Type(cfg.Storage.Type) {
	case backend.TypeMemory, "":
		logger.Warn("Using in-memory storage: data is not persisted or shared between instances; " +
			"do not run more than one replica with this configuration")
	}
}

// requireSessionAuthMechanism refuses to start a role serving protected routes when the AS is not
// enabled: session tokens are the only authentication, so every request would return 401.
func requireSessionAuthMechanism(cfg *config.Config, role string) error {
	if !cfg.AS.Enabled {
		return fmt.Errorf("%s role serves protected routes but as.enabled=false: the legacy HMAC token path was removed, so AS-issued session tokens are the only way to authenticate; set as.enabled=true (or add the auth role)", role)
	}
	return nil
}

// remoteASIssuer returns the expected issuer for remote-AS tokens (as.issuer, else jwt.issuer) and
// refuses an empty value, which would leave the issuer of JWKS-signed tokens unrestricted.
func remoteASIssuer(cfg *config.Config, role string) (string, error) {
	issuer := cfg.AS.Issuer
	if issuer == "" {
		issuer = cfg.JWT.Issuer
	}
	if issuer == "" {
		return "", fmt.Errorf("%s: an expected issuer is required to validate tokens from the remote AS JWKS; set as.issuer or jwt.issuer", role)
	}
	return issuer, nil
}

// NewBackendProvider creates a combined auth+storage provider
func NewBackendProvider(cfg *config.Config, logger *zap.Logger, roles []string) (*BackendProvider, error) {
	if err := requireSessionAuthMechanism(cfg, "backend"); err != nil {
		return nil, err
	}
	// Initialize storage backend
	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	store, err := backend.New(initCtx, cfg)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize storage backend: %w", err)
	}

	// Ping storage to verify connection
	pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Ping(pingCtx); err != nil {
		return nil, fmt.Errorf("failed to ping storage: %w", err)
	}

	logger.Info("Storage backend initialized", zap.String("type", cfg.Storage.Type))
	warnIfMemoryStorage(cfg, logger)

	// Initialize AuthZEN proxy handler (for frontend trust evaluation)
	httpClient := cfg.HTTPClient.NewHTTPClient(0)

	// Create issuer metadata resolver for local URL subject resolution.
	// Only instantiated when AuthZEN proxy is enabled and resolution is allowed,
	// so that a startup failure here does not affect deployments that don't use it.
	var metadataResolver *issuermetadata.Resolver
	if cfg.AuthZENProxy.Enabled && cfg.AuthZENProxy.AllowResolution {
		r, err := issuermetadata.New(issuermetadata.Config{
			HTTPClient:    cfg.HTTPClient.NewHTTPClient(time.Duration(cfg.HTTPClient.Timeout) * time.Second),
			AllowHTTP:     cfg.HTTPClient.AllowsPlaintext(),
			MetadataType:  issuermetadata.MetadataType(cfg.HTTPClient.MetadataType), // validated by Config.Validate and New
			CacheDisabled: cfg.HTTPClient.MetadataCacheDisabled,
		})
		if err != nil {
			if closeErr := store.Close(); closeErr != nil {
				logger.Error("Failed to close store after metadata resolver creation failure", zap.Error(closeErr))
			}
			return nil, fmt.Errorf("failed to create issuer metadata resolver: %w", err)
		}
		metadataResolver = r
	}

	// One cached tenant lookup for every per-request tenant read of the process.
	tenants := middleware.NewCachedTenantLookup(store.Tenants())

	authzenHandler, err := api.NewAuthZENProxyHandlerFromConfig(cfg, tenants, store.Issuers(), metadataResolver, httpClient, logger)
	if err != nil {
		if closeErr := store.Close(); closeErr != nil {
			logger.Error("Failed to close store after AuthZEN proxy initialization failure", zap.Error(closeErr))
		}
		return nil, fmt.Errorf("failed to initialize AuthZEN proxy: %w", err)
	}

	// Built first so its TokenBlacklist is shared by the AS module and storage
	// provider (#382/#383).
	authProvider := NewAuthProvider(cfg, store, logger, roles)

	authProvider.tenants = tenants

	// Initialize AS module when enabled.
	var asModule *as.ASModule
	var tv *tokenvalidator.Validator
	if cfg.AS.Enabled {
		// Reuse the auth provider's Services: a second NewServices would open
		// another PKCS#11 signer nothing stops. authProvider.Close() owns it.
		services := authProvider.services
		asModule, err = as.NewASModule(
			context.Background(),
			&cfg.AS,
			&cfg.JWT,
			services.WebAuthn,
			store,
			services.TokenBlacklist,
			// IdP-scoped client: the AS only talks to the operator's OIDC
			// providers, which http_client.trusted_idp_hosts may place on
			// private addresses (#349).
			cfg.HTTPClient.NewIdPHTTPClient(0),
			logger,
		)
		if err != nil {
			if closeErr := authProvider.Close(); closeErr != nil {
				logger.Error("Failed to close auth provider after AS module initialization failure", zap.Error(closeErr))
			}
			if closeErr := store.Close(); closeErr != nil {
				logger.Error("Failed to close store after AS module initialization failure", zap.Error(closeErr))
			}
			return nil, fmt.Errorf("failed to initialize AS module: %w", err)
		}
		asModule.SetOIDCGateRateLimiter(authProvider.gateRateLimiter)
		asModule.SetTenantLookup(tenants)

		// Create go-tokenauth validator for protecting resource endpoints.
		issuer := cfg.AS.Issuer
		if issuer == "" {
			issuer = cfg.JWT.Issuer
		}
		jwksURL, urlErr := asJWKSURL(cfg)
		if urlErr != nil {
			_ = asModule.Close()
			_ = authProvider.Close()
			_ = store.Close()
			return nil, urlErr
		}
		tv = tokenvalidator.New(tokenvalidator.Config{
			JWKSURL:   jwksURL,
			Issuer:    issuer,
			Audiences: cfg.AS.Audiences,
			// Same blacklist as the rest of the process: the Validator has its own validation path that would not consult it.
			Revocation: blacklistRevocationChecker{blacklist: authProvider.services.TokenBlacklist, logger: logger},
		})
		tv.Start(context.Background())
		logger.Info("Authorization Server module initialized",
			zap.String("jwks_url", jwksURL),
			zap.Strings("audiences", cfg.AS.Audiences),
		)
	}

	authProvider.tokenValidator = tv
	if tv != nil {
		// The keystore websocket handshake uses the same JWKS validator as the HTTP routes.
		authProvider.services.Keystore.SetTokenValidator(tv)
	}
	storageProvider := NewStorageProvider(cfg, store, logger, roles)
	storageProvider.tokenValidator = tv
	storageProvider.tenants = tenants
	// Share the auth provider's blacklist instance (see the comment above
	// authProvider's construction) rather than storageProvider's own,
	// never-Start()-ed one.
	storageProvider.services.TokenBlacklist = authProvider.services.TokenBlacklist

	return &BackendProvider{
		auth:             authProvider,
		storage:          storageProvider,
		store:            store,
		cfg:              cfg,
		authzenHandler:   authzenHandler,
		metadataResolver: metadataResolver,
		asModule:         asModule,
		tokenValidator:   tv,
		tenants:          tenants,
		auditor:          newAuditEmitter(cfg, logger),
		logger:           logger,
	}, nil
}

func (p *BackendProvider) Transport() Transport { return TransportHTTP }
func (p *BackendProvider) Name() string         { return "backend" }

// Services returns the backend's service aggregate (via the auth provider).
func (p *BackendProvider) Services() *service.Services { return p.auth.Services() }

func (p *BackendProvider) RegisterRoutes(router *gin.Engine) {
	// Register both auth and storage routes
	p.auth.RegisterRoutes(router)
	p.storage.RegisterRoutes(router)

	// Register AS routes when enabled
	if p.asModule != nil {
		authGroup := router.Group("/auth")
		authGroup.Use(middleware.NoCacheMiddleware())
		p.asModule.RegisterRoutes(authGroup)
	}

	// Register the wallet provider's own JWKS (distinct from the AS's),
	// for relying parties resolving trust via an iss-based WIA. No-ops if
	// WIA/the wallet provider signing key isn't configured.
	service.RegisterWalletProviderJWKSRoute(router, p.Services().WalletProvider)

	// Register the always-VALID Token Status List that every WIA's
	// client_status and every KA's key_storage_status references — see
	// RegisterWalletProviderStatusListRoute's doc comment for why no bit in
	// it is ever set.
	service.RegisterWalletProviderStatusListRoute(router, p.Services().WalletProvider)

	// Register AuthZEN proxy routes if enabled
	if p.authzenHandler != nil {
		protected := router.Group("/")
		protected.Use(p.authMiddleware())
		// Anonymous tokens are accepted here (no RequireUser): registry lookups only.
		//
		// Trust-evaluation calls are identity-free by design (see
		// handleAnonymousTokenRequest) and only need a wallet-registry or
		// wallet-backend audience - never require a broader one.
		protected.Use(middleware.RequireAudience("wallet-registry", audienceWalletBackend))
		v1 := protected.Group("/v1")
		{
			v1.POST("/evaluate", middleware.MustHaveTAC("r"), p.authzenHandler.Evaluate)
			v1.POST("/resolve", middleware.MustHaveTAC("r"), p.authzenHandler.Resolve)
		}
	}
}

// authMiddleware returns the auth middleware for backend routes.
func (p *BackendProvider) authMiddleware() gin.HandlerFunc {
	return sessionAuthMiddleware(p.tokenValidator, p.tenants, p.store, p.Services().TokenBlacklist, p.logger)
}

// Close shuts down the backend provider
func (p *BackendProvider) Close() error {
	if p.auth != nil {
		_ = p.auth.Close()
	}
	if p.storage != nil {
		_ = p.storage.Close() // releases the storage aggregate's HSM sessions
	}
	if p.tokenValidator != nil {
		p.tokenValidator.Stop()
	}
	if p.asModule != nil {
		_ = p.asModule.Close() // releases HSM sessions
	}
	if p.store != nil {
		return p.store.Close()
	}
	return nil
}

// CheckReady implements health.ReadinessChecker for BackendProvider.
// It verifies the database connection is healthy.
func (p *BackendProvider) CheckReady(ctx context.Context) error {
	if p.store == nil {
		return fmt.Errorf("storage not initialized")
	}
	// Use a short timeout for readiness checks
	checkCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	if err := p.store.Ping(checkCtx); err != nil {
		return err
	}
	// A revocation store that failed to initialize refuses every
	// authenticated request until restart; do not report ready meanwhile.
	if p.auth != nil && p.auth.services != nil {
		if err := p.auth.services.TokenBlacklist.Ready(); err != nil {
			return fmt.Errorf("token revocation store unavailable: %w", err)
		}
	}
	return nil
}

// Store returns the underlying storage backend
func (p *BackendProvider) Store() backend.Backend {
	return p.store
}

// MetadataResolver returns the shared issuer metadata resolver, or nil if
// resolution is not enabled. The engine provider can accept this resolver to
// share the TTL cache with the HTTP /v1/resolve handler.
func (p *BackendProvider) MetadataResolver() *issuermetadata.Resolver {
	return p.metadataResolver
}

// TenantLookup returns the cached tenant lookup the backend's auth middleware uses.
func (p *BackendProvider) TenantLookup() middleware.TenantLookup {
	return p.tenants
}

// ASModule returns the AS module, or nil if AS is not enabled.
func (p *BackendProvider) ASModule() *as.ASModule {
	return p.asModule
}

// TokenValidator returns the go-tokenauth validator, or nil if AS is not enabled.
func (p *BackendProvider) TokenValidator() *tokenvalidator.Validator {
	return p.tokenValidator
}

// ASSessionCleaner returns the AS session store as a service.SessionCleaner,
// or nil if the AS is not enabled, so user deletion can revoke AS cookie
// sessions alongside engine sessions.
func (p *BackendProvider) ASSessionCleaner() service.SessionCleaner {
	if p.asModule == nil || p.asModule.Sessions == nil {
		return nil
	}
	return p.asModule.Sessions
}

// RegisterAdminRoutes implements AdminRouteProvider for BackendProvider.
func (p *BackendProvider) RegisterAdminRoutes(adminGroup *gin.RouterGroup) {
	adminHandlers := api.NewAdminHandlers(p.store, p.logger, p.auditor)
	if svcs := p.Services(); svcs != nil {
		// Admin status changes share the self-service cascade (SID-AUTH-06).
		adminHandlers.SetLifecycle(svcs.WalletLifecycle)
	}
	adminHandlers.SetAllowHTTP(p.cfg.HTTPClient.AllowsPlaintext())
	adminHandlers.RegisterRoutes(adminGroup)

	// Cache management endpoint — useful in test environments where the
	// conformance suite serves different issuer metadata per test module
	// at the same URL.
	adminGroup.DELETE("/cache/metadata", func(c *gin.Context) {
		if p.metadataResolver != nil {
			p.metadataResolver.ClearCache()
			p.logger.Info("Issuer metadata cache cleared via admin API")
		}
		c.Status(http.StatusNoContent)
	})
}

// =============================================================================
// Admin Provider - standalone admin API (for --mode=admin deployments)
// =============================================================================

// AdminProvider provides only admin routes, without public auth/storage routes.
// Use this when running admin as a standalone mode separate from the backend.
type AdminProvider struct {
	store          backend.Backend
	auditor        *audit.Emitter
	cfg            *config.Config
	logger         *zap.Logger
	sessionCleaner service.SessionCleaner
}

// SetSessionCleaner lets the standalone admin API drop live sessions on
// revocation; wire it only when this process owns sessions.
func (p *AdminProvider) SetSessionCleaner(sc service.SessionCleaner) { p.sessionCleaner = sc }

// NewAdminProvider creates a standalone admin route provider
func NewAdminProvider(cfg *config.Config, logger *zap.Logger) (*AdminProvider, error) {
	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	store, err := backend.New(initCtx, cfg)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize storage backend for admin: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Ping(pingCtx); err != nil {
		return nil, fmt.Errorf("failed to ping storage: %w", err)
	}

	logger.Info("Admin storage backend initialized", zap.String("type", cfg.Storage.Type))
	warnIfMemoryStorage(cfg, logger)

	return &AdminProvider{
		store:   store,
		auditor: newAuditEmitter(cfg, logger),
		cfg:     cfg,
		logger:  logger,
	}, nil
}

func (p *AdminProvider) Transport() Transport { return TransportHTTP }
func (p *AdminProvider) Name() string         { return "admin" }

// RegisterRoutes is a no-op — admin has no public routes
func (p *AdminProvider) RegisterRoutes(router *gin.Engine) {}

// Close shuts down the admin provider's storage
func (p *AdminProvider) Close() error {
	if p.store != nil {
		return p.store.Close()
	}
	return nil
}

// CheckReady implements health.ReadinessChecker for AdminProvider.
func (p *AdminProvider) CheckReady(ctx context.Context) error {
	if p.store == nil {
		return fmt.Errorf("storage not initialized")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	return p.store.Ping(checkCtx)
}

// RegisterAdminRoutes implements AdminRouteProvider for AdminProvider.
func (p *AdminProvider) RegisterAdminRoutes(adminGroup *gin.RouterGroup) {
	adminHandlers := api.NewAdminHandlers(p.store, p.logger, p.auditor)
	// Same lifecycle service as the backend, so a revocation here applies the
	// transition rules, audit, cut-off and erasure.
	lifecycle := service.NewWalletLifecycleService(p.store, p.logger, p.auditor)
	// Wired only when this process owns sessions.
	if p.sessionCleaner != nil {
		lifecycle.SetSessionCleaner(p.sessionCleaner)
	}
	adminHandlers.SetLifecycle(lifecycle)
	adminHandlers.SetAllowHTTP(p.cfg.HTTPClient.AllowsPlaintext())
	adminHandlers.RegisterRoutes(adminGroup)
}

// =============================================================================
// Registry Provider - handles VCTM registry routes
// =============================================================================

// RegistryProvider provides VCTM registry routes
type RegistryProvider struct {
	cfg        *config.Config
	rcfg       *registry.Config
	logger     *zap.Logger
	store      *registry.Store
	fetcher    *registry.Fetcher
	handler    *registry.Handler
	httpClient *http.Client
	cancel     context.CancelFunc

	// Authentication (see registry.AuthMiddlewares). validator is nil when
	// the deployment neither requires auth nor has anything to validate
	// tokens with.
	validator *tokenvalidator.Validator
	tenants   middleware.TenantLookup
	blacklist middleware.TokenBlacklistChecker

	rootAliases bool
}

// registryTokenAudiences is the "aud" list the registry's validator accepts.
func registryTokenAudiences() []string {
	return []string{config.RegistryAudience}
}

// registryNeedsValidator reports whether a token validator must be built: whenever as.external_url is
// set, and always with registry.require_auth (NewRegistryProvider then fails closed without a JWKS source).
func registryNeedsValidator(cfg *config.Config) bool {
	return cfg.Registry.RequireAuth || cfg.AS.ExternalURL != ""
}

// NewRegistryProvider creates a new registry route provider. Registry
// settings come from cfg.Registry; server address, CORS and logging are the
// backend's, and request authentication uses the same go-tokenauth validator
// as the other roles (built from as.*, even when as.enabled is false).
func NewRegistryProvider(cfg *config.Config, logger *zap.Logger) (*RegistryProvider, error) {
	rcfg := &cfg.Registry

	// Create store and load cache
	store := registry.NewStore(rcfg.Cache.Path)
	if err := store.Load(); err != nil {
		logger.Warn("Failed to load registry cache, starting fresh", zap.Error(err))
	} else {
		logger.Info("Loaded registry cache",
			zap.Int("entries", store.Count()),
			zap.Time("last_updated", store.LastUpdated()))
	}

	// Load local VCTM overrides (before remote fetching so they take priority).
	// Clear any stale cached local entries first so removed override files
	// don't persist through the cache.
	if len(rcfg.Source.LocalOverrides) > 0 {
		store.ClearLocal()
		if err := registry.LoadLocalOverrides(store, rcfg.Source.LocalOverrides, logger); err != nil {
			return nil, fmt.Errorf("failed to load local VCTM overrides: %w", err)
		}
	}

	// Create centralized HTTP client using the shared http_client config
	httpClient := cfg.HTTPClient.NewHTTPClient(rcfg.Source.Timeout)

	// Create handler with HTTP client option
	handler := registry.NewHandler(store, &rcfg.DynamicCache, &rcfg.ImageEmbed, logger,
		registry.WithHTTPClient(httpClient))

	p := &RegistryProvider{
		cfg:        cfg,
		rcfg:       rcfg,
		logger:     logger,
		store:      store,
		handler:    handler,
		httpClient: httpClient,
	}

	if registryNeedsValidator(cfg) {
		if err := p.buildValidator(); err != nil {
			return nil, err
		}
	}

	return p, nil
}

// buildValidator builds the registry's go-tokenauth validator, fetching the AS JWKS from
// as.external_url. Without it there is nothing to validate tokens with, which is an error (a deprecated
// registry.yaml HMAC secret is ignored, see config.ApplyLegacyRegistryConfig). The audience list
// matches registry.AuthMiddlewares.
func (p *RegistryProvider) buildValidator() error {
	cfg := p.cfg
	if cfg.AS.ExternalURL == "" {
		return fmt.Errorf("registry.require_auth is true but as.external_url is not set: the registry validates only AS-issued tokens through the AS JWKS (HMAC tokens are no longer accepted); set as.external_url")
	}
	issuer, err := remoteASIssuer(cfg, "registry")
	if err != nil {
		return err
	}
	jwksURL, err := asJWKSURL(cfg)
	if err != nil {
		return err
	}
	p.validator = tokenvalidator.New(tokenvalidator.Config{
		JWKSURL:   jwksURL,
		Issuer:    issuer,
		Audiences: registryTokenAudiences(),
	})
	p.logger.Info("Registry token validation configured",
		zap.String("jwks_source", "as.external_url"),
		zap.Bool("require_auth", p.rcfg.RequireAuth))
	return nil
}

// SetTenantLookup lets a co-located backend supply its tenant store so tokens
// of unknown or disabled tenants are rejected on the registry routes as they
// are elsewhere. Without it any tenant_id claim is accepted.
func (p *RegistryProvider) SetTenantLookup(t middleware.TenantLookup) { p.tenants = t }

// SetTokenBlacklist lets a co-located backend supply its token blacklist so
// tokens of revoked users are rejected on the registry routes too.
func (p *RegistryProvider) SetTokenBlacklist(b middleware.TokenBlacklistChecker) { p.blacklist = b }

// InProcessHandler returns a handler serving the registry routes under
// /registry without authentication or rate limiting, for trusted in-process
// callers (the co-located engine's VCTM client).
func (p *RegistryProvider) InProcessHandler() http.Handler {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	p.handler.RegisterRoutes(r.Group("/registry"))
	return r
}

// SetRootAliases additionally serves /type-metadata and /credentials at the
// server root, as the retired standalone registry binary did, so existing
// go-wallet-registry clients keep working. Meant for registry-only processes.
// /status is not aliased: the server's own /status health endpoint owns that
// path; the registry status stays at /registry/status.
func (p *RegistryProvider) SetRootAliases(on bool) { p.rootAliases = on }

func (p *RegistryProvider) Transport() Transport { return TransportHTTP }
func (p *RegistryProvider) Name() string         { return "registry" }

// authConfig is the request-authentication configuration of the registry
// routes.
func (p *RegistryProvider) authConfig() registry.AuthConfig {
	return registry.AuthConfig{
		Validator:   p.validator,
		Tenants:     p.tenants,
		Blacklist:   p.blacklist,
		RequireAuth: p.rcfg.RequireAuth,
		Logger:      p.logger,
	}
}

func (p *RegistryProvider) RegisterRoutes(router *gin.Engine) {
	// Registry routes with its own middleware group
	group := router.Group("/registry")

	// Shared go-tokenauth authentication (sets the authenticated flag and
	// tenant id read by the rate limiter)
	group.Use(registry.AuthMiddlewares(p.authConfig())...)

	// Add rate limiting
	rateLimiter := registry.NewRateLimiter(p.rcfg.RateLimit)
	group.Use(registry.RateLimitMiddleware(rateLimiter))

	// Register handler routes under /registry prefix
	p.handler.RegisterRoutes(group)

	if p.rootAliases {
		root := router.Group("/")
		root.Use(registry.AuthMiddlewares(p.authConfig())...)
		root.Use(registry.RateLimitMiddleware(rateLimiter))
		p.handler.RegisterRootAliases(root)
	}
}

// Start starts the registry background fetcher
func (p *RegistryProvider) Start(ctx context.Context) error {
	fetchCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel

	if p.validator != nil {
		p.validator.Start(ctx)
	}
	p.fetcher = registry.NewFetcher(p.rcfg, p.store, p.logger, p.httpClient)
	if err := p.fetcher.Start(fetchCtx); err != nil {
		return fmt.Errorf("failed to start registry fetcher: %w", err)
	}
	return nil
}

// Close shuts down the registry provider
func (p *RegistryProvider) Close() error {
	// Stop fetcher
	if p.cancel != nil {
		p.cancel()
	}
	if p.validator != nil {
		p.validator.Stop()
	}
	if p.fetcher != nil {
		p.fetcher.Stop()
	}

	// Stop handler background goroutines (performs final save)
	if p.handler != nil {
		p.handler.Close()
	}

	// Save cache
	if p.store != nil {
		if err := p.store.Save(); err != nil {
			p.logger.Error("Failed to save registry cache", zap.Error(err))
		}
	}

	return nil
}

// CheckReady implements health.ReadinessChecker for RegistryProvider.
// It verifies the registry store is initialized and operational.
func (p *RegistryProvider) CheckReady(ctx context.Context) error {
	if p.store == nil {
		return fmt.Errorf("registry store not initialized")
	}
	// Store is file-based cache, check it's loaded
	if p.store.Count() == 0 && !p.rcfg.DynamicCache.Enabled {
		// If dynamic cache is disabled and store is empty, that may be intentional
		// Allow this state - the store is still functional
		return nil
	}
	return nil
}

// =============================================================================
// Wallet Provider (Isolated) - runs wallet-provider on a separate port
// =============================================================================

// WalletProviderProvider serves only the wallet-provider endpoints
// (key attestation + WIA) on a dedicated HTTP server for PKCS#11 operational
// isolation. When deployed separately, this process holds the HSM session
// while the main backend runs without PKCS#11 access.
type WalletProviderProvider struct {
	cfg            *config.Config
	logger         *zap.Logger
	store          backend.Backend
	handlers       *api.Handlers
	services       *service.Services
	wiaRateLimiter *middleware.AuthRateLimiter
	tokenValidator *tokenvalidator.Validator
	tenants        middleware.TenantLookup
}

// NewWalletProviderProvider creates a new isolated wallet-provider.
func NewWalletProviderProvider(cfg *config.Config, logger *zap.Logger) (*WalletProviderProvider, error) {
	store, err := backend.New(context.Background(), cfg)
	if err != nil {
		return nil, fmt.Errorf("create backend: %w", err)
	}

	warnProcessLocalState(cfg, logger, false)
	services := newServices(store, cfg, logger)
	// HasSigningKey (not IsSupported): a cert-less signing key is a valid
	// standalone deployment when only "ietf"-mode WIA is needed. Key
	// Attestation generation (registered unconditionally below) still
	// individually gates on IsSupported() and fails gracefully per-request
	// if no certificate is configured.
	if services.WalletProvider == nil || !services.WalletProvider.HasSigningKey() {
		return nil, fmt.Errorf("wallet-provider signing keys not configured or not supported")
	}
	services.Start()

	handlers := api.NewHandlers(services, cfg, logger, []string{"wallet-provider"})

	// Build the validator for AS-issued session tokens from the JWKS at as.external_url (as.enabled
	// is not needed); without it fail startup, as in NewStandaloneEngineTokenValidator.
	var tv *tokenvalidator.Validator
	if cfg.AS.ExternalURL == "" {
		services.Stop()
		_ = store.Close()
		return nil, fmt.Errorf("wallet-provider needs as.external_url to fetch the AS JWKS; refusing to start with no way to authenticate session tokens (legacy HMAC tokens no longer exist)")
	}
	issuer, issuerErr := remoteASIssuer(cfg, "wallet-provider")
	if issuerErr != nil {
		services.Stop()
		_ = store.Close()
		return nil, issuerErr
	}
	jwksURL, urlErr := asJWKSURL(cfg)
	if urlErr != nil {
		services.Stop()
		_ = store.Close()
		return nil, urlErr
	}
	tv = tokenvalidator.New(tokenvalidator.Config{
		JWKSURL:   jwksURL,
		Issuer:    issuer,
		Audiences: cfg.SessionAudiences(),
		// Same wiring as NewBackendProvider; this provider's own TokenBlacklist is used as-is (it is never
		// co-hosted with BackendProvider).
		Revocation: blacklistRevocationChecker{blacklist: services.TokenBlacklist, logger: logger},
	})
	tv.Start(context.Background())

	return &WalletProviderProvider{
		cfg:            cfg,
		logger:         logger,
		store:          store,
		handlers:       handlers,
		services:       services,
		wiaRateLimiter: middleware.NewAuthRateLimiter(cfg.WalletProvider.WIA.RateLimit, logger.Named("wia")),
		tokenValidator: tv,
		tenants:        middleware.NewCachedTenantLookup(store.Tenants()),
	}, nil
}

func (p *WalletProviderProvider) Transport() Transport { return TransportWalletProvider }
func (p *WalletProviderProvider) Name() string         { return "wallet-provider" }

// CheckReady implements health.ReadinessChecker for WalletProviderProvider.
// A revocation store that failed to initialize refuses every authenticated
// request until restart, so the isolated wallet-provider must not report
// ready meanwhile.
func (p *WalletProviderProvider) CheckReady(_ context.Context) error {
	if p.services == nil {
		return nil
	}
	if err := p.services.TokenBlacklist.Ready(); err != nil {
		return fmt.Errorf("token revocation store unavailable: %w", err)
	}
	return nil
}

// authMiddleware returns the auth middleware for the wallet-provider routes. This provider never runs
// co-hosted with BackendProvider, so its own Services.TokenBlacklist is used as-is.
func (p *WalletProviderProvider) authMiddleware() gin.HandlerFunc {
	return sessionAuthMiddleware(p.tokenValidator, p.tenants, p.store, p.services.TokenBlacklist, p.logger)
}

func (p *WalletProviderProvider) RegisterRoutes(router *gin.Engine) {
	// Wallet-provider routes with auth middleware
	wp := router.Group("/wallet-provider")
	wp.Use(p.authMiddleware(), middleware.RequireUser())
	// Key attestation / WIA are general user-facing routes, not one of the
	// narrow purposes an anonymous token is scoped to - reject a
	// wallet-registry-only token here.
	wp.Use(middleware.RequireAudience(audienceWalletBackend))
	{
		wp.POST("/key-attestation/generate", middleware.MustHaveTAC("w"), p.handlers.GenerateKeyAttestation)
		wp.POST("/assurance-preview", middleware.AuthRateLimitMiddlewareWithIdentifier(p.wiaRateLimiter, wiaCallerIdentifier), middleware.MustHaveTAC("w"), p.handlers.AssurancePreview)
		if p.cfg.WalletProvider.WIA.Enabled && p.services.WIA != nil {
			wiaLimit := middleware.AuthRateLimitMiddlewareWithIdentifier(p.wiaRateLimiter, wiaCallerIdentifier)
			wp.POST("/wia/challenge", wiaLimit, middleware.MustHaveTAC("w"), p.handlers.WIAChallenge)
			wp.POST("/wia/generate", wiaLimit, middleware.MustHaveTAC("w"), p.handlers.WIAGenerate)
		}
		if p.services.FIDO2Attestation != nil && p.services.FIDO2Attestation.IsEnabled() {
			wp.POST("/fido2-attestation/register", middleware.MustHaveTAC("w"), p.handlers.FIDO2AttestationRegister)
		}
	}

	// Register the wallet provider's own JWKS, same as BackendProvider does
	// (see BackendProvider.RegisterRoutes) - deployments that run
	// wallet-provider as its own standalone role (RoleWalletProvider without
	// RoleBackend) still need this for relying parties resolving trust via
	// an iss-based WIA. No-ops if WIA/the wallet provider signing key isn't
	// configured.
	service.RegisterWalletProviderJWKSRoute(router, p.Services().WalletProvider)
}

// Services returns the service aggregate.
func (p *WalletProviderProvider) Services() *service.Services { return p.services }

// Close releases resources.
func (p *WalletProviderProvider) Close() error {
	if p.tokenValidator != nil {
		p.tokenValidator.Stop()
	}
	p.services.Stop()
	return p.store.Close()
}

// newAuditEmitter creates a SET audit emitter from config.
// Returns nil if audit is not enabled (audit is then a no-op).
func newAuditEmitter(cfg *config.Config, logger *zap.Logger) *audit.Emitter {
	return audit.NewFromConfig(cfg, logger)
}

// asJWKSURL returns <as.external_url>/auth/.well-known/jwks.json. The AS is
// infrastructure-internal, so http and https are accepted and no SSRF policy
// applies to this fetch.
func asJWKSURL(cfg *config.Config) (string, error) {
	u, err := cfg.AS.ExternalBaseURL()
	if err != nil {
		return "", err
	}
	return u.JoinPath("auth", ".well-known", "jwks.json").String(), nil
}
