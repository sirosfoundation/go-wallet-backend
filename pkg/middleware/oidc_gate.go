package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/pkg/oidc"
)

// OIDCGateContextKey is the context key for OIDC gate validation result
const OIDCGateContextKey = "oidc_gate_result"

// GateType represents the type of OIDC gate (registration or login)
type GateType string

const (
	// GateTypeRegistration is the gate for registration endpoints
	GateTypeRegistration GateType = "registration"
	// GateTypeLogin is the gate for login endpoints
	GateTypeLogin GateType = "login"
)

const (
	// DefaultValidatorCacheMaxEntries bounds how many validators (and their
	// JWKS/discovery caches) are kept. Tenant reconfiguration or deletion
	// otherwise leaves the old validators cached forever.
	DefaultValidatorCacheMaxEntries = 256
	// DefaultValidatorCacheIdleTTL is how long an unused validator is kept.
	DefaultValidatorCacheIdleTTL = time.Hour
)

// cachedValidator is a cache entry; lastUsed is unix nanoseconds, updated
// atomically so cache hits only need the read lock.
type cachedValidator struct {
	validator *oidc.Validator
	lastUsed  atomic.Int64
}

// ValidatorCache caches OIDC validators per issuer/audience/JWKS URI.
// Entries unused for the idle TTL are dropped, and the least recently used
// entry is evicted when the cache is full. Eviction is safe: the next
// request for that provider simply builds a fresh validator (and re-fetches
// its JWKS).
type ValidatorCache struct {
	mu         sync.RWMutex
	validators map[string]*cachedValidator
	httpClient *http.Client
	logger     *zap.Logger

	maxEntries int
	idleTTL    time.Duration
	now        func() time.Time
}

// NewValidatorCache creates a new validator cache.
// httpClient carries every request to an identity provider; with nil, token
// validation fails with oidc.ErrNoHTTPClient.
func NewValidatorCache(httpClient *http.Client, logger *zap.Logger) *ValidatorCache {
	return &ValidatorCache{
		validators: make(map[string]*cachedValidator),
		httpClient: httpClient,
		logger:     logger,
		maxEntries: DefaultValidatorCacheMaxEntries,
		idleTTL:    DefaultValidatorCacheIdleTTL,
		now:        time.Now,
	}
}

// Len returns the number of cached validators.
func (c *ValidatorCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.validators)
}

// GetOrCreate returns an existing validator or creates a new one
func (c *ValidatorCache) GetOrCreate(config *domain.OIDCProviderConfig) *oidc.Validator {
	// Compute effective audience for cache key
	audience := config.Audience
	if audience == "" {
		audience = config.ClientID
	}

	// Include all fields that affect validator behavior in the cache key
	key := config.Issuer + "|" + audience + "|" + config.JWKSURI

	c.mu.RLock()
	if e, ok := c.validators[key]; ok && !c.idleExpired(e) {
		e.lastUsed.Store(c.now().UnixNano())
		c.mu.RUnlock()
		return e.validator
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	// Double-check after acquiring write lock. An entry that has been idle
	// past the TTL is a miss: it is dropped here and rebuilt below, so its
	// JWKS is fetched afresh instead of being kept alive by this very lookup.
	if e, ok := c.validators[key]; ok {
		if !c.idleExpired(e) {
			e.lastUsed.Store(c.now().UnixNano())
			return e.validator
		}
		delete(c.validators, key)
	}

	c.evictLocked()

	v := oidc.NewValidator(oidc.ValidatorConfig{
		Issuer:   config.Issuer,
		Audience: audience,
		JWKSURI:  config.JWKSURI,
	}, c.httpClient, c.logger)

	e := &cachedValidator{validator: v}
	e.lastUsed.Store(c.now().UnixNano())
	c.validators[key] = e
	return v
}

// idleExpired reports whether e has gone unused for longer than the idle TTL.
func (c *ValidatorCache) idleExpired(e *cachedValidator) bool {
	return c.now().Sub(time.Unix(0, e.lastUsed.Load())) > c.idleTTL
}

// evictLocked makes room for one new entry: it drops idle entries, then the
// least recently used ones until below maxEntries. Caller holds c.mu.
func (c *ValidatorCache) evictLocked() {
	for k, e := range c.validators {
		if c.idleExpired(e) {
			delete(c.validators, k)
		}
	}
	for len(c.validators) >= c.maxEntries && len(c.validators) > 0 {
		var oldestKey string
		var oldest int64
		first := true
		for k, e := range c.validators {
			if lu := e.lastUsed.Load(); first || lu < oldest {
				oldestKey, oldest, first = k, lu, false
			}
		}
		delete(c.validators, oldestKey)
	}
}

// OIDCGateMiddleware creates middleware that validates OIDC ID tokens for gated endpoints.
// It checks the tenant's OIDC gate configuration and validates tokens accordingly.
//
// Parameters:
//   - validatorCache: shared cache for OIDC validators
//   - gateType: GateTypeRegistration or GateTypeLogin - determines which gate config to check
//   - logger: zap logger
//
// The middleware expects TenantHeaderMiddleware to have run first to set the tenant in context.
// If OIDC gating is not enabled for this gate type, the request proceeds normally.
// If enabled, the Authorization header must contain a valid ID token.
func OIDCGateMiddleware(validatorCache *ValidatorCache, gateType GateType, logger *zap.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Get tenant from context (set by TenantHeaderMiddleware)
		tenantVal, exists := c.Get("tenant")
		if !exists {
			// No tenant context - let request proceed (tenant middleware will handle)
			c.Next()
			return
		}

		tenant, ok := tenantVal.(*domain.Tenant)
		if !ok {
			c.JSON(500, gin.H{"error": "invalid tenant context"})
			c.Abort()
			return
		}

		// Check if OIDC gate is required for this gate type
		var requiresGate bool
		var opConfig *domain.OIDCProviderConfig

		switch gateType {
		case GateTypeRegistration:
			requiresGate = tenant.OIDCGate.RequiresGateForRegistration()
			opConfig = tenant.OIDCGate.GetRegistrationOP()
		case GateTypeLogin:
			requiresGate = tenant.OIDCGate.RequiresGateForLogin()
			opConfig = tenant.OIDCGate.GetLoginOP()
		default:
			logger.Error("invalid gate type", zap.String("gate_type", string(gateType)))
			c.JSON(500, gin.H{"error": "internal server error"})
			c.Abort()
			return
		}

		if !requiresGate {
			// OIDC gate not required for this operation
			c.Next()
			return
		}

		if opConfig == nil {
			logger.Error("OIDC gate enabled but no OP configured",
				zap.String("tenant", string(tenant.ID)),
				zap.String("gate_type", string(gateType)))
			c.JSON(500, gin.H{"error": "OIDC gate misconfigured"})
			c.Abort()
			return
		}

		// Extract token from Authorization header
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			respondOIDCRequired(c, opConfig, "Authorization header required")
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			respondOIDCRequired(c, opConfig, "Invalid authorization header format")
			return
		}

		tokenString := strings.TrimSpace(parts[1])
		if tokenString == "" {
			respondOIDCRequired(c, opConfig, "Token required")
			return
		}

		// Get or create validator for this OP
		validator := validatorCache.GetOrCreate(opConfig)

		// Validate the token
		result, err := validator.Validate(c.Request.Context(), tokenString)
		if err != nil {
			logger.Debug("OIDC token validation failed",
				zap.String("tenant", string(tenant.ID)),
				zap.String("gate_type", string(gateType)),
				zap.Error(err))

			switch {
			case errors.Is(err, oidc.ErrTokenExpired):
				respondOIDCRequired(c, opConfig, "Token expired")
			case errors.Is(err, oidc.ErrInvalidSignature):
				respondOIDCRequired(c, opConfig, "Invalid token signature")
			case errors.Is(err, oidc.ErrInvalidIssuer):
				respondOIDCRequired(c, opConfig, "Invalid token issuer")
			case errors.Is(err, oidc.ErrInvalidAudience):
				respondOIDCRequired(c, opConfig, "Invalid token audience")
			case errors.Is(err, oidc.ErrMissingClaim), errors.Is(err, oidc.ErrClaimMismatch):
				respondOIDCRequired(c, opConfig, "Required claims not satisfied")
			default:
				respondOIDCRequired(c, opConfig, "Token validation failed")
			}
			return
		}

		// Validate required claims from tenant config
		if len(tenant.OIDCGate.RequiredClaims) > 0 {
			for key, expected := range tenant.OIDCGate.RequiredClaims {
				actual, exists := result.Claims[key]
				if !exists {
					logger.Debug("Missing required claim",
						zap.String("claim", key),
						zap.String("tenant", string(tenant.ID)))
					respondOIDCRequired(c, opConfig, "Missing required claim: "+key)
					return
				}
				if !oidc.ClaimsMatch(expected, actual) {
					logger.Debug("Claim mismatch",
						zap.String("claim", key),
						zap.Any("expected", expected),
						zap.Any("actual", actual))
					respondOIDCRequired(c, opConfig, "Claim mismatch: "+key)
					return
				}
			}
		}

		logger.Debug("OIDC gate passed",
			zap.String("tenant", string(tenant.ID)),
			zap.String("gate_type", string(gateType)),
			zap.String("subject", result.Subject),
			zap.String("issuer", result.Issuer))

		// Store validation result in context for downstream handlers
		c.Set(OIDCGateContextKey, result)

		c.Next()
	}
}

// respondOIDCRequired sends a 401 response with OIDC gate information
func respondOIDCRequired(c *gin.Context, opConfig *domain.OIDCProviderConfig, message string) {
	c.JSON(401, gin.H{
		"error":   "oidc_gate_required",
		"message": message,
		"oidc_config": gin.H{
			"display_name": opConfig.EffectiveDisplayName(),
			"issuer":       opConfig.Issuer,
			"client_id":    opConfig.ClientID,
			"scopes":       opConfig.EffectiveScopes(),
		},
	})
	c.Abort()
}

// GetOIDCGateResult returns the OIDC gate validation result from context
func GetOIDCGateResult(ctx context.Context) (*oidc.ValidationResult, bool) {
	if c, ok := ctx.(*gin.Context); ok {
		if val, exists := c.Get(OIDCGateContextKey); exists {
			if result, ok := val.(*oidc.ValidationResult); ok {
				return result, true
			}
		}
	}
	return nil, false
}

// GetOIDCGateResultGin returns the OIDC gate validation result from Gin context
func GetOIDCGateResultGin(c *gin.Context) (*oidc.ValidationResult, bool) {
	if val, exists := c.Get(OIDCGateContextKey); exists {
		if result, ok := val.(*oidc.ValidationResult); ok {
			return result, true
		}
	}
	return nil, false
}
