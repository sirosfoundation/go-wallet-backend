package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	tokenauthclaims "github.com/sirosfoundation/go-tokenauth/claims"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/embed"
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/tokengate"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/taggedbinary"
)

// Handlers aggregates all HTTP handlers
type Handlers struct {
	services      *service.Services
	store         storage.Store
	cfg           *config.Config
	logger        *zap.Logger
	roles         []string
	metadataCache *issuerMetadataCache
	httpClient    *http.Client

	// imageEmbedder inlines remote images referenced by an issuer's own
	// metadata as data: URIs before the response is handed to a client. It
	// does not change WHAT the issuer says about its credentials - only how
	// the assets it points at are delivered. See embedIssuerMetadataImages.
	imageEmbedder *embed.ImageEmbedder
}

// NewHandlers creates a new Handlers instance
func NewHandlers(services *service.Services, cfg *config.Config, logger *zap.Logger, roles []string) *Handlers {
	return &Handlers{
		services:      services,
		cfg:           cfg,
		logger:        logger.Named("handlers"),
		roles:         roles,
		metadataCache: newIssuerMetadataCache(cfg.HTTPClient.MetadataCacheDisabled),
		httpClient:    cfg.HTTPClient.NewHTTPClient(0),
		imageEmbedder: newIssuerMetadataImageEmbedder(cfg, logger),
	}
}

// NewHandlersWithStore creates a new Handlers instance with store for health checks
func NewHandlersWithStore(services *service.Services, store storage.Store, cfg *config.Config, logger *zap.Logger, roles []string) *Handlers {
	return &Handlers{
		services:      services,
		store:         store,
		cfg:           cfg,
		logger:        logger.Named("handlers"),
		roles:         roles,
		metadataCache: newIssuerMetadataCache(cfg.HTTPClient.MetadataCacheDisabled),
		httpClient:    cfg.HTTPClient.NewHTTPClient(0),
		imageEmbedder: newIssuerMetadataImageEmbedder(cfg, logger),
	}
}

// Status handles the /status endpoint
// This endpoint returns the server status and API version for client capability detection.
func (h *Handlers) Status(c *gin.Context) {
	status := "ok"

	// Check storage health if store is available
	if h.store != nil {
		if err := h.store.Ping(c.Request.Context()); err != nil {
			h.logger.Warn("Storage health check failed", zap.Error(err))
			status = "degraded"
		}
	}

	c.JSON(200, StatusResponse{
		Status:       status,
		Service:      "wallet-backend",
		Roles:        h.roles,
		APIVersion:   CurrentAPIVersion,
		Capabilities: APICapabilities[CurrentAPIVersion],
	})
}

// Storage handlers - Credentials

// getHolderDID returns the holder DID for the caller, always derived from user_id via
// domain.HolderDID. AS-issued tokens carry no "did" claim, and trusting one would give
// a user two holder identities.
func (h *Handlers) getHolderDID(c *gin.Context) (string, bool) {
	userID, ok := contextUserID(c)
	if !ok {
		return "", false
	}
	return domain.HolderDID(userID), true
}

// contextUserID returns the authenticated user ID set on the gin context by
// the auth middleware. It reports false when the value is missing or is not a
// string, so callers fail closed (401) rather than panicking on a bad
// assertion.
func contextUserID(c *gin.Context) (string, bool) {
	v, exists := c.Get("user_id")
	if !exists {
		return "", false
	}
	userID, ok := v.(string)
	return userID, ok
}

// getTenantID retrieves the tenant ID from context.
// For authenticated requests, this comes from the JWT token (security boundary).
// For unauthenticated requests, this comes from X-Tenant-ID header.
// Handles both string (from the JWT via TokenAuthMiddleware) and domain.TenantID types.
func (h *Handlers) getTenantID(c *gin.Context) (domain.TenantID, bool) {
	tenantID, exists := c.Get("tenant_id")
	if !exists {
		// Default to "default" tenant for backward compatibility
		return domain.DefaultTenantID, true
	}

	// Handle string type (from the JWT via TokenAuthMiddleware)
	if tidStr, ok := tenantID.(string); ok {
		return domain.TenantID(tidStr), true
	}

	// Handle domain.TenantID type (from header via TenantHeaderMiddleware)
	if tid, ok := tenantID.(domain.TenantID); ok {
		return tid, true
	}

	h.logger.Warn("tenant_id in context has unexpected type; falling back to default tenant",
		zap.Any("tenant_id", tenantID))
	return domain.DefaultTenantID, true
}

// GetAllCredentials returns all credentials for the authenticated user
func (h *Handlers) GetAllCredentials(c *gin.Context) {
	holderDID, ok := h.getHolderDID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	credentials, err := h.services.Credential.GetAll(c.Request.Context(), tenantID, holderDID)
	if err != nil {
		h.logger.Error("Failed to get credentials", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to retrieve credentials"})
		return
	}

	c.JSON(200, gin.H{"vc_list": credentials})
}

// StoreCredential stores one or more credentials
func (h *Handlers) StoreCredential(c *gin.Context) {
	holderDID, ok := h.getHolderDID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	// Parse as batch request (reference implementation uses credentials array)
	var batchReq struct {
		Credentials []domain.StoreCredentialRequest `json:"credentials"`
	}
	if err := c.ShouldBindJSON(&batchReq); err != nil {
		c.JSON(400, gin.H{"error": "Missing or invalid 'credentials' body param"})
		return
	}

	if len(batchReq.Credentials) == 0 {
		c.JSON(400, gin.H{"error": "Missing or invalid 'credentials' body param"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	// Batch storage
	for _, credReq := range batchReq.Credentials {
		credReq.HolderDID = holderDID
		if _, err := h.services.Credential.Store(c.Request.Context(), tenantID, &credReq); err != nil {
			if abortIfTokenRevoked(c, err) {
				return
			}
			h.logger.Error("Failed to store credential", zap.Error(err))
			// Continue storing other credentials
		}
	}
	c.JSON(200, gin.H{})
}

// UpdateCredential updates an existing credential
func (h *Handlers) UpdateCredential(c *gin.Context) {
	holderDID, ok := h.getHolderDID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	// Reference impl expects {credential: {...}}
	var wrapper struct {
		Credential domain.UpdateCredentialRequest `json:"credential"`
	}
	if err := c.ShouldBindJSON(&wrapper); err != nil {
		c.JSON(400, gin.H{"error": "Missing or invalid 'credential' body param"})
		return
	}

	req := wrapper.Credential
	if req.CredentialIdentifier == "" {
		c.JSON(400, gin.H{"error": "credential_identifier is required"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	credential, err := h.services.Credential.Update(c.Request.Context(), tenantID, holderDID, &req)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		h.logger.Error("Failed to update credential", zap.Error(err))
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Credential not found"})
			return
		}
		c.JSON(500, gin.H{"error": "Failed to update credential"})
		return
	}

	_ = credential // Reference returns empty response
	c.JSON(200, gin.H{})
}

// GetCredentialByIdentifier retrieves a credential by its identifier
func (h *Handlers) GetCredentialByIdentifier(c *gin.Context) {
	credentialID := c.Param("credential_identifier")
	if credentialID == "" {
		c.JSON(400, gin.H{"error": "Credential ID required"})
		return
	}

	holderDID, ok := h.getHolderDID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	credential, err := h.services.Credential.GetByIdentifier(c.Request.Context(), tenantID, holderDID, credentialID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Credential not found"})
			return
		}
		h.logger.Error("Failed to get credential", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to retrieve credential"})
		return
	}

	c.JSON(200, credential)
}

// DeleteCredential deletes a credential
func (h *Handlers) DeleteCredential(c *gin.Context) {
	credentialID := c.Param("credential_identifier")
	if credentialID == "" {
		c.JSON(400, gin.H{"error": "Credential ID required"})
		return
	}

	holderDID, ok := h.getHolderDID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	tenantID, _ := h.getTenantID(c)

	if err := h.services.Credential.Delete(c.Request.Context(), tenantID, holderDID, credentialID); err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Credential not found"})
			return
		}
		h.logger.Error("Failed to delete credential", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to delete credential"})
		return
	}

	c.JSON(200, gin.H{"message": "Verifiable Credential deleted successfully."})
}

// Issuer handlers

// GetAllIssuers returns all credential issuers
func (h *Handlers) GetAllIssuers(c *gin.Context) {
	tenantID, _ := h.getTenantID(c)
	issuers, err := h.services.Issuer.GetAll(c.Request.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to get issuers", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to get issuers"})
		return
	}

	c.JSON(200, issuers)
}

// GetIssuerByID retrieves an issuer by ID
func (h *Handlers) GetIssuerByID(c *gin.Context) {
	issuerID := c.Param("id")
	if issuerID == "" {
		c.JSON(400, gin.H{"error": "Issuer ID required"})
		return
	}

	// Parse ID
	var id int64
	if _, err := fmt.Sscanf(issuerID, "%d", &id); err != nil {
		c.JSON(400, gin.H{"error": "Invalid issuer ID"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	issuer, err := h.services.Issuer.GetByID(c.Request.Context(), tenantID, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Issuer not found"})
			return
		}
		h.logger.Error("Failed to get issuer", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to get issuer"})
		return
	}

	c.JSON(200, issuer)
}

// Verifier handlers

// GetAllVerifiers returns all verifiers
func (h *Handlers) GetAllVerifiers(c *gin.Context) {
	tenantID, _ := h.getTenantID(c)
	verifiers, err := h.services.Verifier.GetAll(c.Request.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to get verifiers", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to get verifiers"})
		return
	}

	c.JSON(200, verifiers)
}

// ProxyRequest handles proxied HTTP requests
func (h *Handlers) ProxyRequest(c *gin.Context) {
	var req service.ProxyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	resp, binaryData, err := h.services.Proxy.Execute(c.Request.Context(), &req)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		h.logger.Error("Proxy request failed", zap.Error(err))
		c.JSON(500, gin.H{"error": "Proxy request failed"})
		return
	}

	// Handle binary responses
	if binaryData != nil {
		// Forward headers
		for key, value := range resp.Headers {
			c.Header(key, value)
		}
		c.Data(resp.Status, resp.Headers["Content-Type"], binaryData)
		return
	}

	// Return JSON response with status, headers, and data
	c.JSON(200, resp)
}

// Helper handlers

// GetCertificate fetches the SSL certificate chain from a URL
func (h *Handlers) GetCertificate(c *gin.Context) {
	var req struct {
		URL string `json:"url" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	resp, err := h.services.Helper.GetCertificateChain(c.Request.Context(), req.URL)
	if err != nil {
		h.logger.Error("Failed to get certificate", zap.Error(err))
		c.JSON(400, gin.H{"error": "INVALID_CERT"})
		return
	}

	c.JSON(200, resp)
}

// SecurityPropertiesRequest carries WSCD security metadata from native SDKs.
// These become top-level KA JWT claims per Annex C §C.3.1.
type SecurityPropertiesRequest struct {
	KeyStorage         []string    `json:"key_storage"`
	UserAuthentication []string    `json:"user_authentication"`
	Certification      interface{} `json:"certification,omitempty"`
	// Plugin names the WSCD plugin holding the keys. A client claim, only
	// ever evidence for the assurance policy.
	Plugin string `json:"plugin,omitempty"`
}

func (s *SecurityPropertiesRequest) toService() *service.SecurityProperties {
	if s == nil {
		return nil
	}
	return &service.SecurityProperties{
		KeyStorage:         s.KeyStorage,
		UserAuthentication: s.UserAuthentication,
		Certification:      s.Certification,
		Plugin:             s.Plugin,
	}
}

// GenerateKeyAttestation generates a key attestation JWT
func (h *Handlers) GenerateKeyAttestation(c *gin.Context) {
	var req struct {
		JWKS       []map[string]interface{} `json:"jwks"`
		OpenID4VCI struct {
			Nonce            string `json:"nonce"`
			CredentialIssuer string `json:"credential_issuer,omitempty"`
		} `json:"openid4vci"`
		SecurityProperties *SecurityPropertiesRequest `json:"security_properties,omitempty"`
		WalletInstanceID   string                     `json:"wallet_instance_id,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"error":   "INVALID_REQUEST",
			"message": "Invalid request body",
		})
		return
	}

	if len(req.JWKS) == 0 {
		c.JSON(400, gin.H{
			"error":   "INVALID_JWKS",
			"message": "'jwks' JSON body parameter is missing or not type of 'array' or array is empty",
		})
		return
	}

	if len(req.JWKS) > service.MaxJWKSPerRequest {
		c.JSON(400, gin.H{
			"error":   "INVALID_JWKS",
			"message": fmt.Sprintf("too many JWKs: %d exceeds maximum of %d", len(req.JWKS), service.MaxJWKSPerRequest),
		})
		return
	}

	// Validate that each JWK entry is non-nil and contains required fields
	for i, jwk := range req.JWKS {
		if jwk == nil {
			c.JSON(400, gin.H{
				"error":   "INVALID_JWKS",
				"message": fmt.Sprintf("jwks[%d] is null", i),
			})
			return
		}
		if _, ok := jwk["kty"]; !ok {
			c.JSON(400, gin.H{
				"error":   "INVALID_JWKS",
				"message": fmt.Sprintf("jwks[%d] is missing 'kty' field", i),
			})
			return
		}
	}

	if req.OpenID4VCI.Nonce == "" {
		c.JSON(400, gin.H{
			"error":   "INVALID_OPENID4VCI_NONCE_VALUE",
			"message": "'openid4vci.nonce' JSON body parameter is missing or not type of 'string'",
		})
		return
	}

	// Bind the request to the authenticated caller so a wallet_instance_id
	// belonging to another tenant or user cannot lend its platform evidence.
	tenantID, _ := h.getTenantID(c)
	callerUser, _ := contextUserID(c)
	kaCtx := service.WithKeyAttestationCaller(service.WithKeyAttestationTenant(c.Request.Context(), tenantID), service.KeyAttestationCaller{
		TenantID: tenantID,
		UserID:   callerUser,
	})

	keyAttestation, err := h.services.WalletProvider.GenerateKeyAttestation(
		kaCtx,
		req.JWKS,
		req.OpenID4VCI.Nonce,
		req.SecurityProperties.toService(),
		req.WalletInstanceID,
		req.OpenID4VCI.CredentialIssuer,
	)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, service.ErrKeyAttestationInstanceRefused) {
			c.JSON(403, gin.H{"error": "FORBIDDEN", "message": "wallet instance not usable by this caller"})
			return
		}
		h.logger.Error("Failed to generate key attestation", zap.Error(err))
		c.JSON(400, gin.H{
			"error":   "UNSUPPORTED",
			"message": "key attestation generation is not supported",
		})
		return
	}

	c.JSON(200, gin.H{"key_attestation": keyAttestation})
}

// Private data handlers

// GetPrivateData retrieves the user's private data
func (h *Handlers) GetPrivateData(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	// Check If-None-Match for conditional GET
	ifNoneMatch := c.GetHeader("If-None-Match")
	if ifNoneMatch == "" {
		ifNoneMatch = c.GetHeader("X-Private-Data-If-None-Match")
	}

	// A conditional GET that matches the stored ETag is answered without
	// loading the blob.
	data, etag, notModified, err := h.services.User.GetPrivateDataIfNoneMatch(c.Request.Context(), domain.UserIDFromString(userID), ifNoneMatch)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": msgUserNotFound})
			return
		}
		h.logger.Error("Failed to get private data", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to get private data"})
		return
	}

	// etag is never empty (the service computes it for legacy records), but
	// guard anyway so a missing header can never yield a body-less 304.
	if notModified || (etag != "" && ifNoneMatch == etag) {
		c.Header("X-Private-Data-ETag", etag)
		c.Status(304)
		return
	}

	c.Header("X-Private-Data-ETag", etag)
	writePrivateData(c, data)
}

// writePrivateData writes the 200 response {"privateData": <tagged binary>},
// encoding data straight into the response.
func writePrivateData(c *gin.Context, data []byte) {
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Status(http.StatusOK)
	// A write error means the client is gone; there is nothing left to send.
	_, _ = io.WriteString(c.Writer, `{"privateData":`)
	_ = taggedbinary.TaggedBytes(data).WriteJSON(c.Writer)
	_, _ = io.WriteString(c.Writer, "}")
}

// respondPrivateDataOwnership writes the HTTP 422 response for a refused
// private-data container and reports whether err was such a refusal.
func respondPrivateDataOwnership(c *gin.Context, err error) bool {
	if !errors.Is(err, service.ErrPrivateDataOwnership) {
		return false
	}
	c.JSON(http.StatusUnprocessableEntity, gin.H{"error": service.PrivateDataOwnershipErrorCode})
	return true
}

// respondStorageUnavailable maps transient user-store failures to non-500
// responses and reports whether err was one: storage.ErrConflict (the record
// kept changing under optimistic concurrency) becomes 503 with Retry-After so
// clients retry, a deadline becomes 504, and a cancelled request 503. 409 is
// deliberately not used: it already means "cannot delete last credential".
func respondStorageUnavailable(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, storage.ErrConflict):
		c.Header("Retry-After", "1")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Concurrent modification, please retry"})
	case errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusGatewayTimeout, gin.H{"error": "Request timed out"})
	case errors.Is(err, context.Canceled):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Request cancelled"})
	default:
		return false
	}
	return true
}

// UpdatePrivateData updates the user's private data
func (h *Handlers) UpdatePrivateData(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	// Get the raw body as the private data
	rawData, err := c.GetRawData()
	if err != nil {
		c.JSON(400, gin.H{"error": "Failed to read request body"})
		return
	}

	// Decode tagged binary format if present
	// The frontend sends private data as {"$b64u": "base64url-encoded-data"}
	var privateData taggedbinary.TaggedBytes
	if err := privateData.UnmarshalJSON(rawData); err != nil {
		// If not tagged binary format, use raw data directly
		privateData = rawData
	}

	// Get If-Match header for optimistic locking
	ifMatch := c.GetHeader("X-Private-Data-If-Match")

	newEtag, err := h.services.User.UpdatePrivateData(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		[]byte(privateData),
		ifMatch,
	)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": msgUserNotFound})
			return
		}
		if respondPrivateDataOwnership(c, err) {
			return
		}
		if errors.Is(err, service.ErrPrivateDataConflict) {
			c.Header("X-Private-Data-ETag", newEtag)
			c.Status(412)
			return
		}
		if respondStorageUnavailable(c, err) {
			return
		}
		h.logger.Error("Failed to update private data", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to update private data"})
		return
	}

	c.Header("X-Private-Data-ETag", newEtag)
	c.Status(204)
}

// maxConfiguredASTokenTTL returns the longest lifetime the AS is configured
// to issue an access token for, across DefaultTokenTTL and every
// per-audience override in AudienceTTLs - used by Logout to size a
// blacklist entry for an AS-issued token whose actual expiry isn't exposed
// by go-tokenauth's validation result.
func maxConfiguredASTokenTTL(cfg *config.Config) time.Duration {
	longest := cfg.AS.DefaultTokenTTL
	for _, ttl := range cfg.AS.AudienceTTLs {
		if ttl > longest {
			longest = ttl
		}
	}
	return longest
}

// Logout blacklists the jti of the access token TokenAuthMiddleware already validated.
//
// A failed revocation write fails the handler closed with a 500: the token is
// still usable, so a clean logout must not be reported.
//
// Revocations are monotonic: nothing is ever withdrawn here. A jti entry is
// shared by every request that presents the token, so removing it after a
// failure could undo a logout another request completed; and an error from
// the shared write does not prove it was rejected (MongoDB can apply the
// update and then fail to acknowledge it), so "write failed, therefore not
// revoked" cannot be assumed either. What makes a failure recoverable is that
// logout is idempotent and reachable with an already revoked token
// (middleware.IsLogout): the client retries and the jti write is repeated
// harmlessly.
func (h *Handlers) Logout(c *gin.Context) {
	v, exists := c.Get("tokenauth_result")
	if !exists {
		// No validated token in the context: nothing to revoke.
		c.Status(200)
		return
	}
	if result, ok := v.(*tokenauthclaims.Result); ok && result != nil {
		if result.JTI != "" && h.services.TokenBlacklist != nil {
			expiry := time.Now().Add(maxConfiguredASTokenTTL(h.cfg) + time.Minute)
			if err := h.services.TokenBlacklist.Add(c.Request.Context(), result.JTI, expiry); err != nil {
				h.logger.Error("Logout: failed to revoke session token", zap.Error(err))
				c.JSON(500, gin.H{"error": "Failed to revoke session"})
				return
			}
			h.logger.Info("User logged out, token blacklisted",
				zap.String("jti", result.JTI),
			)
		}
	}

	c.JSON(200, gin.H{"message": "Logged out successfully"})
}

// Error texts shared by several handlers.
const (
	msgUserNotFound        = "User not found"
	msgWebAuthnUnavailable = "WebAuthn not available"
)

// deleteAccountConfirmation is the text the caller must send in `confirm`.
const deleteAccountConfirmation = "DELETE"

// maxDeleteAccountBody bounds the step-up request body.
const maxDeleteAccountBody = 1 << 20

// Error codes of the account-deletion step-up.
const (
	errCodeStepUpRequired       = "STEP_UP_REQUIRED"
	errCodeStepUpFailed         = "STEP_UP_FAILED"
	errCodeStepUpExpired        = "STEP_UP_EXPIRED"
	errCodeConfirmationRequired = "CONFIRMATION_REQUIRED"

	errCodeEnrollmentAuthorizationRequired = "ENROLLMENT_AUTHORIZATION_REQUIRED"
	errCodeEnrollmentAuthorizationFailed   = "ENROLLMENT_AUTHORIZATION_FAILED"
	errCodeNoPasskey                       = "NO_PASSKEY"
)

// deleteAccountRequest is the body of DELETE /user/session.
type deleteAccountRequest struct {
	ChallengeID string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"`
	Confirm     string          `json:"confirm"`
}

// BeginDeleteAccount returns WebAuthn assertion options, restricted to the
// caller's own passkeys, whose assertion authorises DELETE /user/session.
func (h *Handlers) BeginDeleteAccount(c *gin.Context) {
	if h.services.WebAuthn == nil {
		c.JSON(503, gin.H{"error": msgWebAuthnUnavailable})
		return
	}
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	resp, err := h.services.WebAuthn.BeginDeleteAccountStepUp(c.Request.Context(), domain.UserIDFromString(userID))
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		switch {
		case errors.Is(err, storage.ErrNotFound):
			c.JSON(404, gin.H{"error": msgUserNotFound})
		case errors.Is(err, service.ErrCredentialNotFound):
			c.JSON(400, gin.H{"error": errCodeNoPasskey, "message": "the account has no passkey to confirm the deletion with"})
		default:
			h.logger.Error("Failed to begin account deletion step-up", zap.Error(err))
			c.JSON(500, gin.H{"error": "Failed to start account deletion"})
		}
		return
	}
	c.JSON(200, resp)
}

// requireDeleteStepUp authorises an account deletion. It answers and returns
// false unless the request carries a verified step-up assertion (or is the
// legacy bodyless request and the flag still allows it). The body is
// authoritative: a non-empty body never falls back to the legacy path.
func (h *Handlers) requireDeleteStepUp(c *gin.Context, userID domain.UserID) bool {
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxDeleteAccountBody))
	if err != nil {
		c.JSON(400, gin.H{"error": errCodeStepUpFailed, "message": "the request body could not be read"})
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if h.cfg.User.Delete.RequireStepUp {
			c.JSON(401, gin.H{
				"error":   errCodeStepUpRequired,
				"message": "deleting the account requires a fresh passkey assertion: call POST /user/session/delete-begin and send the result with the confirmation",
			})
			return false
		}
		h.services.User.AuditAccountEvent(config.AuditAccountRequested, userID, map[string]any{"step_up": false})
		return true
	}

	var req deleteAccountRequest
	if err := json.Unmarshal(body, &req); err != nil {
		c.JSON(401, gin.H{"error": errCodeStepUpFailed, "message": "the step-up request is malformed"})
		return false
	}
	// A mistyped confirmation does not burn the assertion.
	if req.Confirm != deleteAccountConfirmation {
		c.JSON(400, gin.H{"error": errCodeConfirmationRequired, "message": `set "confirm" to "DELETE" to delete the account`})
		return false
	}
	if h.services.WebAuthn == nil {
		c.JSON(503, gin.H{"error": msgWebAuthnUnavailable})
		return false
	}

	if err := h.services.WebAuthn.VerifyDeleteAccountStepUp(c.Request.Context(), userID, req.ChallengeID, req.Credential); err != nil {
		switch {
		case errors.Is(err, service.ErrChallengeExpired):
			c.JSON(410, gin.H{"error": errCodeStepUpExpired, "message": "the step-up assertion expired; start again with POST /user/session/delete-begin"})
		case errors.Is(err, service.ErrStepUpFailed):
			c.JSON(401, gin.H{"error": errCodeStepUpFailed, "message": "the step-up assertion was not accepted; start again with POST /user/session/delete-begin"})
		default:
			h.logger.Error("Account deletion step-up failed", zap.Error(err))
			c.JSON(500, gin.H{"error": "Failed to verify step-up"})
		}
		return false
	}
	h.services.User.AuditAccountEvent(config.AuditAccountRequested, userID, map[string]any{"step_up": true})
	return true
}

// DeleteUser deletes the current user and all associated data. With
// user.delete.require_step_up it needs a verified step-up assertion and the
// typed confirmation (see requireDeleteStepUp).
func (h *Handlers) DeleteUser(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}
	if !h.requireDeleteStepUp(c, domain.UserIDFromString(userID)) {
		return
	}

	// Use the same canonical holder DID resolution as every other credential
	// operation (see getHolderDID) - not the raw user_id - so this actually
	// finds and deletes the credentials/presentations that were stored under
	// it (#384).
	holderDID, _ := h.getHolderDID(c)

	if err := h.services.User.DeleteUser(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		holderDID,
	); err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, service.ErrUserNotFound) {
			c.JSON(404, gin.H{"error": msgUserNotFound})
			return
		}
		if errors.Is(err, service.ErrDeletionCleanupPending) {
			// The account is gone and the caller's token is refused from now
			// on; the remainder is for an operator. 202: what was asked happened.
			h.logger.Error("Account deleted but cleanup incomplete", zap.Error(err))
			h.services.User.AuditAccountEvent(config.AuditAccountCleanupPending, domain.UserIDFromString(userID), map[string]any{"error": errCodeDeletionCleanupPending})
			c.JSON(http.StatusAccepted, gin.H{
				"error":   errCodeDeletionCleanupPending,
				"result":  "DELETED",
				"message": "the account was deleted; some wallet data written while it was being deleted could not be removed yet and will be cleared by an operator. It is refused to every token and cannot be read; do not repeat the request",
			})
			return
		}
		if errors.Is(err, service.ErrDeletionOperatorRequired) {
			// Tokens are already refused for good, so a repeat cannot pass the
			// gate; an operator must finish the deletion. 202: under way.
			h.logger.Error("Account deletion stalled after token revocation, operator required", zap.Error(err))
			h.services.User.AuditAccountEvent(config.AuditAccountCleanupPending, domain.UserIDFromString(userID), map[string]any{"error": errCodeDeletionOperatorRequired})
			c.JSON(http.StatusAccepted, gin.H{
				"error":   errCodeDeletionOperatorRequired,
				"result":  "PENDING",
				"message": "the account's tokens have been revoked and the deletion has begun, but part of it could not be completed and only an operator can finish it; do not repeat the request",
			})
			return
		}
		if errors.Is(err, service.ErrDeletionIncomplete) {
			// The account stays on purpose so the caller can repeat the request.
			h.logger.Error("Account deletion incomplete", zap.Error(err))
			c.JSON(409, gin.H{
				"error":   errCodeDeletionIncomplete,
				"message": "part of the account data could not be removed; the account still exists, repeat the request to finish it",
			})
			return
		}
		h.logger.Error("Failed to delete user", zap.Error(err))
		if errors.Is(err, service.ErrTokenRevocationFailed) {
			// The record is kept and the revocation is idempotent, so a repeat
			// (after a fresh login: the cut-off already advanced) completes it.
			c.JSON(500, gin.H{"error": "Failed to revoke tokens"})
			return
		}
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	h.services.User.AuditAccountEvent(config.AuditAccountSucceeded, domain.UserIDFromString(userID), nil)
	c.JSON(200, gin.H{"result": "DELETED"})
}

// AccountInfo represents the account info response
type AccountInfoResponse struct {
	UUID                string                   `json:"uuid"`
	Username            *string                  `json:"username,omitempty"`
	DisplayName         *string                  `json:"displayName,omitempty"`
	Settings            AccountSettings          `json:"settings"`
	WebauthnCredentials []WebauthnCredentialInfo `json:"webauthnCredentials"`
}

type AccountSettings struct {
	OpenIDRefreshTokenMaxAgeInSeconds int64 `json:"openidRefreshTokenMaxAgeInSeconds,omitempty"`
}

type WebauthnCredentialInfo struct {
	ID           string                   `json:"id"`
	CredentialID taggedbinary.TaggedBytes `json:"credentialId"`
	Nickname     *string                  `json:"nickname,omitempty"`
	PRFCapable   bool                     `json:"prfCapable"`
	CreateTime   time.Time                `json:"createTime"`
	LastUseTime  *time.Time               `json:"lastUseTime,omitempty"`
}

// GetAccountInfo returns account information for the current user
func (h *Handlers) GetAccountInfo(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	user, err := h.services.User.GetUserWithoutPrivateData(c.Request.Context(), domain.UserIDFromString(userID))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(403, gin.H{})
			return
		}
		h.logger.Error("Failed to get user", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to get user"})
		return
	}

	// Convert webauthn credentials to response format
	credentials := make([]WebauthnCredentialInfo, 0, len(user.WebauthnCredentials))
	for _, cred := range user.WebauthnCredentials {
		credentials = append(credentials, WebauthnCredentialInfo{
			ID:           cred.ID,
			CredentialID: cred.CredentialID,
			Nickname:     cred.Nickname,
			PRFCapable:   cred.PRFCapable,
			CreateTime:   cred.CreatedAt,
			LastUseTime:  cred.LastUseTime,
		})
	}

	response := AccountInfoResponse{
		UUID:        user.UUID.String(),
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Settings: AccountSettings{
			OpenIDRefreshTokenMaxAgeInSeconds: user.OpenIDRefreshTokenMaxAge,
		},
		WebauthnCredentials: credentials,
	}

	c.JSON(200, response)
}

// UpdateSettingsRequest represents a settings update request
type UpdateSettingsRequest struct {
	OpenIDRefreshTokenMaxAgeInSeconds *int64 `json:"openidRefreshTokenMaxAgeInSeconds,omitempty"`
}

// UpdateSettings updates user settings
func (h *Handlers) UpdateSettings(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	var req UpdateSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "Invalid request"})
		return
	}

	user, err := h.services.User.UpdateSettings(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		req.OpenIDRefreshTokenMaxAgeInSeconds,
	)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(403, gin.H{})
			return
		}
		if abortIfTokenRevoked(c, err) || respondStorageUnavailable(c, err) {
			return
		}
		h.logger.Error("Failed to update user settings", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to update settings"})
		return
	}

	c.JSON(200, gin.H{
		"openidRefreshTokenMaxAgeInSeconds": user.OpenIDRefreshTokenMaxAge,
	})
}

// WebAuthn credential management

// StartAddWebAuthnCredential begins adding a new credential to an existing user
func (h *Handlers) StartAddWebAuthnCredential(c *gin.Context) {
	if h.services.WebAuthn == nil {
		c.JSON(503, gin.H{"error": msgWebAuthnUnavailable})
		return
	}

	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	tenantID, _ := h.getTenantID(c)
	resp, err := h.services.WebAuthn.BeginAddCredential(c.Request.Context(), domain.UserIDFromString(userID), tenantID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) || errors.Is(err, service.ErrTenantAccessDenied) {
			c.JSON(403, gin.H{})
			return
		}
		h.logger.Error("Failed to start adding credential", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to start registration"})
		return
	}

	c.JSON(200, resp)
}

// FinishAddWebAuthnCredential completes adding a new credential to an existing user
func (h *Handlers) FinishAddWebAuthnCredential(c *gin.Context) {
	if h.services.WebAuthn == nil {
		c.JSON(503, gin.H{"error": msgWebAuthnUnavailable})
		return
	}

	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	var req service.FinishAddCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Get If-Match header for private data
	ifMatch := c.GetHeader("X-Private-Data-If-Match")

	tenantID, _ := h.getTenantID(c)
	resp, err := h.services.WebAuthn.FinishAddCredential(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		tenantID,
		&req,
		ifMatch,
	)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		h.logger.Error("Failed to finish adding credential", zap.Error(err))
		switch {
		case respondPrivateDataOwnership(c, err):
		case respondStorageUnavailable(c, err):
		case errors.Is(err, service.ErrChallengeNotFound):
			c.JSON(404, gin.H{})
		case errors.Is(err, service.ErrChallengeExpired):
			c.JSON(404, gin.H{})
		case errors.Is(err, service.ErrEnrollmentAuthorizationRequired):
			c.JSON(401, gin.H{"error": errCodeEnrollmentAuthorizationRequired, "message": "adding a passkey needs an assertion from an existing passkey: send it as \"authorization\""})
		case errors.Is(err, service.ErrEnrollmentAuthorizationFailed):
			c.JSON(401, gin.H{"error": errCodeEnrollmentAuthorizationFailed, "message": "the authorising assertion was not accepted; start again with POST /user/session/webauthn/register-begin"})
		case errors.Is(err, service.ErrVerificationFailed):
			c.JSON(400, gin.H{"error": "Registration response could not be verified"})
		case errors.Is(err, service.ErrTenantAccessDenied):
			c.JSON(403, gin.H{})
		case errors.Is(err, service.ErrAAGUIDBlacklisted):
			c.JSON(403, gin.H{"error": "Authenticator not allowed"})
		case errors.Is(err, service.ErrPrivateDataConflict):
			// Get current ETag
			if etag, err := h.services.User.GetPrivateDataETag(c.Request.Context(), domain.UserIDFromString(userID)); err == nil {
				c.Header("X-Private-Data-ETag", etag)
			}
			c.Status(412)
			return
		case errors.Is(err, storage.ErrNotFound):
			c.JSON(403, gin.H{})
		default:
			c.JSON(500, gin.H{})
		}
		return
	}

	c.Header("X-Private-Data-ETag", resp.PrivateDataETag)
	c.JSON(200, gin.H{"credentialId": resp.CredentialID})
}

// DeleteWebAuthnCredential deletes a WebAuthn credential
func (h *Handlers) DeleteWebAuthnCredential(c *gin.Context) {
	credentialID := c.Param("id")
	if credentialID == "" {
		c.JSON(400, gin.H{"error": "Credential ID required"})
		return
	}

	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	// A request without privateData is refused (422) rather than keeping the
	// old container, which still lists the deleted passkey. An empty body is
	// read as "no privateData"; a non-empty body that does not parse is a 400,
	// never treated as empty.
	var req struct {
		PrivateData *taggedbinary.TaggedBytes `json:"privateData"`
	}
	rawBody, err := c.GetRawData()
	if err != nil {
		c.JSON(400, gin.H{"error": "Failed to read request body"})
		return
	}
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, &req); err != nil {
			c.JSON(400, gin.H{"error": "Invalid request body"})
			return
		}
	}
	var privateData []byte
	// null, absent and an empty value ({"$b64u":""}) all mean "no privateData".
	if req.PrivateData != nil && len(*req.PrivateData) > 0 {
		privateData = []byte(*req.PrivateData)
	}

	ifMatch := c.GetHeader("X-Private-Data-If-Match")

	newEtag, err := h.services.User.DeleteWebAuthnCredential(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		credentialID,
		privateData,
		ifMatch,
	)
	if err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Credential not found"})
			return
		}
		if errors.Is(err, service.ErrLastWebAuthnCredential) {
			c.JSON(409, gin.H{"error": "Cannot delete last credential"})
			return
		}
		if respondPrivateDataOwnership(c, err) || respondStorageUnavailable(c, err) {
			return
		}
		if errors.Is(err, service.ErrPrivateDataConflict) {
			c.Header("X-Private-Data-ETag", newEtag)
			c.Status(412)
			return
		}
		h.logger.Error("Failed to delete WebAuthn credential", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to delete credential"})
		return
	}

	c.Header("X-Private-Data-ETag", newEtag)
	c.Status(204)
}

// RenameWebAuthnCredential renames a WebAuthn credential
func (h *Handlers) RenameWebAuthnCredential(c *gin.Context) {
	credentialID := c.Param("id")
	if credentialID == "" {
		c.JSON(400, gin.H{"error": "Credential ID required"})
		return
	}

	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	var req struct {
		Nickname string `json:"nickname"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := h.services.User.RenameWebAuthnCredential(
		c.Request.Context(),
		domain.UserIDFromString(userID),
		credentialID,
		req.Nickname,
	); err != nil {
		if abortIfTokenRevoked(c, err) {
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Credential not found"})
			return
		}
		if respondStorageUnavailable(c, err) {
			return
		}
		h.logger.Error("Failed to rename WebAuthn credential", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to rename credential"})
		return
	}

	c.Status(204)
}

// AuthCheck handles the auth check endpoint (used by relay)
func (h *Handlers) AuthCheck(c *gin.Context) {
	c.Status(200)
}

// WebSocketKeystore handles WebSocket connections for client-side keystores
// The wallet client connects here to receive signing requests from the server
func (h *Handlers) WebSocketKeystore(c *gin.Context) {
	h.services.Keystore.HandleWebSocket(c.Writer, c.Request)
}

// KeystoreStatus checks if a user's keystore client is connected
func (h *Handlers) KeystoreStatus(c *gin.Context) {
	userID, ok := contextUserID(c)
	if !ok {
		c.JSON(401, gin.H{"error": "Unauthorized"})
		return
	}

	connected := h.services.Keystore.IsClientConnected(userID)
	c.JSON(200, gin.H{
		"connected": connected,
	})
}

// =============================================================================
// Public Tenant Config
// =============================================================================

// PublicTenantConfigResponse is the public-facing tenant configuration.
// This excludes admin-only fields and exposes only what clients need.
type PublicTenantConfigResponse struct {
	ID            string                  `json:"id"`
	Name          string                  `json:"name"`
	DisplayName   string                  `json:"display_name,omitempty"`
	RequireInvite bool                    `json:"require_invite"`
	OIDCGate      *PublicOIDCGateResponse `json:"oidc_gate,omitempty"`
}

// PublicOIDCProviderResponse is the public-facing OIDC provider config.
// Only includes fields needed by clients to initiate OIDC flows.
type PublicOIDCProviderResponse struct {
	DisplayName string `json:"display_name,omitempty"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	Scopes      string `json:"scopes,omitempty"`
}

// PublicOIDCGateResponse is the public-facing OIDC gate configuration.
type PublicOIDCGateResponse struct {
	Mode           string                      `json:"mode"`
	RegistrationOP *PublicOIDCProviderResponse `json:"registration_op,omitempty"`
	LoginOP        *PublicOIDCProviderResponse `json:"login_op,omitempty"`
}

// GetTenantConfig returns the public configuration for a tenant.
// GET /api/v1/tenants/:id/config
// This is a public endpoint that does not require authentication.
func (h *Handlers) GetTenantConfig(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Validate tenant ID format
	if err := domain.ValidateTenantID(tenantID); err != nil {
		c.JSON(400, gin.H{"error": "Invalid tenant ID"})
		return
	}

	tenant, err := h.services.Tenant.GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(404, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err), zap.String("tenant_id", string(tenantID)))
		c.JSON(500, gin.H{"error": "Failed to get tenant"})
		return
	}

	// Don't expose disabled tenants
	if !tenant.Enabled {
		c.JSON(404, gin.H{"error": "Tenant not found"})
		return
	}

	response := &PublicTenantConfigResponse{
		ID:            string(tenant.ID),
		Name:          tenant.Name,
		DisplayName:   tenant.DisplayName,
		RequireInvite: tenant.RequireInvite,
	}

	// Include OIDC gate config if enabled
	if tenant.OIDCGate.IsEnabled() {
		response.OIDCGate = publicOIDCGateToResponse(&tenant.OIDCGate)
	}

	c.JSON(200, response)
}

// publicOIDCGateToResponse converts domain OIDCGateConfig to public response
func publicOIDCGateToResponse(g *domain.OIDCGateConfig) *PublicOIDCGateResponse {
	if g == nil {
		return nil
	}
	resp := &PublicOIDCGateResponse{
		Mode: string(g.Mode),
	}
	if g.RegistrationOP != nil {
		resp.RegistrationOP = &PublicOIDCProviderResponse{
			DisplayName: g.RegistrationOP.EffectiveDisplayName(),
			Issuer:      g.RegistrationOP.Issuer,
			ClientID:    g.RegistrationOP.ClientID,
			Scopes:      g.RegistrationOP.EffectiveScopes(),
		}
	}
	if g.LoginOP != nil {
		resp.LoginOP = &PublicOIDCProviderResponse{
			DisplayName: g.LoginOP.EffectiveDisplayName(),
			Issuer:      g.LoginOP.Issuer,
			ClientID:    g.LoginOP.ClientID,
			Scopes:      g.LoginOP.EffectiveScopes(),
		}
	}
	return resp
}

// lifecycleRefusalBody is the 403 body of a SID-AUTH-06 login refusal: the
// error code and message plus a `scope` saying whether the wallet still exists.
// The AS passkey handler shares the mapping.
func lifecycleRefusalBody(err error) gin.H {
	d := service.LifecycleRefusalDetails(err)
	return gin.H{"error": d.Code, "scope": d.Scope, "message": d.Message}
}

// abortIfTokenRevoked answers 401 when a write refused the request's bearer
// token because the cut-off advanced after the middleware admitted it
// (tokengate.RefuseLoaded), and reports whether it answered.
// storage.ErrStaleWrite is the same refusal from the store's compare-and-set on
// the cut-off, not a server error.
func abortIfTokenRevoked(c *gin.Context, err error) bool {
	if !errors.Is(err, tokengate.ErrRevoked) && !errors.Is(err, storage.ErrStaleWrite) {
		return false
	}
	c.JSON(401, gin.H{"error": "Token has been revoked"})
	return true
}
