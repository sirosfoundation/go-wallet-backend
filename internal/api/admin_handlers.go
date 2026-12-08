package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-siros-set/set"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/pkg/audit"
)

// AdminHandlers contains handlers for internal admin API endpoints
type AdminHandlers struct {
	store     storage.Store
	logger    *zap.Logger
	audit     *audit.Emitter
	allowHTTP bool // when true, plain HTTP OIDC issuer URLs are permitted (test/dev environments)
	// lifecycle, when set, handles status changes so the admin path shares the
	// self-service cascade (SID-AUTH-06).
	lifecycle *service.WalletLifecycleService
}

// SetLifecycle wires the shared wallet lifecycle service.
func (h *AdminHandlers) SetLifecycle(l *service.WalletLifecycleService) { h.lifecycle = l }

// NewAdminHandlers creates a new AdminHandlers instance
func NewAdminHandlers(store storage.Store, logger *zap.Logger, auditor *audit.Emitter) *AdminHandlers {
	return &AdminHandlers{
		store:  store,
		logger: logger,
		audit:  auditor,
	}
}

// SetAllowHTTP configures whether OIDC gate provider issuer URLs may use
// plain HTTP instead of HTTPS. Defaults to false (HTTPS required). This
// mirrors the AuthZEN proxy's allowHTTP escape hatch (see
// AuthZENProxyHandler.allowHTTP) and is wired from the same
// http_client.allow_http setting so operators have one knob, not two.
func (h *AdminHandlers) SetAllowHTTP(allow bool) {
	h.allowHTTP = allow
}

// TenantRequest represents the request body for creating/updating a tenant
type TenantRequest struct {
	ID            string              `json:"id" binding:"required"`
	Name          string              `json:"name" binding:"required"`
	DisplayName   string              `json:"display_name,omitempty"`
	Enabled       *bool               `json:"enabled,omitempty"`
	RequireInvite *bool               `json:"require_invite,omitempty"`
	TrustConfig   *TrustConfigRequest `json:"trust_config,omitempty"`
	OIDCGate      *OIDCGateRequest    `json:"oidc_gate,omitempty"`
}

// TrustConfigRequest represents the trust configuration in API requests
type TrustConfigRequest struct {
	TrustTTL *int `json:"trust_ttl,omitempty"` // seconds
	// PDPURL is the per-tenant AuthZEN PDP URL; "" clears it and an omitted
	// member keeps the stored value.
	PDPURL *string `json:"pdp_url,omitempty"`
	// RegistrationPolicyMode is off, notify or enforce; "" clears the tenant
	// setting and an omitted member keeps the stored value.
	RegistrationPolicyMode *string `json:"registration_policy_mode,omitempty"`
}

// OIDCProviderConfigRequest represents an OIDC provider in API requests
type OIDCProviderConfigRequest struct {
	DisplayName string `json:"display_name,omitempty"`
	Issuer      string `json:"issuer" binding:"required"`
	ClientID    string `json:"client_id" binding:"required"`
	JWKSURI     string `json:"jwks_uri,omitempty"`
	Audience    string `json:"audience,omitempty"`
	Scopes      string `json:"scopes,omitempty"`
}

// OIDCGateRequest represents the OIDC gate configuration in API requests
type OIDCGateRequest struct {
	Mode            string                     `json:"mode"` // none, registration, login, both
	RegistrationOP  *OIDCProviderConfigRequest `json:"registration_op,omitempty"`
	LoginOP         *OIDCProviderConfigRequest `json:"login_op,omitempty"`
	RequiredClaims  map[string]interface{}     `json:"required_claims,omitempty"`
	BindIdentity    *bool                      `json:"bind_identity,omitempty"`
	TrustAdminClaim *bool                      `json:"trust_admin_claim,omitempty"`
}

// TenantResponse represents a tenant in API responses
type TenantResponse struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	DisplayName   string               `json:"display_name,omitempty"`
	Enabled       bool                 `json:"enabled"`
	RequireInvite bool                 `json:"require_invite"`
	CreatedAt     time.Time            `json:"created_at"`
	UpdatedAt     time.Time            `json:"updated_at"`
	TrustConfig   *TrustConfigResponse `json:"trust_config,omitempty"`
	OIDCGate      *OIDCGateResponse    `json:"oidc_gate,omitempty"`
}

// TrustConfigResponse represents the trust configuration in API responses
type TrustConfigResponse struct {
	TrustTTL int    `json:"trust_ttl"`         // seconds
	PDPURL   string `json:"pdp_url,omitempty"` // per-tenant AuthZEN PDP URL
	// RegistrationPolicyMode is the stored tenant setting (off, notify, enforce).
	RegistrationPolicyMode string `json:"registration_policy_mode,omitempty"`
}

// OIDCProviderConfigResponse represents an OIDC provider in API responses
type OIDCProviderConfigResponse struct {
	DisplayName string `json:"display_name,omitempty"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	JWKSURI     string `json:"jwks_uri,omitempty"`
	Audience    string `json:"audience,omitempty"`
	Scopes      string `json:"scopes,omitempty"`
}

// OIDCGateResponse represents the OIDC gate configuration in API responses
type OIDCGateResponse struct {
	Mode            string                      `json:"mode"`
	RegistrationOP  *OIDCProviderConfigResponse `json:"registration_op,omitempty"`
	LoginOP         *OIDCProviderConfigResponse `json:"login_op,omitempty"`
	RequiredClaims  map[string]interface{}      `json:"required_claims,omitempty"`
	BindIdentity    bool                        `json:"bind_identity"`
	TrustAdminClaim bool                        `json:"trust_admin_claim"`
}

func tenantToResponse(t *domain.Tenant) *TenantResponse {
	resp := &TenantResponse{
		ID:            string(t.ID),
		Name:          t.Name,
		DisplayName:   t.DisplayName,
		Enabled:       t.Enabled,
		RequireInvite: t.RequireInvite,
		CreatedAt:     t.CreatedAt,
		UpdatedAt:     t.UpdatedAt,
	}
	// Include trust config if any non-default values are set
	if t.TrustConfig.TrustTTL != 0 || t.TrustConfig.PDPURL != "" || t.TrustConfig.RegistrationPolicyMode != "" {
		resp.TrustConfig = &TrustConfigResponse{
			TrustTTL:               t.TrustConfig.TrustTTL,
			PDPURL:                 t.TrustConfig.PDPURL,
			RegistrationPolicyMode: string(t.TrustConfig.RegistrationPolicyMode),
		}
	}
	// Include OIDC gate config if enabled
	if t.OIDCGate.IsEnabled() {
		resp.OIDCGate = oidcGateToResponse(&t.OIDCGate)
	}
	return resp
}

// oidcGateToResponse converts domain OIDCGateConfig to API response
func oidcGateToResponse(g *domain.OIDCGateConfig) *OIDCGateResponse {
	if g == nil {
		return nil
	}
	resp := &OIDCGateResponse{
		Mode:            string(g.Mode),
		RequiredClaims:  g.RequiredClaims,
		BindIdentity:    g.BindIdentity,
		TrustAdminClaim: g.TrustAdminClaim,
	}
	if g.RegistrationOP != nil {
		resp.RegistrationOP = &OIDCProviderConfigResponse{
			DisplayName: g.RegistrationOP.DisplayName,
			Issuer:      g.RegistrationOP.Issuer,
			ClientID:    g.RegistrationOP.ClientID,
			JWKSURI:     g.RegistrationOP.JWKSURI,
			Audience:    g.RegistrationOP.Audience,
			Scopes:      g.RegistrationOP.Scopes,
		}
	}
	if g.LoginOP != nil {
		resp.LoginOP = &OIDCProviderConfigResponse{
			DisplayName: g.LoginOP.DisplayName,
			Issuer:      g.LoginOP.Issuer,
			ClientID:    g.LoginOP.ClientID,
			JWKSURI:     g.LoginOP.JWKSURI,
			Audience:    g.LoginOP.Audience,
			Scopes:      g.LoginOP.Scopes,
		}
	}
	return resp
}

// applyOIDCGateRequest applies API request to domain OIDCGateConfig.
// allowHTTP permits plain-HTTP issuer URLs (test/dev environments only);
// pass h.allowHTTP from the calling handler.
// Returns an error if the mode is invalid.
func applyOIDCGateRequest(req *OIDCGateRequest, gate *domain.OIDCGateConfig, allowHTTP bool) error {
	if req == nil || gate == nil {
		return nil
	}

	// Apply mode (validate against supported values)
	if req.Mode != "" {
		switch req.Mode {
		case "none", "registration", "login", "both":
			gate.Mode = domain.OIDCGateMode(req.Mode)
		default:
			return fmt.Errorf("invalid oidc_gate mode: %q (must be one of: none, registration, login, both)", req.Mode)
		}
	}

	// Apply registration OP
	if req.RegistrationOP != nil {
		gate.RegistrationOP = &domain.OIDCProviderConfig{
			DisplayName: req.RegistrationOP.DisplayName,
			Issuer:      req.RegistrationOP.Issuer,
			ClientID:    req.RegistrationOP.ClientID,
			JWKSURI:     req.RegistrationOP.JWKSURI,
			Audience:    req.RegistrationOP.Audience,
			Scopes:      req.RegistrationOP.Scopes,
		}
	}

	// Apply login OP (separate from registration if provided)
	if req.LoginOP != nil {
		gate.LoginOP = &domain.OIDCProviderConfig{
			DisplayName: req.LoginOP.DisplayName,
			Issuer:      req.LoginOP.Issuer,
			ClientID:    req.LoginOP.ClientID,
			JWKSURI:     req.LoginOP.JWKSURI,
			Audience:    req.LoginOP.Audience,
			Scopes:      req.LoginOP.Scopes,
		}
	}

	// Validate every *effective* provider left on the gate after applying
	// this request - not just ones the request itself supplied. Without
	// this, a request that resupplies only RegistrationOP (or neither)
	// would leave an already-stored LoginOP unvalidated, so a later update
	// that only changes e.g. `mode` or `trust_admin_claim` could never be
	// used to catch/reject a pre-existing http:// issuer that predates this
	// check. See go-wallet-backend#373.
	if gate.RegistrationOP != nil {
		if err := validateOIDCIssuerScheme(gate.RegistrationOP.Issuer, allowHTTP); err != nil {
			return fmt.Errorf("registration_op: %w", err)
		}
	}
	if gate.LoginOP != nil {
		if err := validateOIDCIssuerScheme(gate.LoginOP.Issuer, allowHTTP); err != nil {
			return fmt.Errorf("login_op: %w", err)
		}
	}

	// Apply required claims
	if req.RequiredClaims != nil {
		gate.RequiredClaims = req.RequiredClaims
	}

	// Apply bind identity with validation
	if req.BindIdentity != nil {
		gate.BindIdentity = *req.BindIdentity
	}

	// Apply trust_admin_claim: explicit per-tenant opt-in required before the
	// AS will mint elevated (admin+delegation) session permissions from the
	// LoginOP's ID token claims. See applyAdminClaimTAC in internal/as/oidc.go
	// and go-wallet-backend#376.
	if req.TrustAdminClaim != nil {
		gate.TrustAdminClaim = *req.TrustAdminClaim
	}

	// SECURITY: Validate bind_identity configuration
	// bind_identity=true requires a registration gate (registration or both mode)
	// because identity binding only happens during FinishRegistration
	if gate.BindIdentity && gate.Mode == domain.OIDCGateModeLogin {
		return fmt.Errorf("bind_identity cannot be enabled with mode 'login': identity binding requires registration gate")
	}

	return nil
}

// applyTrustConfigRequest copies a trust config request onto the tenant's
// trust config. A nil request changes nothing.
func applyTrustConfigRequest(req *TrustConfigRequest, tc *domain.TrustConfig) error {
	if req == nil {
		return nil
	}
	if req.RegistrationPolicyMode != nil {
		mode, err := domain.ParseRegistrationPolicyMode(*req.RegistrationPolicyMode)
		if err != nil {
			return err
		}
		tc.RegistrationPolicyMode = mode
	}
	if req.TrustTTL != nil {
		tc.TrustTTL = *req.TrustTTL
	}
	if req.PDPURL != nil {
		tc.PDPURL = *req.PDPURL
	}
	return nil
}

// validateOIDCIssuerScheme requires HTTPS OIDC issuer URLs (go-wallet-backend#373 /
// M-1): the issuer is used to construct the discovery, authorization, and
// token endpoints that the AS's OIDC login flow trusts, so a plaintext
// issuer is trivially interceptable/spoofable by an on-path attacker. Plain
// HTTP is permitted only when allowHTTP is set, mirroring the escape hatch
// AuthZENProxyHandler already uses for jwks_uri/logo URLs (test/dev
// environments, wired from the same http_client.allow_http setting).
func validateOIDCIssuerScheme(issuer string, allowHTTP bool) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("issuer must be a valid absolute URL: %q", issuer)
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		if allowHTTP {
			return fmt.Errorf("issuer must be a valid HTTPS or HTTP URL (allow_http is enabled): %q", issuer)
		}
		return fmt.Errorf("issuer must use https:// (got %q)", issuer)
	}
	return nil
}

// ListTenants returns all tenants
// GET /admin/tenants
func (h *AdminHandlers) ListTenants(c *gin.Context) {
	tenants, err := h.store.Tenants().GetAll(c.Request.Context())
	if err != nil {
		h.logger.Error("Failed to list tenants", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list tenants"})
		return
	}

	response := make([]*TenantResponse, len(tenants))
	for i, t := range tenants {
		response[i] = tenantToResponse(t)
	}

	c.JSON(http.StatusOK, gin.H{"tenants": response})
}

// GetTenant returns a specific tenant
// GET /admin/tenants/:id
func (h *AdminHandlers) GetTenant(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	tenant, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err), zap.String("tenant_id", string(tenantID)))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	c.JSON(http.StatusOK, tenantToResponse(tenant))
}

// CreateTenant creates a new tenant
// POST /admin/tenants
func (h *AdminHandlers) CreateTenant(c *gin.Context) {
	var req TenantRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID := domain.TenantID(req.ID)
	if err := domain.ValidateTenantID(tenantID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Check if tenant already exists
	existing, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err == nil && existing != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Tenant already exists"})
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	// Default DisplayName to Name if not provided
	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.Name
	}

	requireInvite := false
	if req.RequireInvite != nil {
		requireInvite = *req.RequireInvite
	}

	tenant := &domain.Tenant{
		ID:            tenantID,
		Name:          req.Name,
		DisplayName:   displayName,
		Enabled:       enabled,
		RequireInvite: requireInvite,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}

	// Apply trust config if provided
	if err := applyTrustConfigRequest(req.TrustConfig, &tenant.TrustConfig); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Apply OIDC gate config if provided
	if req.OIDCGate != nil {
		if err := applyOIDCGateRequest(req.OIDCGate, &tenant.OIDCGate, h.allowHTTP); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	if err := h.store.Tenants().Create(c.Request.Context(), tenant); err != nil {
		h.logger.Error("Failed to create tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create tenant"})
		return
	}

	h.logger.Info("Tenant created", zap.String("tenant_id", string(tenantID)))
	h.emitAudit(set.EventTenantCreated, string(tenantID), map[string]any{"name": req.Name})
	c.JSON(http.StatusCreated, tenantToResponse(tenant))
}

// UpdateTenant updates an existing tenant
// PUT /admin/tenants/:id
func (h *AdminHandlers) UpdateTenant(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	var req TenantRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get existing tenant
	tenant, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	// Update a copy, so a request refused below leaves the stored tenant as it is.
	tenant = tenant.Clone()
	tenant.Name = req.Name
	tenant.DisplayName = req.DisplayName
	if req.Enabled != nil {
		tenant.Enabled = *req.Enabled
	}
	if req.RequireInvite != nil {
		tenant.RequireInvite = *req.RequireInvite
	}
	// Update trust config if provided
	if err := applyTrustConfigRequest(req.TrustConfig, &tenant.TrustConfig); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Update OIDC gate config if provided
	if req.OIDCGate != nil {
		if err := applyOIDCGateRequest(req.OIDCGate, &tenant.OIDCGate, h.allowHTTP); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	tenant.UpdatedAt = time.Now()

	if err := h.store.Tenants().Update(c.Request.Context(), tenant); err != nil {
		h.logger.Error("Failed to update tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update tenant"})
		return
	}

	h.logger.Info("Tenant updated", zap.String("tenant_id", string(tenantID)))
	h.emitAudit(set.EventTenantUpdated, string(tenantID), nil)
	c.JSON(http.StatusOK, tenantToResponse(tenant))
}

// DeleteTenant deletes a tenant
// DELETE /admin/tenants/:id
func (h *AdminHandlers) DeleteTenant(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Prevent deleting the default tenant
	if tenantID == domain.DefaultTenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot delete the default tenant"})
		return
	}

	// Check if tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	if err := h.store.Tenants().Delete(c.Request.Context(), tenantID); err != nil {
		h.logger.Error("Failed to delete tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete tenant"})
		return
	}

	h.logger.Info("Tenant deleted", zap.String("tenant_id", string(tenantID)))
	h.emitAudit(set.EventTenantDeleted, string(tenantID), nil)
	c.JSON(http.StatusOK, gin.H{"message": "Tenant deleted"})
}

// AddUserToTenant adds a user to a tenant
// POST /admin/tenants/:id/users
func (h *AdminHandlers) AddUserToTenant(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	var req struct {
		UserID string `json:"user_id" binding:"required"`
		Role   string `json:"role,omitempty"` // user, admin
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	userID := domain.UserIDFromString(req.UserID)
	role := req.Role
	if role == "" {
		role = domain.TenantRoleUser
	}

	membership := &domain.UserTenantMembership{
		UserID:    userID,
		TenantID:  tenantID,
		Role:      role,
		CreatedAt: time.Now(),
	}

	if err := h.store.UserTenants().AddMembership(c.Request.Context(), membership); err != nil {
		h.logger.Error("Failed to add user to tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add user to tenant"})
		return
	}

	h.logger.Info("User added to tenant",
		zap.String("tenant_id", string(tenantID)),
		zap.String("user_id", req.UserID),
		zap.String("role", role),
	)
	h.emitAudit(set.EventUserAdded, req.UserID, map[string]any{"tenant_id": string(tenantID), "role": role})
	c.JSON(http.StatusOK, gin.H{"message": "User added to tenant"})
}

// RemoveUserFromTenant removes a user from a tenant
// DELETE /admin/tenants/:id/users/:user_id
func (h *AdminHandlers) RemoveUserFromTenant(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	userID := domain.UserIDFromString(c.Param("user_id"))

	if err := h.store.UserTenants().RemoveMembership(c.Request.Context(), userID, tenantID); err != nil {
		h.logger.Error("Failed to remove user from tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to remove user from tenant"})
		return
	}

	h.logger.Info("User removed from tenant",
		zap.String("tenant_id", string(tenantID)),
		zap.String("user_id", userID.String()),
	)
	h.emitAudit(set.EventUserRemoved, userID.String(), map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusOK, gin.H{"message": "User removed from tenant"})
}

// GetTenantUsers returns all users in a tenant
// GET /admin/tenants/:id/users
func (h *AdminHandlers) GetTenantUsers(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	userIDs, err := h.store.UserTenants().GetTenantUsers(c.Request.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to get tenant users", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant users"})
		return
	}

	// Convert to strings
	users := make([]string, len(userIDs))
	for i, id := range userIDs {
		users[i] = id.String()
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

// AdminStatus returns the admin server status
// GET /admin/status
func (h *AdminHandlers) AdminStatus(c *gin.Context) {
	c.JSON(http.StatusOK, StatusResponse{
		Status:       "ok",
		Service:      "wallet-backend-admin",
		APIVersion:   CurrentAPIVersion,
		Capabilities: APICapabilities[CurrentAPIVersion],
	})
}

// IssuerRequest represents the request body for creating/updating an issuer
type IssuerRequest struct {
	CredentialIssuerIdentifier string  `json:"credential_issuer_identifier" binding:"required"`
	ClientID                   string  `json:"client_id,omitempty"`
	ClientJWK                  *string `json:"client_jwk,omitempty"`
	Visible                    *bool   `json:"visible,omitempty"`
}

// IssuerResponse represents an issuer in API responses
type IssuerResponse struct {
	ID                         int64   `json:"id"`
	TenantID                   string  `json:"tenant_id"`
	CredentialIssuerIdentifier string  `json:"credential_issuer_identifier"`
	ClientID                   string  `json:"client_id,omitempty"`
	HasClientJWK               bool    `json:"has_client_jwk"`
	Visible                    bool    `json:"visible"`
	TrustStatus                string  `json:"trust_status,omitempty"`
	TrustFramework             string  `json:"trust_framework,omitempty"`
	TrustEvaluatedAt           *string `json:"trust_evaluated_at,omitempty"`
}

func issuerToResponse(i *domain.CredentialIssuer) *IssuerResponse {
	resp := &IssuerResponse{
		ID:                         i.ID,
		TenantID:                   string(i.TenantID),
		CredentialIssuerIdentifier: i.CredentialIssuerIdentifier,
		ClientID:                   i.ClientID,
		HasClientJWK:               i.ClientJWK != "",
		Visible:                    i.Visible,
		TrustStatus:                string(i.TrustStatus),
		TrustFramework:             i.TrustFramework,
	}
	if i.TrustEvaluatedAt != nil {
		t := i.TrustEvaluatedAt.Format(time.RFC3339)
		resp.TrustEvaluatedAt = &t
	}
	return resp
}

// ListIssuers returns all issuers for a tenant
// GET /admin/tenants/:id/issuers
func (h *AdminHandlers) ListIssuers(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	issuers, err := h.store.Issuers().GetAll(c.Request.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to list issuers", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list issuers"})
		return
	}

	response := make([]*IssuerResponse, len(issuers))
	for i, issuer := range issuers {
		response[i] = issuerToResponse(issuer)
	}

	c.JSON(http.StatusOK, gin.H{"issuers": response})
}

// GetIssuer returns a specific issuer
// GET /admin/tenants/:id/issuers/:issuer_id
func (h *AdminHandlers) GetIssuer(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	issuerIDStr := c.Param("issuer_id")

	var issuerID int64
	if _, err := fmt.Sscanf(issuerIDStr, "%d", &issuerID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid issuer ID"})
		return
	}

	issuer, err := h.store.Issuers().GetByID(c.Request.Context(), tenantID, issuerID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Issuer not found"})
			return
		}
		h.logger.Error("Failed to get issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get issuer"})
		return
	}

	c.JSON(http.StatusOK, issuerToResponse(issuer))
}

// CreateIssuer creates a new issuer for a tenant
// POST /admin/tenants/:id/issuers
func (h *AdminHandlers) CreateIssuer(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	var req IssuerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Check if issuer with same identifier already exists in tenant
	existing, err := h.store.Issuers().GetByIdentifier(c.Request.Context(), tenantID, req.CredentialIssuerIdentifier)
	if err == nil && existing != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Issuer with this identifier already exists in tenant"})
		return
	}

	visible := true
	if req.Visible != nil {
		visible = *req.Visible
	}

	issuer := &domain.CredentialIssuer{
		TenantID:                   tenantID,
		CredentialIssuerIdentifier: req.CredentialIssuerIdentifier,
		ClientID:                   req.ClientID,
		Visible:                    visible,
	}
	if req.ClientJWK != nil {
		issuer.ClientJWK = *req.ClientJWK
	}

	if err := h.store.Issuers().Create(c.Request.Context(), issuer); err != nil {
		h.logger.Error("Failed to create issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create issuer"})
		return
	}

	h.logger.Info("Issuer created",
		zap.String("tenant_id", string(tenantID)),
		zap.String("identifier", req.CredentialIssuerIdentifier))
	h.emitAudit(set.EventIssuerCreated, req.CredentialIssuerIdentifier, map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusCreated, issuerToResponse(issuer))
}

// UpdateIssuer updates an existing issuer
// PUT /admin/tenants/:id/issuers/:issuer_id
func (h *AdminHandlers) UpdateIssuer(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	issuerIDStr := c.Param("issuer_id")

	var issuerID int64
	if _, err := fmt.Sscanf(issuerIDStr, "%d", &issuerID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid issuer ID"})
		return
	}

	// Get existing issuer
	issuer, err := h.store.Issuers().GetByID(c.Request.Context(), tenantID, issuerID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Issuer not found"})
			return
		}
		h.logger.Error("Failed to get issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get issuer"})
		return
	}

	var req IssuerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update fields
	issuer.CredentialIssuerIdentifier = req.CredentialIssuerIdentifier
	issuer.ClientID = req.ClientID
	if req.ClientJWK != nil {
		issuer.ClientJWK = *req.ClientJWK
	}
	if req.Visible != nil {
		issuer.Visible = *req.Visible
	}

	if err := h.store.Issuers().Update(c.Request.Context(), issuer); err != nil {
		h.logger.Error("Failed to update issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update issuer"})
		return
	}

	h.logger.Info("Issuer updated",
		zap.String("tenant_id", string(tenantID)),
		zap.Int64("issuer_id", issuerID))
	h.emitAudit(set.EventIssuerUpdated, fmt.Sprintf("%d", issuerID), map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusOK, issuerToResponse(issuer))
}

// DeleteIssuer deletes an issuer
// DELETE /admin/tenants/:id/issuers/:issuer_id
func (h *AdminHandlers) DeleteIssuer(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	issuerIDStr := c.Param("issuer_id")

	var issuerID int64
	if _, err := fmt.Sscanf(issuerIDStr, "%d", &issuerID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid issuer ID"})
		return
	}

	// Check if issuer exists
	_, err := h.store.Issuers().GetByID(c.Request.Context(), tenantID, issuerID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Issuer not found"})
			return
		}
		h.logger.Error("Failed to get issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get issuer"})
		return
	}

	if err := h.store.Issuers().Delete(c.Request.Context(), tenantID, issuerID); err != nil {
		h.logger.Error("Failed to delete issuer", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete issuer"})
		return
	}

	h.logger.Info("Issuer deleted",
		zap.String("tenant_id", string(tenantID)),
		zap.Int64("issuer_id", issuerID))
	h.emitAudit(set.EventIssuerDeleted, fmt.Sprintf("%d", issuerID), map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusOK, gin.H{"message": "Issuer deleted"})
}

// VerifierRequest represents the request body for creating/updating a verifier
type VerifierRequest struct {
	Name           string `json:"name" binding:"required"`
	URL            string `json:"url" binding:"required"`
	ClientID       string `json:"client_id,omitempty"`
	ClientIDScheme string `json:"client_id_scheme,omitempty"`
}

// VerifierResponse represents a verifier in API responses
type VerifierResponse struct {
	ID             int64  `json:"id"`
	TenantID       string `json:"tenant_id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	ClientID       string `json:"client_id,omitempty"`
	ClientIDScheme string `json:"client_id_scheme,omitempty"`
	TrustStatus    string `json:"trust_status,omitempty"`
	TrustFramework string `json:"trust_framework,omitempty"`
}

func verifierToResponse(v *domain.Verifier) *VerifierResponse {
	return &VerifierResponse{
		ID:             v.ID,
		TenantID:       string(v.TenantID),
		Name:           v.Name,
		URL:            v.URL,
		ClientID:       v.ClientID,
		ClientIDScheme: v.ClientIDScheme,
		TrustStatus:    string(v.TrustStatus),
		TrustFramework: v.TrustFramework,
	}
}

// ListVerifiers returns all verifiers for a tenant
// GET /admin/tenants/:id/verifiers
func (h *AdminHandlers) ListVerifiers(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	verifiers, err := h.store.Verifiers().GetAll(c.Request.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to list verifiers", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list verifiers"})
		return
	}

	response := make([]*VerifierResponse, len(verifiers))
	for i, verifier := range verifiers {
		response[i] = verifierToResponse(verifier)
	}

	c.JSON(http.StatusOK, gin.H{"verifiers": response})
}

// GetVerifier returns a specific verifier
// GET /admin/tenants/:id/verifiers/:verifier_id
func (h *AdminHandlers) GetVerifier(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	verifierIDStr := c.Param("verifier_id")

	var verifierID int64
	if _, err := fmt.Sscanf(verifierIDStr, "%d", &verifierID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid verifier ID"})
		return
	}

	verifier, err := h.store.Verifiers().GetByID(c.Request.Context(), tenantID, verifierID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Verifier not found"})
			return
		}
		h.logger.Error("Failed to get verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get verifier"})
		return
	}

	c.JSON(http.StatusOK, verifierToResponse(verifier))
}

// CreateVerifier creates a new verifier for a tenant
// POST /admin/tenants/:id/verifiers
func (h *AdminHandlers) CreateVerifier(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))

	// Verify tenant exists
	_, err := h.store.Tenants().GetByID(c.Request.Context(), tenantID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		h.logger.Error("Failed to get tenant", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
		return
	}

	var req VerifierRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate client_id_scheme if provided
	if err := domain.ValidateVerifierClientID(req.ClientID, req.ClientIDScheme); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	verifier := &domain.Verifier{
		TenantID:       tenantID,
		Name:           req.Name,
		URL:            req.URL,
		ClientID:       req.ClientID,
		ClientIDScheme: req.ClientIDScheme,
	}

	if err := h.store.Verifiers().Create(c.Request.Context(), verifier); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			c.JSON(http.StatusConflict, gin.H{"error": "Verifier with this URL already exists in tenant"})
			return
		}
		h.logger.Error("Failed to create verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create verifier"})
		return
	}

	h.logger.Info("Verifier created",
		zap.String("tenant_id", string(tenantID)),
		zap.String("name", req.Name))
	h.emitAudit(set.EventVerifierCreated, verifier.URL, map[string]any{"tenant_id": string(tenantID), "verifier_id": verifier.ID, "name": verifier.Name})
	c.JSON(http.StatusCreated, verifierToResponse(verifier))
}

// UpdateVerifier updates an existing verifier
// PUT /admin/tenants/:id/verifiers/:verifier_id
func (h *AdminHandlers) UpdateVerifier(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	verifierIDStr := c.Param("verifier_id")

	var verifierID int64
	if _, err := fmt.Sscanf(verifierIDStr, "%d", &verifierID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid verifier ID"})
		return
	}

	// Get existing verifier
	verifier, err := h.store.Verifiers().GetByID(c.Request.Context(), tenantID, verifierID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Verifier not found"})
			return
		}
		h.logger.Error("Failed to get verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get verifier"})
		return
	}

	var req VerifierRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate client_id_scheme if provided (considering preserved values)
	effectiveClientID := req.ClientID
	effectiveScheme := req.ClientIDScheme
	if effectiveClientID == "" {
		effectiveClientID = verifier.ClientID
	}
	if effectiveScheme == "" {
		effectiveScheme = verifier.ClientIDScheme
	}
	if err := domain.ValidateVerifierClientID(effectiveClientID, effectiveScheme); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update fields - preserve existing client_id/client_id_scheme if not provided
	verifier.Name = req.Name
	verifier.URL = req.URL
	if req.ClientID != "" {
		verifier.ClientID = req.ClientID
	}
	if req.ClientIDScheme != "" {
		verifier.ClientIDScheme = req.ClientIDScheme
	}

	if err := h.store.Verifiers().Update(c.Request.Context(), verifier); err != nil {
		h.logger.Error("Failed to update verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update verifier"})
		return
	}

	h.logger.Info("Verifier updated",
		zap.String("tenant_id", string(tenantID)),
		zap.Int64("verifier_id", verifierID))
	h.emitAudit(set.EventVerifierUpdated, fmt.Sprintf("%d", verifierID), map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusOK, verifierToResponse(verifier))
}

// DeleteVerifier deletes a verifier
// DELETE /admin/tenants/:id/verifiers/:verifier_id
func (h *AdminHandlers) DeleteVerifier(c *gin.Context) {
	tenantID := domain.TenantID(c.Param("id"))
	verifierIDStr := c.Param("verifier_id")

	var verifierID int64
	if _, err := fmt.Sscanf(verifierIDStr, "%d", &verifierID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid verifier ID"})
		return
	}

	// Check if verifier exists
	_, err := h.store.Verifiers().GetByID(c.Request.Context(), tenantID, verifierID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Verifier not found"})
			return
		}
		h.logger.Error("Failed to get verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get verifier"})
		return
	}

	if err := h.store.Verifiers().Delete(c.Request.Context(), tenantID, verifierID); err != nil {
		h.logger.Error("Failed to delete verifier", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete verifier"})
		return
	}

	h.logger.Info("Verifier deleted",
		zap.String("tenant_id", string(tenantID)),
		zap.Int64("verifier_id", verifierID))
	h.emitAudit(set.EventVerifierDeleted, fmt.Sprintf("%d", verifierID), map[string]any{"tenant_id": string(tenantID)})
	c.JSON(http.StatusOK, gin.H{"message": "Verifier deleted"})
}

// RegisterRoutes registers all admin routes on the given router group.
// This is the single source of truth for admin route definitions.
func (h *AdminHandlers) RegisterRoutes(adminGroup *gin.RouterGroup) {
	tenants := adminGroup.Group("/tenants")
	{
		tenants.GET("", h.ListTenants)
		tenants.POST("", h.CreateTenant)
		tenants.GET("/:id", h.GetTenant)
		tenants.PUT("/:id", h.UpdateTenant)
		tenants.DELETE("/:id", h.DeleteTenant)

		// User management
		tenants.GET("/:id/users", h.GetTenantUsers)
		tenants.POST("/:id/users", h.AddUserToTenant)
		tenants.DELETE("/:id/users/:user_id", h.RemoveUserFromTenant)

		// Issuer management
		tenants.GET("/:id/issuers", h.ListIssuers)
		tenants.POST("/:id/issuers", h.CreateIssuer)
		tenants.GET("/:id/issuers/:issuer_id", h.GetIssuer)
		tenants.PUT("/:id/issuers/:issuer_id", h.UpdateIssuer)
		tenants.DELETE("/:id/issuers/:issuer_id", h.DeleteIssuer)

		// Verifier management
		tenants.GET("/:id/verifiers", h.ListVerifiers)
		tenants.POST("/:id/verifiers", h.CreateVerifier)
		tenants.GET("/:id/verifiers/:verifier_id", h.GetVerifier)
		tenants.PUT("/:id/verifiers/:verifier_id", h.UpdateVerifier)
		tenants.DELETE("/:id/verifiers/:verifier_id", h.DeleteVerifier)

		// Invite management
		tenants.GET("/:id/invites", h.ListInvites)
		tenants.POST("/:id/invites", h.CreateInvite)
		tenants.GET("/:id/invites/:invite_id", h.GetInvite)
		tenants.PUT("/:id/invites/:invite_id", h.UpdateInvite)
		tenants.DELETE("/:id/invites/:invite_id", h.DeleteInvite)

		// Wallet instance management
		tenants.GET("/:id/instances", h.ListWalletInstances)
		tenants.GET("/:id/instances/:instance_id", h.GetWalletInstance)
		tenants.PUT("/:id/instances/:instance_id/status", h.UpdateWalletInstanceStatus)
		tenants.DELETE("/:id/instances/:instance_id", h.DeleteWalletInstance)
		tenants.GET("/:id/users/:user_id/instances", h.ListWalletInstancesByUser)
		tenants.POST("/:id/users/:user_id/instances/revoke-all", h.RevokeAllWalletInstancesForUser)

		// User detail
		tenants.GET("/:id/users/:user_id/detail", h.GetUserDetail)

		// Tenant statistics
		tenants.GET("/:id/stats", h.GetTenantStats)
	}
}

// emitAudit is a nil-safe helper for emitting SET audit events.
func (h *AdminHandlers) emitAudit(event set.EventURI, subject string, data map[string]any) {
	if h.audit != nil {
		h.audit.EmitWithSubject(event, subject, data)
	}
}
