package domain

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TenantID represents a unique tenant identifier (URL-safe slug)
type TenantID string

// DefaultTenantID is the default tenant for backward compatibility
const DefaultTenantID TenantID = "default"

// tenantIDRegex validates that tenant IDs contain only URL-safe characters
// Allowed: lowercase letters, numbers, hyphens, underscores (no colons to avoid conflicts with user handle encoding)
var tenantIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// ValidateTenantID checks if a tenant ID is valid (URL-safe slug without colons)
func ValidateTenantID(id TenantID) error {
	s := string(id)
	if len(s) == 0 {
		return fmt.Errorf("tenant ID cannot be empty")
	}
	if len(s) > 63 {
		return fmt.Errorf("tenant ID cannot exceed 63 characters")
	}
	if !tenantIDRegex.MatchString(s) {
		return fmt.Errorf("tenant ID must contain only lowercase letters, numbers, hyphens, and underscores, and must start with a letter or number")
	}
	return nil
}

// String returns the string representation
func (t TenantID) String() string {
	return string(t)
}

// TrustConfig holds trust evaluation configuration for a tenant
type TrustConfig struct {
	// PDPURL is the AuthZEN PDP URL for the /v1/evaluate proxy endpoint.
	// If empty, uses the global authzen_proxy.pdp_url configuration.
	// This allows different tenants to use different trust services.
	PDPURL string `json:"pdp_url,omitempty" bson:"pdp_url" gorm:"column:pdp_url"`

	// TrustTTL is how long trust evaluations remain valid (in seconds).
	// Default: 86400 (24 hours)
	TrustTTL int `json:"trust_ttl,omitempty" bson:"trust_ttl" gorm:"column:trust_ttl;default:86400"`

	// RegistrationPolicyMode is the tenant's policy for verifier requests
	// that go beyond the verifier's registration certificate (WRPRC), or
	// that come without one. The engine applies the stricter of this value
	// and its deployment setting. Empty leaves the deployment setting alone.
	RegistrationPolicyMode RegistrationPolicyMode `json:"registration_policy_mode,omitempty" bson:"registration_policy_mode,omitempty" gorm:"column:registration_policy_mode"`
}

// RegistrationPolicyMode selects what the wallet engine does when a verifier
// requests more than its registration certificate covers, or presents none.
type RegistrationPolicyMode string

const (
	// RegistrationPolicyOff performs no registration check.
	RegistrationPolicyOff RegistrationPolicyMode = "off"
	// RegistrationPolicyNotify reports findings to the user and proceeds.
	RegistrationPolicyNotify RegistrationPolicyMode = "notify"
	// RegistrationPolicyEnforce refuses the request before asking the user.
	RegistrationPolicyEnforce RegistrationPolicyMode = "enforce"
)

// ParseRegistrationPolicyMode returns the mode named by s. It accepts the
// empty string (no tenant setting), "off", "notify" and "enforce".
func ParseRegistrationPolicyMode(s string) (RegistrationPolicyMode, error) {
	switch m := RegistrationPolicyMode(s); m {
	case "", RegistrationPolicyOff, RegistrationPolicyNotify, RegistrationPolicyEnforce:
		return m, nil
	default:
		return "", fmt.Errorf("registration_policy_mode must be one of off, notify, enforce; got %q", s)
	}
}

// Effective returns the mode to act on: the stored value when it is a known
// mode or empty, and "notify" for any other stored value.
func (m RegistrationPolicyMode) Effective() RegistrationPolicyMode {
	switch m {
	case "", RegistrationPolicyOff, RegistrationPolicyNotify, RegistrationPolicyEnforce:
		return m
	default:
		return RegistrationPolicyNotify
	}
}

// OIDCGateMode defines which endpoints require OIDC pre-authentication
type OIDCGateMode string

const (
	// OIDCGateModeNone disables OIDC gating (default behavior)
	OIDCGateModeNone OIDCGateMode = "none"
	// OIDCGateModeRegistration requires OIDC auth for registration only
	OIDCGateModeRegistration OIDCGateMode = "registration"
	// OIDCGateModeLogin requires OIDC auth for login only
	OIDCGateModeLogin OIDCGateMode = "login"
	// OIDCGateModeBoth requires OIDC auth for both registration and login
	OIDCGateModeBoth OIDCGateMode = "both"
)

// OIDCProviderConfig defines an OIDC provider for token validation
type OIDCProviderConfig struct {
	// DisplayName is a user-friendly name for the IdP (e.g., "Corporate SSO", "University Login")
	DisplayName string `json:"display_name,omitempty" bson:"display_name,omitempty" gorm:"column:display_name"`

	// Issuer URL (used for token validation and OIDC discovery)
	Issuer string `json:"issuer" bson:"issuer" gorm:"column:issuer"`

	// ClientID is the public client ID for PKCE (no secret needed)
	ClientID string `json:"client_id" bson:"client_id" gorm:"column:client_id"`

	// JWKSURI is optional; if empty, discovered from issuer's .well-known/openid-configuration
	JWKSURI string `json:"jwks_uri,omitempty" bson:"jwks_uri,omitempty" gorm:"column:jwks_uri"`

	// Audience is the required audience claim; defaults to ClientID if empty
	Audience string `json:"audience,omitempty" bson:"audience,omitempty" gorm:"column:audience"`

	// Scopes to request during OIDC flow; defaults to "openid profile email" if empty
	Scopes string `json:"scopes,omitempty" bson:"scopes,omitempty" gorm:"column:scopes"`
}

// DefaultOIDCScopes is the default set of OIDC scopes to request
const DefaultOIDCScopes = "openid profile email"

// EffectiveScopes returns the scopes to request, defaulting to "openid profile email"
func (c *OIDCProviderConfig) EffectiveScopes() string {
	if c == nil || c.Scopes == "" {
		return DefaultOIDCScopes
	}
	return c.Scopes
}

// EffectiveAudience returns the audience tokens must be validated against,
// defaulting to the client ID when Audience is unset. Mirrors the same
// default middleware.ValidatorCache.GetOrCreate applies when constructing
// the actual OIDC validator, so this always reflects what a token was (or
// must be) checked against for this provider.
func (c *OIDCProviderConfig) EffectiveAudience() string {
	if c == nil {
		return ""
	}
	if c.Audience != "" {
		return c.Audience
	}
	return c.ClientID
}

// EffectiveDisplayName returns the display name, falling back to issuer if not set
func (c *OIDCProviderConfig) EffectiveDisplayName() string {
	if c == nil {
		return ""
	}
	if c.DisplayName != "" {
		return c.DisplayName
	}
	return c.Issuer
}

// OIDCGateConfig configures OIDC pre-authentication gates for tenant endpoints
type OIDCGateConfig struct {
	// Mode determines which endpoints require OIDC pre-authentication
	Mode OIDCGateMode `json:"mode" bson:"mode" gorm:"column:oidc_gate_mode;default:none"`

	// RegistrationOP is the OIDC provider for registration gate
	RegistrationOP *OIDCProviderConfig `json:"registration_op,omitempty" bson:"registration_op,omitempty" gorm:"embedded;embeddedPrefix:reg_op_"`

	// LoginOP is the OIDC provider for login gate; if nil, uses RegistrationOP
	LoginOP *OIDCProviderConfig `json:"login_op,omitempty" bson:"login_op,omitempty" gorm:"embedded;embeddedPrefix:login_op_"`

	// RequiredClaims specifies claims that must be present and match (e.g., {"email_verified": true})
	RequiredClaims map[string]interface{} `json:"required_claims,omitempty" bson:"required_claims,omitempty" gorm:"-"`

	// BindIdentity determines whether to persist the enterprise identity link with the wallet user
	BindIdentity bool `json:"bind_identity" bson:"bind_identity" gorm:"column:oidc_bind_identity;default:false"`

	// TrustAdminClaim opts this tenant in to minting elevated (admin +
	// delegation) session permissions from the LoginOP's ID token claims
	// (a "groups"/"roles"/"realm_roles" claim containing "admin"). Off by
	// default: the AS does not control an IdP's claim semantics, so an IdP
	// misconfiguration or a compromised/malicious IdP could otherwise mint
	// full admin access for any authenticated user. Must be explicitly
	// enabled per tenant, the same way BindIdentity is. See
	// go-wallet-backend#376.
	TrustAdminClaim bool `json:"trust_admin_claim" bson:"trust_admin_claim" gorm:"column:oidc_trust_admin_claim;default:false"`
}

// IsEnabled returns true if OIDC gating is enabled (mode != none)
func (c *OIDCGateConfig) IsEnabled() bool {
	return c != nil && c.Mode != "" && c.Mode != OIDCGateModeNone
}

// RequiresGateForRegistration returns true if registration requires OIDC pre-auth
func (c *OIDCGateConfig) RequiresGateForRegistration() bool {
	return c != nil && (c.Mode == OIDCGateModeRegistration || c.Mode == OIDCGateModeBoth)
}

// RequiresGateForLogin returns true if login requires OIDC pre-auth
func (c *OIDCGateConfig) RequiresGateForLogin() bool {
	return c != nil && (c.Mode == OIDCGateModeLogin || c.Mode == OIDCGateModeBoth)
}

// GetRegistrationOP returns the OIDC provider config for registration
func (c *OIDCGateConfig) GetRegistrationOP() *OIDCProviderConfig {
	if c == nil {
		return nil
	}
	return c.RegistrationOP
}

// GetLoginOP returns the OIDC provider config for login (falls back to RegistrationOP)
func (c *OIDCGateConfig) GetLoginOP() *OIDCProviderConfig {
	if c == nil {
		return nil
	}
	if c.LoginOP != nil {
		return c.LoginOP
	}
	return c.RegistrationOP
}

// Tenant represents an organizational tenant
type Tenant struct {
	ID            TenantID  `json:"id" bson:"_id" gorm:"primaryKey"`
	Name          string    `json:"name" bson:"name" gorm:"not null"`
	DisplayName   string    `json:"display_name" bson:"display_name"`
	Enabled       bool      `json:"enabled" bson:"enabled" gorm:"default:true"`
	RequireInvite bool      `json:"require_invite" bson:"require_invite" gorm:"default:false"`
	CreatedAt     time.Time `json:"created_at" bson:"created_at" gorm:"autoCreateTime"`
	UpdatedAt     time.Time `json:"updated_at" bson:"updated_at" gorm:"autoUpdateTime"`

	// Trust configuration (embedded)
	TrustConfig TrustConfig `json:"trust_config,omitempty" bson:"trust_config" gorm:"embedded;embeddedPrefix:trust_"`

	// OIDC Gate configuration (embedded)
	OIDCGate OIDCGateConfig `json:"oidc_gate,omitempty" bson:"oidc_gate" gorm:"embedded;embeddedPrefix:oidc_gate_"`
}

// TableName specifies the table name for GORM
func (Tenant) TableName() string {
	return "tenants"
}

// Clone returns a deep copy of the tenant: the OIDC provider configs and the
// required-claims map are copied, so the copy shares no mutable state with t.
func (t *Tenant) Clone() *Tenant {
	if t == nil {
		return nil
	}
	c := *t
	if t.OIDCGate.RegistrationOP != nil {
		op := *t.OIDCGate.RegistrationOP
		c.OIDCGate.RegistrationOP = &op
	}
	if t.OIDCGate.LoginOP != nil {
		op := *t.OIDCGate.LoginOP
		c.OIDCGate.LoginOP = &op
	}
	c.OIDCGate.RequiredClaims, _ = cloneClaimValue(reflect.ValueOf(t.OIDCGate.RequiredClaims)).Interface().(map[string]interface{})
	return &c
}

// cloneClaimValue copies the maps, slices and structs of a decoded JSON/BSON
// value (including named types such as the BSON driver's array and document
// types), recursively.
// Other values are returned as they are.
func cloneClaimValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		c := reflect.New(v.Type()).Elem()
		c.Set(cloneClaimValue(v.Elem()))
		return c
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		c := reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			c.SetMapIndex(it.Key(), cloneClaimValue(it.Value()))
		}
		return c
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := range v.Len() {
			c.Index(i).Set(cloneClaimValue(v.Index(i)))
		}
		return c
	case reflect.Struct:
		// A BSON document decodes to a slice of key/value structs.
		c := reflect.New(v.Type()).Elem()
		c.Set(v)
		for i := range c.NumField() {
			if f := c.Field(i); f.CanSet() {
				f.Set(cloneClaimValue(v.Field(i)))
			}
		}
		return c
	}
	return v
}

// UserTenantMembership represents a user's membership in a tenant
type UserTenantMembership struct {
	ID        int64     `json:"id" bson:"_id,omitempty" gorm:"primaryKey;autoIncrement"`
	UserID    UserID    `json:"user_id" bson:"user_id" gorm:"index;not null"`
	TenantID  TenantID  `json:"tenant_id" bson:"tenant_id" gorm:"index;not null"`
	Role      string    `json:"role" bson:"role" gorm:"default:'user'"` // user, admin
	CreatedAt time.Time `json:"created_at" bson:"created_at" gorm:"autoCreateTime"`
}

// TableName specifies the table name for GORM
func (UserTenantMembership) TableName() string {
	return "user_tenant_memberships"
}

// TenantRoles
const (
	TenantRoleUser  = "user"
	TenantRoleAdmin = "admin"
)

// UserHandle encoding for tenant-scoped WebAuthn
// Format: 1-byte version + 8-byte tenant hash + 16-byte UUID = 25 bytes total
// This fits well within WebAuthn's 64-byte limit for user handles.

const (
	userHandleVersion1 = 0x01 // Version byte for this encoding
	userHandleV1Length = 25   // 1 (version) + 8 (tenant hash) + 16 (UUID)
)

// EncodeUserHandle creates a tenant-scoped user handle for WebAuthn.
// Uses a compact binary format to stay within WebAuthn's 64-byte limit:
// - 1 byte: version (0x01)
// - 8 bytes: truncated SHA-256 hash of tenant ID
// - 16 bytes: raw UUID bytes
// Total: 25 bytes
func EncodeUserHandle(tenantID TenantID, userID UserID) []byte {
	result := make([]byte, userHandleV1Length)

	// Version byte
	result[0] = userHandleVersion1

	// Hash tenant ID and take first 8 bytes
	tenantHash := sha256.Sum256([]byte(tenantID))
	copy(result[1:9], tenantHash[:8])

	// Parse UUID and copy raw bytes
	uid, err := uuid.Parse(userID.String())
	if err != nil {
		// Fallback: hash the user ID string
		userHash := sha256.Sum256([]byte(userID.String()))
		copy(result[9:25], userHash[:16])
	} else {
		// Use raw UUID bytes (16 bytes)
		uidBytes := uid[:]
		copy(result[9:25], uidBytes)
	}

	return result
}

// DecodeUserHandle extracts tenant and user from a WebAuthn user handle.
// Supports both v1 binary format and legacy string format for backward compatibility.
func DecodeUserHandle(handle []byte) (TenantID, UserID, error) {
	if len(handle) == 0 {
		return "", UserID{}, fmt.Errorf("empty user handle")
	}

	// Check for v1 binary format
	if len(handle) == userHandleV1Length && handle[0] == userHandleVersion1 {
		// Binary format - we can extract UUID but not tenant ID (it's hashed)
		// Return empty tenant ID - caller must look up tenant from stored mapping
		uid, err := uuid.FromBytes(handle[9:25])
		if err != nil {
			return "", UserID{}, fmt.Errorf("failed to parse UUID from user handle: %w", err)
		}
		// Note: We cannot recover the original tenant ID from its hash.
		// The caller must use a separate lookup mechanism.
		// Return empty tenant ID to signal this.
		return "", UserIDFromString(uid.String()), nil
	}

	// Legacy string format: "tenantId:userId"
	parts := strings.SplitN(string(handle), ":", 2)
	if len(parts) != 2 {
		return "", UserID{}, fmt.Errorf("invalid user handle format: expected tenant:user")
	}
	return TenantID(parts[0]), UserIDFromString(parts[1]), nil
}

// TenantHashFromHandle extracts the 8-byte tenant hash from a v1 user handle.
// This can be compared against stored tenant hashes to identify the tenant.
func TenantHashFromHandle(handle []byte) ([]byte, error) {
	if len(handle) != userHandleV1Length || handle[0] != userHandleVersion1 {
		return nil, fmt.Errorf("not a v1 user handle")
	}
	return handle[1:9], nil
}

// ComputeTenantHash computes the 8-byte hash used in user handles for a tenant ID.
func ComputeTenantHash(tenantID TenantID) []byte {
	hash := sha256.Sum256([]byte(tenantID))
	return hash[:8]
}

// UserIDFromHandle extracts just the user ID from a user handle.
// Works with both v1 binary format and legacy string format.
func UserIDFromHandle(handle []byte) (UserID, error) {
	_, userID, err := DecodeUserHandle(handle)
	return userID, err
}

// TenantInfo is a public-facing tenant info response
type TenantInfo struct {
	ID          TenantID `json:"id"`
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
}

// ToInfo converts a Tenant to TenantInfo
func (t *Tenant) ToInfo() TenantInfo {
	return TenantInfo{
		ID:          t.ID,
		Name:        t.Name,
		DisplayName: t.DisplayName,
	}
}
