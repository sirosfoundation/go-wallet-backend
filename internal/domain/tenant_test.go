package domain

import (
	"reflect"
	"testing"
)

func TestValidateTenantID(t *testing.T) {
	tests := []struct {
		name    string
		id      TenantID
		wantErr bool
	}{
		{
			name:    "valid simple id",
			id:      "default",
			wantErr: false,
		},
		{
			name:    "valid with numbers",
			id:      "tenant123",
			wantErr: false,
		},
		{
			name:    "valid with hyphens",
			id:      "my-tenant",
			wantErr: false,
		},
		{
			name:    "valid with underscores",
			id:      "my_tenant",
			wantErr: false,
		},
		{
			name:    "valid mixed",
			id:      "org-123_tenant",
			wantErr: false,
		},
		{
			name:    "valid starting with number",
			id:      "123tenant",
			wantErr: false,
		},
		{
			name:    "empty string",
			id:      "",
			wantErr: true,
		},
		{
			name:    "contains colon",
			id:      "tenant:id",
			wantErr: true,
		},
		{
			name:    "contains uppercase",
			id:      "MyTenant",
			wantErr: true,
		},
		{
			name:    "contains space",
			id:      "my tenant",
			wantErr: true,
		},
		{
			name:    "starts with hyphen",
			id:      "-tenant",
			wantErr: true,
		},
		{
			name:    "starts with underscore",
			id:      "_tenant",
			wantErr: true,
		},
		{
			name:    "too long",
			id:      TenantID("a" + string(make([]byte, 63))),
			wantErr: true,
		},
		{
			name:    "max length valid",
			id:      TenantID(string(make([]byte, 63))),
			wantErr: true, // all nulls, invalid chars
		},
		{
			name:    "63 chars valid",
			id:      "a23456789012345678901234567890123456789012345678901234567890123",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTenantID(tt.id)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateTenantID(%q) error = %v, wantErr %v", tt.id, err, tt.wantErr)
			}
		})
	}
}

func TestTenantID_String(t *testing.T) {
	id := TenantID("test-tenant")
	if got := id.String(); got != "test-tenant" {
		t.Errorf("TenantID.String() = %v, want %v", got, "test-tenant")
	}
}

func TestDefaultTenantID(t *testing.T) {
	if DefaultTenantID != "default" {
		t.Errorf("DefaultTenantID = %v, want %v", DefaultTenantID, "default")
	}
}

func TestTenant_TableName(t *testing.T) {
	tenant := Tenant{}
	if got := tenant.TableName(); got != "tenants" {
		t.Errorf("Tenant.TableName() = %v, want %v", got, "tenants")
	}
}

func TestTenant_Clone(t *testing.T) {
	// namedArray stands in for a driver's own array type (the BSON driver decodes arrays to one).
	type namedArray []interface{}
	// docElem and doc stand in for the BSON driver's document type, a slice of key/value structs.
	type docElem struct {
		Key   string
		Value interface{}
	}
	type doc []docElem
	newTenant := func() *Tenant {
		return &Tenant{
			ID:      "acme",
			Enabled: true,
			OIDCGate: OIDCGateConfig{
				Mode:           OIDCGateModeBoth,
				RegistrationOP: &OIDCProviderConfig{Issuer: "https://reg.example"},
				LoginOP:        &OIDCProviderConfig{Issuer: "https://login.example"},
				RequiredClaims: map[string]interface{}{
					"email_verified": true,
					"groups":         []interface{}{"staff", map[string]interface{}{"org": "acme"}},
					"roles":          namedArray{"user"},
					"address":        doc{{Key: "countries", Value: namedArray{"SE", "NO"}}},
					"nothing":        nil,
				},
			},
		}
	}

	orig := newTenant()
	clone := orig.Clone()
	if !reflect.DeepEqual(orig, clone) {
		t.Fatalf("clone differs from original:\n%+v\n%+v", orig, clone)
	}

	clone.Enabled = false
	clone.OIDCGate.RegistrationOP.Issuer = "changed"
	clone.OIDCGate.LoginOP.Issuer = "changed"
	clone.OIDCGate.RequiredClaims["added"] = 1
	groups := clone.OIDCGate.RequiredClaims["groups"].([]interface{})
	groups[0] = "changed"
	groups[1].(map[string]interface{})["org"] = "changed"
	clone.OIDCGate.RequiredClaims["roles"].(namedArray)[0] = "changed"
	clone.OIDCGate.RequiredClaims["address"].(doc)[0].Value.(namedArray)[0] = "changed"

	if want := newTenant(); !reflect.DeepEqual(orig, want) {
		t.Fatalf("changing the clone changed the original:\n%+v\nwant\n%+v", orig, want)
	}

	if (*Tenant)(nil).Clone() != nil {
		t.Error("Clone of nil tenant is not nil")
	}
	if c := (&Tenant{ID: "plain"}).Clone(); c.OIDCGate.RequiredClaims != nil || c.OIDCGate.LoginOP != nil {
		t.Errorf("Clone added gate configuration: %+v", c.OIDCGate)
	}
}

func TestUserTenantMembership_TableName(t *testing.T) {
	membership := UserTenantMembership{}
	if got := membership.TableName(); got != "user_tenant_memberships" {
		t.Errorf("UserTenantMembership.TableName() = %v, want %v", got, "user_tenant_memberships")
	}
}

func TestEncodeUserHandle(t *testing.T) {
	tenantID := TenantID("test-tenant")
	userID := NewUserID()

	handle := EncodeUserHandle(tenantID, userID)

	// V1 binary format: 1 byte version + 8 bytes tenant hash + 16 bytes UUID = 25 bytes
	if len(handle) != 25 {
		t.Errorf("EncodeUserHandle() length = %d, want 25", len(handle))
	}
	if handle[0] != 0x01 {
		t.Errorf("EncodeUserHandle() version byte = %d, want 1", handle[0])
	}
}

func TestEncodeUserHandle_SizeConstraint(t *testing.T) {
	// Test that even very long tenant IDs produce 25-byte handles (within WebAuthn's 64-byte limit)
	longTenantID := TenantID("this-is-a-very-long-tenant-id-that-would-exceed-64-bytes-combined")
	userID := NewUserID()

	handle := EncodeUserHandle(longTenantID, userID)

	if len(handle) != 25 {
		t.Errorf("EncodeUserHandle() length = %d, want 25 (within 64-byte WebAuthn limit)", len(handle))
	}
}

func TestDecodeUserHandle(t *testing.T) {
	tests := []struct {
		name         string
		handle       []byte
		wantTenantID TenantID
		wantUserID   string
		wantErr      bool
	}{
		{
			name:         "legacy string format with valid tenant",
			handle:       []byte("test-tenant:550e8400-e29b-41d4-a716-446655440000"),
			wantTenantID: "test-tenant",
			wantUserID:   "550e8400-e29b-41d4-a716-446655440000",
			wantErr:      false,
		},
		{
			name:         "legacy string format with default tenant",
			handle:       []byte("default:550e8400-e29b-41d4-a716-446655440000"),
			wantTenantID: "default",
			wantUserID:   "550e8400-e29b-41d4-a716-446655440000",
			wantErr:      false,
		},
		{
			name:    "legacy string format missing colon",
			handle:  []byte("no-colon-here"),
			wantErr: true,
		},
		{
			name:    "empty handle",
			handle:  []byte(""),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotTenantID, gotUserID, err := DecodeUserHandle(tt.handle)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeUserHandle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if gotTenantID != tt.wantTenantID {
					t.Errorf("DecodeUserHandle() tenantID = %v, want %v", gotTenantID, tt.wantTenantID)
				}
				if gotUserID.String() != tt.wantUserID {
					t.Errorf("DecodeUserHandle() userID = %v, want %v", gotUserID.String(), tt.wantUserID)
				}
			}
		})
	}
}

func TestEncodeDecodeUserHandle_RoundTrip(t *testing.T) {
	tenantID := TenantID("my-org")
	userID := NewUserID()

	handle := EncodeUserHandle(tenantID, userID)
	// V1 format returns empty tenant ID (can't reverse the hash)
	// but the user ID should be preserved
	_, gotUserID, err := DecodeUserHandle(handle)

	if err != nil {
		t.Fatalf("DecodeUserHandle() error = %v", err)
	}
	// Note: V1 binary format cannot recover tenant ID from its hash
	// gotTenantID will be empty for v1 handles
	if gotUserID.String() != userID.String() {
		t.Errorf("Round trip userID = %v, want %v", gotUserID.String(), userID.String())
	}
}

func TestComputeTenantHash(t *testing.T) {
	// Same tenant should always produce the same hash
	hash1 := ComputeTenantHash("test-tenant")
	hash2 := ComputeTenantHash("test-tenant")
	if len(hash1) != 8 || len(hash2) != 8 {
		t.Errorf("ComputeTenantHash() length should be 8")
	}
	for i := range hash1 {
		if hash1[i] != hash2[i] {
			t.Errorf("ComputeTenantHash() should be deterministic")
		}
	}

	// Different tenants should produce different hashes
	hash3 := ComputeTenantHash("other-tenant")
	same := true
	for i := range hash1 {
		if hash1[i] != hash3[i] {
			same = false
			break
		}
	}
	if same {
		t.Errorf("ComputeTenantHash() should produce different hashes for different tenants")
	}
}

func TestTenantHashFromHandle(t *testing.T) {
	tenantID := TenantID("test-tenant")
	userID := NewUserID()

	handle := EncodeUserHandle(tenantID, userID)
	hash, err := TenantHashFromHandle(handle)
	if err != nil {
		t.Fatalf("TenantHashFromHandle() error = %v", err)
	}

	expectedHash := ComputeTenantHash(tenantID)
	for i := range hash {
		if hash[i] != expectedHash[i] {
			t.Errorf("TenantHashFromHandle() hash mismatch at byte %d", i)
		}
	}
}

func TestTenant_ToInfo(t *testing.T) {
	tenant := &Tenant{
		ID:          "test-tenant",
		Name:        "test",
		DisplayName: "Test Tenant",
		Enabled:     true,
	}

	info := tenant.ToInfo()

	if info.ID != tenant.ID {
		t.Errorf("ToInfo().ID = %v, want %v", info.ID, tenant.ID)
	}
	if info.Name != tenant.Name {
		t.Errorf("ToInfo().Name = %v, want %v", info.Name, tenant.Name)
	}
	if info.DisplayName != tenant.DisplayName {
		t.Errorf("ToInfo().DisplayName = %v, want %v", info.DisplayName, tenant.DisplayName)
	}
}

func TestTenantRoles(t *testing.T) {
	if TenantRoleUser != "user" {
		t.Errorf("TenantRoleUser = %v, want %v", TenantRoleUser, "user")
	}
	if TenantRoleAdmin != "admin" {
		t.Errorf("TenantRoleAdmin = %v, want %v", TenantRoleAdmin, "admin")
	}
}

func TestUserIDFromHandle(t *testing.T) {
	// Test with v1 binary format
	tenantID := TenantID("test-tenant")
	userID := NewUserID()
	handle := EncodeUserHandle(tenantID, userID)

	gotUserID, err := UserIDFromHandle(handle)
	if err != nil {
		t.Fatalf("UserIDFromHandle() error = %v", err)
	}
	if gotUserID.String() != userID.String() {
		t.Errorf("UserIDFromHandle() = %v, want %v", gotUserID.String(), userID.String())
	}

	// Test with legacy string format
	legacyHandle := []byte("test-tenant:550e8400-e29b-41d4-a716-446655440000")
	gotUserID, err = UserIDFromHandle(legacyHandle)
	if err != nil {
		t.Fatalf("UserIDFromHandle() error = %v", err)
	}
	if gotUserID.String() != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("UserIDFromHandle() = %v, want %v", gotUserID.String(), "550e8400-e29b-41d4-a716-446655440000")
	}

	// Test with invalid handle
	_, err = UserIDFromHandle([]byte{})
	if err == nil {
		t.Error("UserIDFromHandle() expected error with empty handle")
	}
}

func TestOIDCProviderConfig_EffectiveScopes(t *testing.T) {
	tests := []struct {
		name   string
		config *OIDCProviderConfig
		want   string
	}{
		{
			name:   "nil config",
			config: nil,
			want:   DefaultOIDCScopes,
		},
		{
			name:   "empty scopes",
			config: &OIDCProviderConfig{Scopes: ""},
			want:   DefaultOIDCScopes,
		},
		{
			name:   "custom scopes",
			config: &OIDCProviderConfig{Scopes: "openid profile groups"},
			want:   "openid profile groups",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.EffectiveScopes(); got != tt.want {
				t.Errorf("EffectiveScopes() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOIDCProviderConfig_EffectiveAudience(t *testing.T) {
	tests := []struct {
		name   string
		config *OIDCProviderConfig
		want   string
	}{
		{
			name:   "nil config",
			config: nil,
			want:   "",
		},
		{
			name:   "explicit audience wins",
			config: &OIDCProviderConfig{Audience: "custom-audience", ClientID: "some-client"},
			want:   "custom-audience",
		},
		{
			name:   "empty audience falls back to client ID",
			config: &OIDCProviderConfig{Audience: "", ClientID: "some-client"},
			want:   "some-client",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.EffectiveAudience(); got != tt.want {
				t.Errorf("EffectiveAudience() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOIDCProviderConfig_EffectiveDisplayName(t *testing.T) {
	tests := []struct {
		name   string
		config *OIDCProviderConfig
		want   string
	}{
		{
			name:   "nil config",
			config: nil,
			want:   "",
		},
		{
			name:   "with display name",
			config: &OIDCProviderConfig{DisplayName: "Corporate SSO", Issuer: "https://idp.example.com"},
			want:   "Corporate SSO",
		},
		{
			name:   "empty display name falls back to issuer",
			config: &OIDCProviderConfig{DisplayName: "", Issuer: "https://idp.example.com"},
			want:   "https://idp.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.EffectiveDisplayName(); got != tt.want {
				t.Errorf("EffectiveDisplayName() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOIDCGateConfig_Modes(t *testing.T) {
	tests := []struct {
		name            string
		config          *OIDCGateConfig
		wantEnabled     bool
		wantRegRequired bool
		wantLoginReq    bool
	}{
		{
			name:            "nil config",
			config:          nil,
			wantEnabled:     false,
			wantRegRequired: false,
			wantLoginReq:    false,
		},
		{
			name:            "mode none",
			config:          &OIDCGateConfig{Mode: OIDCGateModeNone},
			wantEnabled:     false,
			wantRegRequired: false,
			wantLoginReq:    false,
		},
		{
			name:            "mode registration",
			config:          &OIDCGateConfig{Mode: OIDCGateModeRegistration},
			wantEnabled:     true,
			wantRegRequired: true,
			wantLoginReq:    false,
		},
		{
			name:            "mode login",
			config:          &OIDCGateConfig{Mode: OIDCGateModeLogin},
			wantEnabled:     true,
			wantRegRequired: false,
			wantLoginReq:    true,
		},
		{
			name:            "mode both",
			config:          &OIDCGateConfig{Mode: OIDCGateModeBoth},
			wantEnabled:     true,
			wantRegRequired: true,
			wantLoginReq:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.IsEnabled(); got != tt.wantEnabled {
				t.Errorf("IsEnabled() = %v, want %v", got, tt.wantEnabled)
			}
			if got := tt.config.RequiresGateForRegistration(); got != tt.wantRegRequired {
				t.Errorf("RequiresGateForRegistration() = %v, want %v", got, tt.wantRegRequired)
			}
			if got := tt.config.RequiresGateForLogin(); got != tt.wantLoginReq {
				t.Errorf("RequiresGateForLogin() = %v, want %v", got, tt.wantLoginReq)
			}
		})
	}
}

func TestRegistrationPolicyMode(t *testing.T) {
	for _, s := range []string{"", "off", "notify", "enforce"} {
		m, err := ParseRegistrationPolicyMode(s)
		if err != nil || string(m) != s {
			t.Errorf("ParseRegistrationPolicyMode(%q) = %q, %v", s, m, err)
		}
		if got := RegistrationPolicyMode(s).Effective(); string(got) != s {
			t.Errorf("RegistrationPolicyMode(%q).Effective() = %q", s, got)
		}
	}
	for _, s := range []string{"Enforce", "warn", "none", " off"} {
		if _, err := ParseRegistrationPolicyMode(s); err == nil {
			t.Errorf("ParseRegistrationPolicyMode(%q) accepted an unknown mode", s)
		}
		if got := RegistrationPolicyMode(s).Effective(); got != RegistrationPolicyNotify {
			t.Errorf("RegistrationPolicyMode(%q).Effective() = %q, want notify", s, got)
		}
	}
}
