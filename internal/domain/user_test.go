package domain

import (
	"reflect"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
)

func TestNewUserID(t *testing.T) {
	id1 := NewUserID()
	id2 := NewUserID()

	if id1.ID == "" {
		t.Error("NewUserID() should generate non-empty ID")
	}

	if id1.ID == id2.ID {
		t.Error("NewUserID() should generate unique IDs")
	}
}

func TestHolderDID(t *testing.T) {
	tests := []struct {
		name     string
		userID   string
		expected string
	}{
		{"uuid", "550e8400-e29b-41d4-a716-446655440000", "did:key:550e8400-e29b-41d4-a716-446655440000"},
		{"simple id", "user-123", "did:key:user-123"},
		{"empty", "", "did:key:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HolderDID(tt.userID); got != tt.expected {
				t.Errorf("HolderDID(%q) = %q, want %q", tt.userID, got, tt.expected)
			}
		})
	}
}

func TestUserIDFromString(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty string", "", ""},
		{"uuid string", "550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
		{"simple string", "test-id", "test-id"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := UserIDFromString(tt.input)
			if result.ID != tt.expected {
				t.Errorf("UserIDFromString(%q) = %q, want %q", tt.input, result.ID, tt.expected)
			}
		})
	}
}

func TestUserID_String(t *testing.T) {
	id := UserIDFromString("test-123")
	if id.String() != "test-123" {
		t.Errorf("String() = %q, want %q", id.String(), "test-123")
	}
}

func TestUserID_AsUserHandle(t *testing.T) {
	id := UserIDFromString("test-id")
	handle := id.AsUserHandle()

	if string(handle) != "test-id" {
		t.Errorf("AsUserHandle() = %q, want %q", string(handle), "test-id")
	}
}

func TestUserIDFromUserHandle(t *testing.T) {
	handle := []byte("handle-123")
	id := UserIDFromUserHandle(handle)

	if id.ID != "handle-123" {
		t.Errorf("UserIDFromUserHandle() = %q, want %q", id.ID, "handle-123")
	}
}

func TestComputePrivateDataETag(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty data", []byte{}},
		{"simple data", []byte("hello world")},
		{"binary data", []byte{0x00, 0x01, 0x02, 0xFF}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			etag := ComputePrivateDataETag(tt.data)

			// ETag should be quoted
			if len(etag) < 2 || etag[0] != '"' || etag[len(etag)-1] != '"' {
				t.Errorf("ComputePrivateDataETag() should return quoted string, got %q", etag)
			}

			// Same data should produce same ETag
			etag2 := ComputePrivateDataETag(tt.data)
			if etag != etag2 {
				t.Error("ComputePrivateDataETag() should be deterministic")
			}
		})
	}

	// Different data should produce different ETags
	etag1 := ComputePrivateDataETag([]byte("data1"))
	etag2 := ComputePrivateDataETag([]byte("data2"))
	if etag1 == etag2 {
		t.Error("ComputePrivateDataETag() should produce different ETags for different data")
	}
}

func TestUser_UpdatePrivateData(t *testing.T) {
	user := &User{
		UUID:      NewUserID(),
		CreatedAt: time.Now().Add(-time.Hour),
		UpdatedAt: time.Now().Add(-time.Hour),
	}

	originalUpdatedAt := user.UpdatedAt
	newData := []byte("new private data")

	user.UpdatePrivateData(newData)

	if string(user.PrivateData) != string(newData) {
		t.Error("UpdatePrivateData() should update PrivateData")
	}

	if user.PrivateDataETag == "" {
		t.Error("UpdatePrivateData() should set PrivateDataETag")
	}

	if !user.UpdatedAt.After(originalUpdatedAt) {
		t.Error("UpdatePrivateData() should update UpdatedAt")
	}
}

func TestWalletType_Constants(t *testing.T) {
	if WalletTypeDB != "db" {
		t.Errorf("WalletTypeDB = %q, want %q", WalletTypeDB, "db")
	}

	if WalletTypeClient != "client" {
		t.Errorf("WalletTypeClient = %q, want %q", WalletTypeClient, "client")
	}
}

func TestUser_Fields(t *testing.T) {
	username := "testuser"
	displayName := "Test User"

	user := User{
		UUID:        NewUserID(),
		Username:    &username,
		DisplayName: &displayName,
		DID:         "did:key:test",
		WalletType:  WalletTypeDB,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	if user.Username == nil || *user.Username != username {
		t.Error("User.Username not set correctly")
	}

	if user.DisplayName == nil || *user.DisplayName != displayName {
		t.Error("User.DisplayName not set correctly")
	}

	if user.DID != "did:key:test" {
		t.Error("User.DID not set correctly")
	}

	if user.WalletType != WalletTypeDB {
		t.Error("User.WalletType not set correctly")
	}
}

func TestWebauthnCredential_Fields(t *testing.T) {
	cred := WebauthnCredential{
		ID:              "cred-123",
		PublicKey:       []byte{0x01, 0x02, 0x03},
		AttestationType: "none",
		Transport:       []string{"usb", "nfc"},
		Flags:           0x01,
		Authenticator: Authenticator{
			AAGUID:       []byte{0x00},
			SignCount:    42,
			CloneWarning: false,
			Attachment:   "platform",
		},
		CreatedAt: time.Now(),
	}

	if cred.ID != "cred-123" {
		t.Error("WebauthnCredential.ID not set correctly")
	}

	if len(cred.PublicKey) != 3 {
		t.Error("WebauthnCredential.PublicKey not set correctly")
	}

	if len(cred.Transport) != 2 {
		t.Error("WebauthnCredential.Transport not set correctly")
	}

	if cred.Authenticator.SignCount != 42 {
		t.Error("WebauthnCredential.Authenticator.SignCount not set correctly")
	}
}

func TestRegisterRequest_Fields(t *testing.T) {
	username := "newuser"

	req := RegisterRequest{
		Username:    &username,
		DisplayName: "New User",
		WalletType:  WalletTypeClient,
		Keys:        []byte("keydata"),
		PrivateData: []byte("privatedata"),
	}

	if req.Username == nil || *req.Username != username {
		t.Error("RegisterRequest.Username not set correctly")
	}

	if req.DisplayName != "New User" {
		t.Error("RegisterRequest.DisplayName not set correctly")
	}

	if req.WalletType != WalletTypeClient {
		t.Error("RegisterRequest.WalletType not set correctly")
	}
}

func TestUser_EnterpriseIdentityMethods(t *testing.T) {
	t.Run("GetEnterpriseIdentityForTenant returns nil when no identities", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: nil,
		}
		result := user.GetEnterpriseIdentityForTenant("tenant1")
		if result != nil {
			t.Error("Expected nil when no enterprise identities exist")
		}
	})

	t.Run("GetEnterpriseIdentityForTenant returns correct identity", func(t *testing.T) {
		now := time.Now()
		user := &User{
			EnterpriseIdentities: []EnterpriseIdentity{
				{TenantID: "tenant1", Issuer: "https://idp1.example.com", Subject: "user1", BoundAt: now},
				{TenantID: "tenant2", Issuer: "https://idp2.example.com", Subject: "user2", BoundAt: now},
			},
		}
		result := user.GetEnterpriseIdentityForTenant("tenant2")
		if result == nil {
			t.Fatal("Expected to find identity for tenant2")
		}
		if result.Issuer != "https://idp2.example.com" {
			t.Errorf("Expected issuer %q, got %q", "https://idp2.example.com", result.Issuer)
		}
		if result.Subject != "user2" {
			t.Errorf("Expected subject %q, got %q", "user2", result.Subject)
		}
	})

	t.Run("GetEnterpriseIdentityForTenant returns nil for non-existent tenant", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: []EnterpriseIdentity{
				{TenantID: "tenant1", Issuer: "https://idp1.example.com", Subject: "user1"},
			},
		}
		result := user.GetEnterpriseIdentityForTenant("tenant-nonexistent")
		if result != nil {
			t.Error("Expected nil for non-existent tenant")
		}
	})

	t.Run("HasEnterpriseIdentityForTenant returns correct values", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: []EnterpriseIdentity{
				{TenantID: "tenant1", Issuer: "https://idp1.example.com", Subject: "user1"},
			},
		}
		if !user.HasEnterpriseIdentityForTenant("tenant1") {
			t.Error("Expected HasEnterpriseIdentityForTenant to return true for existing tenant")
		}
		if user.HasEnterpriseIdentityForTenant("tenant2") {
			t.Error("Expected HasEnterpriseIdentityForTenant to return false for non-existing tenant")
		}
	})

	t.Run("AddEnterpriseIdentity adds new identity", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: nil,
		}
		identity := EnterpriseIdentity{
			TenantID:    "tenant1",
			Issuer:      "https://idp.example.com",
			Subject:     "user123",
			Email:       "user@example.com",
			BindingType: "registration",
			BoundAt:     time.Now(),
		}
		user.AddEnterpriseIdentity(identity)

		if len(user.EnterpriseIdentities) != 1 {
			t.Fatalf("Expected 1 identity, got %d", len(user.EnterpriseIdentities))
		}
		if user.EnterpriseIdentities[0].Issuer != "https://idp.example.com" {
			t.Error("Identity not added correctly")
		}
	})

	t.Run("AddEnterpriseIdentity replaces existing identity for same tenant", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: []EnterpriseIdentity{
				{TenantID: "tenant1", Issuer: "https://old-idp.example.com", Subject: "old-user"},
			},
		}
		newIdentity := EnterpriseIdentity{
			TenantID: "tenant1",
			Issuer:   "https://new-idp.example.com",
			Subject:  "new-user",
			BoundAt:  time.Now(),
		}
		user.AddEnterpriseIdentity(newIdentity)

		if len(user.EnterpriseIdentities) != 1 {
			t.Fatalf("Expected 1 identity after replacement, got %d", len(user.EnterpriseIdentities))
		}
		if user.EnterpriseIdentities[0].Issuer != "https://new-idp.example.com" {
			t.Error("Identity was not replaced correctly")
		}
		if user.EnterpriseIdentities[0].Subject != "new-user" {
			t.Error("Subject was not updated correctly")
		}
	})

	t.Run("AddEnterpriseIdentity preserves other tenants", func(t *testing.T) {
		user := &User{
			EnterpriseIdentities: []EnterpriseIdentity{
				{TenantID: "tenant1", Issuer: "https://idp1.example.com", Subject: "user1"},
				{TenantID: "tenant2", Issuer: "https://idp2.example.com", Subject: "user2"},
			},
		}
		newIdentity := EnterpriseIdentity{
			TenantID: "tenant3",
			Issuer:   "https://idp3.example.com",
			Subject:  "user3",
			BoundAt:  time.Now(),
		}
		user.AddEnterpriseIdentity(newIdentity)

		if len(user.EnterpriseIdentities) != 3 {
			t.Fatalf("Expected 3 identities, got %d", len(user.EnterpriseIdentities))
		}
	})
}

// TestUser_BSONDecodeIgnoresLegacyPasswordHash guards the removal of the
// password_hash field (#162): stored documents that still carry it must
// keep decoding, because no data migration is performed.
func TestUser_BSONDecodeIgnoresLegacyPasswordHash(t *testing.T) {
	legacy := bson.M{
		"_id":           bson.M{"id": "user-1"},
		"username":      "legacy",
		"did":           "did:example:legacy",
		"password_hash": "$2a$10$abcdefghijklmnopqrstuv",
		"wallet_type":   string(WalletTypeDB),
	}
	raw, err := bson.Marshal(legacy)
	if err != nil {
		t.Fatalf("bson.Marshal: %v", err)
	}

	var u User
	if err := bson.Unmarshal(raw, &u); err != nil {
		t.Fatalf("decoding legacy document with password_hash failed: %v", err)
	}
	if u.Username == nil || *u.Username != "legacy" || u.DID != "did:example:legacy" {
		t.Errorf("unexpected decoded user: %+v", u)
	}
}

func TestUser_Clone(t *testing.T) {
	var nilUser *User
	if nilUser.Clone() != nil {
		t.Fatal("Clone of nil must be nil")
	}

	name, nick := "alice", "laptop"
	used := time.Now()
	u := &User{
		Username:    &name,
		DisplayName: &name,
		PrivateData: []byte("pd"),
		Keys:        []byte("keys"),
		Version:     7,
		WebauthnCredentials: []WebauthnCredential{{
			ID:           "c1",
			CredentialID: []byte("cid"),
			PublicKey:    []byte("pk"),
			Transport:    []string{"usb"},
			Authenticator: Authenticator{
				AAGUID: []byte("aaguid"),
			},
			Nickname:    &nick,
			LastUseTime: &used,
		}},
		EnterpriseIdentities: []EnterpriseIdentity{{}},
	}

	c := u.Clone()
	if c == u || c.Version != 7 {
		t.Fatalf("Clone must return a distinct copy keeping Version, got %+v", c)
	}

	// Mutating the clone must not reach the original.
	*c.Username = "bob"
	*c.DisplayName = "bob"
	c.PrivateData[0] = 'X'
	c.Keys[0] = 'X'
	cc := &c.WebauthnCredentials[0]
	cc.CredentialID[0] = 'X'
	cc.PublicKey[0] = 'X'
	cc.Transport[0] = "ble"
	cc.Authenticator.AAGUID[0] = 'X'
	*cc.Nickname = "other"
	*cc.LastUseTime = used.Add(time.Hour)
	c.EnterpriseIdentities[0].TenantID = "t"

	oc := u.WebauthnCredentials[0]
	switch {
	case *u.Username != "alice", *u.DisplayName != "alice":
		t.Error("string pointers are shared")
	case string(u.PrivateData) != "pd", string(u.Keys) != "keys":
		t.Error("byte slices are shared")
	case string(oc.CredentialID) != "cid", string(oc.PublicKey) != "pk",
		oc.Transport[0] != "usb", string(oc.Authenticator.AAGUID) != "aaguid":
		t.Error("credential slices are shared")
	case *oc.Nickname != "laptop" || !oc.LastUseTime.Equal(used):
		t.Error("credential pointers are shared")
	case u.EnterpriseIdentities[0].TenantID != "":
		t.Error("enterprise identities are shared")
	}
}

func TestUser_Clone_NilFields(t *testing.T) {
	c := (&User{}).Clone()
	if c.Username != nil || c.PrivateData != nil || c.Keys != nil ||
		c.WebauthnCredentials != nil || c.EnterpriseIdentities != nil {
		t.Fatalf("nil fields must stay nil, got %+v", c)
	}
	cred := (WebauthnCredential{}).clone()
	if cred.Transport != nil || cred.LastUseTime != nil || cred.Nickname != nil {
		t.Fatalf("nil credential fields must stay nil, got %+v", cred)
	}
}

func TestUser_EffectivePrivateDataETag(t *testing.T) {
	stored := &User{PrivateData: []byte("a"), PrivateDataETag: `"stored"`}
	if got := stored.EffectivePrivateDataETag(); got != `"stored"` {
		t.Errorf("stored ETag must win, got %s", got)
	}
	legacy := &User{PrivateData: []byte("a")}
	if got, want := legacy.EffectivePrivateDataETag(), ComputePrivateDataETag([]byte("a")); got != want {
		t.Errorf("legacy ETag = %s, want %s", got, want)
	}
	if (&User{}).EffectivePrivateDataETag() == "" {
		t.Error("must never return an empty ETag")
	}
}

func TestUser_Clone_PrivateDataChainAndPermits(t *testing.T) {
	u := &User{
		UUID:                NewUserID(),
		TrustedPasskeyChain: [][]byte{[]byte("step-0"), []byte("step-1")},
		PasskeyRecords:      [][]byte{[]byte("record-0")},
		Permits:             map[string][]byte{"hash": []byte("permit")},
	}
	c := u.Clone()

	if !reflect.DeepEqual(c.TrustedPasskeyChain, u.TrustedPasskeyChain) ||
		!reflect.DeepEqual(c.PasskeyRecords, u.PasskeyRecords) ||
		!reflect.DeepEqual(c.Permits, u.Permits) {
		t.Fatalf("clone differs from the original: %+v", c)
	}

	// Changing the clone must leave the original as it was.
	c.TrustedPasskeyChain[0][0] = 'X'
	c.TrustedPasskeyChain = append(c.TrustedPasskeyChain, []byte("step-2"))
	c.PasskeyRecords[0][0] = 'X'
	c.Permits["hash"][0] = 'X'
	c.Permits["other"] = []byte("permit-2")

	if string(u.TrustedPasskeyChain[0]) != "step-0" || len(u.TrustedPasskeyChain) != 2 {
		t.Errorf("TrustedPasskeyChain is shared with the clone: %q", u.TrustedPasskeyChain)
	}
	if string(u.PasskeyRecords[0]) != "record-0" {
		t.Errorf("PasskeyRecords is shared with the clone: %q", u.PasskeyRecords)
	}
	if string(u.Permits["hash"]) != "permit" || len(u.Permits) != 1 {
		t.Errorf("Permits is shared with the clone: %q", u.Permits)
	}
}
