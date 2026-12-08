package as

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// policyTenants is a tenant lookup holding one stored registration policy
// mode per tenant; the tenant "broken" cannot be read.
type policyTenants map[domain.TenantID]string

func (p policyTenants) GetByID(_ context.Context, id domain.TenantID) (*domain.Tenant, error) {
	if id == "broken" {
		return nil, errors.New("database connection failed")
	}
	mode, ok := p[id]
	if !ok {
		return nil, nil
	}
	return &domain.Tenant{ID: id, TrustConfig: domain.TrustConfig{RegistrationPolicyMode: domain.RegistrationPolicyMode(mode)}}, nil
}

// TestTokenEndpoint_RegistrationPolicyModeClaim checks that a token issued
// for one tenant carries that tenant's registration policy mode, on the
// session, pseudonymous and anonymous paths.
func TestTokenEndpoint_RegistrationPolicyModeClaim(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := newTestTokenIssuer(t)
	store := NewMemorySessionStore()
	router := gin.New()
	RegisterTokenEndpoint(router.Group("/auth"), TokenEndpointConfig{
		Store:           store,
		Issuer:          issuer,
		Policy:          AllowAllPolicy{},
		TTLFunc:         func(string) time.Duration { return 2 * time.Minute },
		Tenants:         policyTenants{"strict": "enforce", "loose": "off", "legacy": "strictest", "unset": ""},
		InsecureCookies: true,
		Logger:          zap.NewNop(),
	})

	tests := []struct {
		tenant string
		req    TokenRequest
		want   string
	}{
		{"strict", TokenRequest{Audience: "wallet-engine", TAC: "r"}, "enforce"},
		{"strict", TokenRequest{Audience: "wallet-engine", Pseudonymous: true}, "enforce"},
		{"strict", TokenRequest{Audience: "wallet-engine", TAC: "r", Anonymous: true}, "enforce"},
		{"loose", TokenRequest{Audience: "wallet-engine", TAC: "r"}, "off"},
		{"legacy", TokenRequest{Audience: "wallet-engine", TAC: "r"}, "notify"},
		{"unset", TokenRequest{Audience: "wallet-engine", TAC: "r"}, ""},
		{"broken", TokenRequest{Audience: "wallet-engine", TAC: "r"}, "enforce"},
		{"missing", TokenRequest{Audience: "wallet-engine", TAC: "r"}, "enforce"},
	}
	for i, tt := range tests {
		jti := "sess-" + tt.tenant + string(rune('a'+i))
		_ = store.Create(context.Background(), &Session{
			JTI: jti, UserID: "user-1", TenantID: tt.tenant, MaxTAC: TAC("rwli"), ACR: "urn:siros:acr:passkey",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		})
		body, _ := json.Marshal(tt.req)
		req := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookieInsecure, Value: jti})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("tenant %s %+v: status %d: %s", tt.tenant, tt.req, w.Code, w.Body.String())
		}
		var resp TokenResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		claims, err := issuer.ParseAndVerify(resp.AccessToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		if claims.TenantID != tt.tenant || claims.RegistrationPolicyMode != tt.want {
			t.Errorf("tenant %s %+v: token tenant_id %q, registration_policy_mode %q, want %q",
				tt.tenant, tt.req, claims.TenantID, claims.RegistrationPolicyMode, tt.want)
		}
	}
}

// TestASModule_TokenCarriesRegistrationPolicyMode checks that the module's
// /auth/token route reads the registration policy mode through the module's
// tenant lookup.
func TestASModule_TokenCarriesRegistrationPolicyMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.ASConfig{
		SigningKeyPath:  writeTestSigningKey(t, t.TempDir()),
		Issuer:          "https://as.example.com",
		ExternalURL:     "https://as.example.com",
		InsecureCookies: true,
	}
	cfg.SetDefaults()
	jwtCfg := &config.JWTConfig{Secret: "test-secret-that-is-at-least-32-bytes!", Issuer: "test-issuer"}

	m, err := NewASModule(context.Background(), cfg, jwtCfg, nil, memory.NewStore(), nil, nil, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m.Policy = AllowAllPolicy{}
	m.SetTenantLookup(policyTenants{"strict": "enforce"})
	router := gin.New()
	m.RegisterRoutes(router.Group("/auth"))

	_ = m.Sessions.Create(context.Background(), &Session{
		JTI: "sess-1", UserID: "user-1", TenantID: "strict", MaxTAC: TAC("rwl"),
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	body, _ := json.Marshal(TokenRequest{Audience: "wallet-backend", TAC: "r"})
	req := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookieInsecure, Value: "sess-1"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp TokenResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	claims, err := m.TokenIssuer.ParseAndVerify(resp.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	if claims.RegistrationPolicyMode != "enforce" {
		t.Errorf("registration_policy_mode = %q, want enforce", claims.RegistrationPolicyMode)
	}
}
