package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/gin-gonic/gin"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/pkg/authz"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// tenantWithRegistrationPolicy returns a lookup holding the test tenant with
// the given stored registration policy mode.
func tenantWithRegistrationPolicy(mode string) *mockTenantLookup {
	return &mockTenantLookup{tenants: map[domain.TenantID]*domain.Tenant{
		"test-tenant": {
			ID:          "test-tenant",
			TrustConfig: domain.TrustConfig{RegistrationPolicyMode: domain.RegistrationPolicyMode(mode)},
		},
	}}
}

// evaluateBody is a /v1/evaluate request for the given action.
func evaluateBody(action string) string {
	return `{"subject":{"type":"key","id":"https://verifier.example.com"},` +
		`"resource":{"type":"jwk","id":"https://verifier.example.com","key":[{"kty":"EC"}]},` +
		`"action":{"name":"` + action + `"}}`
}

// postEvaluate sends body to /v1/evaluate and returns the decoded response.
func postEvaluate(t *testing.T, router *gin.Engine, body string) map[string]interface{} {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/evaluate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var got map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, w.Body.String())
	}
	return got
}

// TestEvaluate_RegistrationPolicyMode checks that a verifier evaluation
// carries the tenant's registration policy mode in the response context,
// next to the PDP's own context members.
func TestEvaluate_RegistrationPolicyMode(t *testing.T) {
	tests := []struct {
		name   string
		stored string
		action string
		want   interface{} // nil: member absent
	}{
		{"enforce", "enforce", "credential-verifier", "enforce"},
		{"notify", "notify", "credential-verifier", "notify"},
		{"off", "off", "credential-verifier", "off"},
		{"unknown stored value reads as notify", "strict", "credential-verifier", "notify"},
		{"tenant without a setting", "", "credential-verifier", nil},
		{"issuer evaluation", "enforce", "credential-issuer", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pdp := &pdpCapture{}
			_, router, pdpServer := setupAuthZENProxyHandlerWithTenants(t, &mockAuthorizer{allowAll: true}, pdp.handler(t), tenantWithRegistrationPolicy(tt.stored))
			defer pdpServer.Close()

			got := postEvaluate(t, router, evaluateBody(tt.action))
			if got["decision"] != true {
				t.Errorf("decision = %v, want true", got["decision"])
			}
			ctxMember, _ := got["context"].(map[string]interface{})
			if !reflect.DeepEqual(ctxMember["registration_policy_mode"], tt.want) {
				t.Errorf("context.registration_policy_mode = %#v, want %#v", ctxMember["registration_policy_mode"], tt.want)
			}
			if ctxMember["id"] != "d1" || !reflect.DeepEqual(ctxMember["verifier_ids"], wantVerifierIDs) {
				t.Errorf("PDP context members were not relayed: %v", ctxMember)
			}
		})
	}
}

// TestEvaluate_RegistrationPolicyMode_PDPWithoutContext checks that the mode
// is delivered when the PDP's response has no context, and that a
// registration_policy_mode sent by the PDP is replaced by the tenant's.
func TestEvaluate_RegistrationPolicyMode_PDPWithoutContext(t *testing.T) {
	for _, reply := range []string{
		`{"decision":false}`,
		`{"decision":false,"context":{"registration_policy_mode":"off"}}`,
	} {
		pdp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(reply))
		})
		_, router, pdpServer := setupAuthZENProxyHandlerWithTenants(t, &mockAuthorizer{allowAll: true}, pdp, tenantWithRegistrationPolicy("enforce"))

		got := postEvaluate(t, router, evaluateBody("credential-verifier"))
		if got["decision"] != false {
			t.Errorf("PDP reply %s: decision = %v, want false", reply, got["decision"])
		}
		ctxMember, _ := got["context"].(map[string]interface{})
		if ctxMember["registration_policy_mode"] != "enforce" {
			t.Errorf("PDP reply %s: context.registration_policy_mode = %v, want enforce", reply, ctxMember["registration_policy_mode"])
		}
		pdpServer.Close()
	}
}

// TestEvaluate_RegistrationPolicyMode_TenantLookupFailure checks that with
// fail_open_on_tenant_lookup_error a verifier evaluation whose tenant cannot
// be read carries "enforce".
func TestEvaluate_RegistrationPolicyMode_TenantLookupFailure(t *testing.T) {
	pdp := &pdpCapture{}
	pdpServer := httptest.NewServer(pdp.handler(t))
	defer pdpServer.Close()

	cfg := &config.AuthZENProxyConfig{Enabled: true, PDPURL: pdpServer.URL, Timeout: 30, FailOpenOnTenantLookupError: true}
	lookup := &mockTenantLookup{err: fmt.Errorf("database connection failed")}
	handler := NewAuthZENProxyHandler(cfg, &mockAuthorizer{allowAll: true}, lookup, nil, nil, http.DefaultClient, http.DefaultClient, zap.NewNop())
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("tenant_id", "test-tenant"); c.Next() })
	router.POST("/v1/evaluate", handler.Evaluate)

	got := postEvaluate(t, router, evaluateBody("credential-verifier"))
	ctxMember, _ := got["context"].(map[string]interface{})
	if ctxMember["registration_policy_mode"] != "enforce" {
		t.Errorf("context.registration_policy_mode = %v, want enforce", ctxMember["registration_policy_mode"])
	}
}

// TestEvaluate_RelaysRegistrationCertificateAndQuery checks that the request
// context members a verifier evaluation carries for the registration check,
// wrprc (a compact JWS of several kilobytes) and query (the DCQL query),
// reach the PDP: the JWS byte for byte, the query as the same JSON value.
func TestEvaluate_RelaysRegistrationCertificateAndQuery(t *testing.T) {
	wrprc := "eyJ0eXAiOiJyYy13cnArand0In0." + strings.Repeat("QUJDRA", 2000) + "." + strings.Repeat("c2ln", 22)
	query := `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},` +
		`"claims":[{"path":["given_name"]},{"path":["address","street_address"]},{"path":["nationalities",null]}]}],` +
		`"credential_sets":[{"options":[["pid"]],"required":true}]}`

	var received []byte
	pdp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":true}`))
	})
	// SPOCP authorization with the wallet's production rules, as deployed.
	authorizer, err := authz.NewSPOCPAuthorizer(&authz.SPOCPConfig{DefaultRules: authz.ProductionWalletRules()}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	_, router, pdpServer := setupAuthZENProxyHandler(t, authorizer, pdp)
	defer pdpServer.Close()

	body := `{"subject":{"type":"key","id":"https://verifier.example.com"},` +
		`"resource":{"type":"x5c","id":"https://verifier.example.com","key":["MIIB"]},` +
		`"action":{"name":"credential-verifier"},` +
		`"context":{"wrprc":"` + wrprc + `","query":` + query + `}}`
	postEvaluate(t, router, body)

	var sent struct {
		Context map[string]interface{} `json:"context"`
	}
	if err := json.Unmarshal(received, &sent); err != nil {
		t.Fatalf("PDP received unparsable body: %v", err)
	}
	if sent.Context["wrprc"] != wrprc {
		t.Errorf("context.wrprc reached the PDP changed (%d bytes sent)", len(wrprc))
	}
	var wantQuery interface{}
	if err := json.Unmarshal([]byte(query), &wantQuery); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sent.Context["query"], wantQuery) {
		t.Errorf("context.query reached the PDP changed\n got: %v\nwant: %v", sent.Context["query"], wantQuery)
	}
}
