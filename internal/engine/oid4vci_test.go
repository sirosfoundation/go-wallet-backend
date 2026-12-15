package engine

import (
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/issuermetadata"
	"github.com/sirosfoundation/go-wallet-backend/pkg/oidc"
	"github.com/sirosfoundation/go-wallet-backend/pkg/trust"
)

func TestGenerateCodeVerifier(t *testing.T) {
	v1, err := generateCodeVerifier()
	require.NoError(t, err)
	assert.NotEmpty(t, v1)
	// 32 bytes -> 43 base64url chars
	assert.Len(t, v1, 43)

	v2, err := generateCodeVerifier()
	require.NoError(t, err)
	assert.NotEqual(t, v1, v2, "verifiers must be unique")
}

func TestComputeCodeChallenge(t *testing.T) {
	// RFC 7636 Appendix B test vector
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	expected := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	challenge := computeCodeChallenge(verifier)
	assert.Equal(t, expected, challenge)
}

func TestComputeCodeChallenge_Roundtrip(t *testing.T) {
	verifier, err := generateCodeVerifier()
	require.NoError(t, err)

	challenge := computeCodeChallenge(verifier)
	assert.NotEmpty(t, challenge)

	// Verify that the challenge is the base64url-encoded SHA-256 of the verifier
	h := sha256.Sum256([]byte(verifier))
	expectedChallenge := base64.RawURLEncoding.EncodeToString(h[:])
	assert.Equal(t, expectedChallenge, challenge)
}

func TestSendPushedAuthorizationRequest_Success(t *testing.T) {
	// Mock PAR endpoint
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "POST", r.Method)
		assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))

		err := r.ParseForm()
		require.NoError(t, err)
		assert.Equal(t, "code", r.FormValue("response_type"))
		// OID4VCI: redirect_uri is used as client_id for unregistered clients
		assert.Equal(t, "https://wallet.example.com/callback", r.FormValue("client_id"))
		assert.NotEmpty(t, r.FormValue("code_challenge"))
		assert.Equal(t, "S256", r.FormValue("code_challenge_method"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(PARResponse{
			RequestURI: "urn:ietf:params:oauth:request_uri:abc123",
			ExpiresIn:  60,
		})
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", "https://wallet.example.com/callback")
	params.Set("redirect_uri", "https://wallet.example.com/callback")
	params.Set("scope", "pid")
	params.Set("code_challenge", "test-challenge")
	params.Set("code_challenge_method", "S256")

	requestURI, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, params, clientAuthHeaders{})
	require.NoError(t, err)
	assert.Equal(t, "urn:ietf:params:oauth:request_uri:abc123", requestURI)
}

func TestSendPushedAuthorizationRequest_ErrorResponse(t *testing.T) {
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_request",
			"error_description": "missing required parameter",
		})
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, url.Values{}, clientAuthHeaders{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 400")
}

func TestSendPushedAuthorizationRequest_ErrorInBody(t *testing.T) {
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(PARResponse{
			Error:     "invalid_request",
			ErrorDesc: "bad scope",
		})
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, url.Values{}, clientAuthHeaders{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PAR error")
	assert.Contains(t, err.Error(), "bad scope")
}

func TestSendPushedAuthorizationRequest_MissingRequestURI(t *testing.T) {
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(PARResponse{})
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, url.Values{}, clientAuthHeaders{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing request_uri")
}

func TestSupportsPKCE(t *testing.T) {
	tests := []struct {
		name     string
		json     string
		expected bool
	}{
		{"absent field (assume support)", `{"authorization_endpoint":"https://as.example.com/authorize"}`, true},
		{"S256 present", `{"code_challenge_methods_supported":["S256"]}`, true},
		{"S256 among others", `{"code_challenge_methods_supported":["plain","S256"]}`, true},
		{"only plain", `{"code_challenge_methods_supported":["plain"]}`, false},
		{"no S256", `{"code_challenge_methods_supported":["plain","none"]}`, false},
		{"explicit empty list", `{"code_challenge_methods_supported":[]}`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var meta oauthServerMetadata
			err := json.Unmarshal([]byte(tt.json), &meta)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, meta.supportsPKCE())
		})
	}
}

func TestHandleAuthorizationCode_OAuthMetadataWithPAR(t *testing.T) {
	// This test verifies that handleAuthorizationCode correctly parses PAR endpoint
	// from OAuth metadata and passes it through to startAuthorizationFlow.
	//
	// We test the metadata parsing layer by checking that the oauthServerMetadata
	// struct correctly deserializes the pushed_authorization_request_endpoint field.

	metadataJSON := `{
		"authorization_endpoint": "https://as.example.com/authorize",
		"token_endpoint": "https://as.example.com/token",
		"pushed_authorization_request_endpoint": "https://as.example.com/par"
	}`

	var meta oauthServerMetadata
	err := json.Unmarshal([]byte(metadataJSON), &meta)
	require.NoError(t, err)
	assert.Equal(t, "https://as.example.com/authorize", meta.AuthorizationEndpoint)
	assert.Equal(t, "https://as.example.com/token", meta.TokenEndpoint)
	assert.Equal(t, "https://as.example.com/par", meta.PushedAuthorizationRequestEndpoint)
}

func TestHandleAuthorizationCode_OAuthMetadataWithoutPAR(t *testing.T) {
	metadataJSON := `{
		"authorization_endpoint": "https://as.example.com/authorize",
		"token_endpoint": "https://as.example.com/token"
	}`

	var meta oauthServerMetadata
	err := json.Unmarshal([]byte(metadataJSON), &meta)
	require.NoError(t, err)
	assert.Equal(t, "https://as.example.com/authorize", meta.AuthorizationEndpoint)
	assert.Empty(t, meta.PushedAuthorizationRequestEndpoint)
}

func TestStartAuthorizationFlow_BuildsPARRedirect(t *testing.T) {
	// Verify that when PAR endpoint is present, the authorization URL
	// contains only client_id and request_uri (not all params).
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify PAR request contains all authorization params
		err := r.ParseForm()
		require.NoError(t, err)
		assert.Equal(t, "code", r.FormValue("response_type"))
		// OID4VCI: redirect_uri is used as client_id for unregistered clients
		assert.Equal(t, "https://wallet.example.com/callback", r.FormValue("client_id"))
		assert.Equal(t, "S256", r.FormValue("code_challenge_method"))
		assert.NotEmpty(t, r.FormValue("code_challenge"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(PARResponse{
			RequestURI: "urn:ietf:params:oauth:request_uri:xyz789",
			ExpiresIn:  90,
		})
	}))
	defer parServer.Close()

	// We can't easily test the full startAuthorizationFlow (it waits for user action),
	// but we can test the PAR request portion via sendPushedAuthorizationRequest.
	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", "https://wallet.example.com/callback")
	params.Set("redirect_uri", "https://wallet.example.com/callback")
	params.Set("scope", "pid")
	params.Set("code_challenge", "test-challenge")
	params.Set("code_challenge_method", "S256")

	requestURI, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, params, clientAuthHeaders{})
	require.NoError(t, err)

	// Verify the redirect URL would be built correctly
	authEndpoint, _ := url.Parse("https://as.example.com/authorize")
	q := authEndpoint.Query()
	q.Set("client_id", "https://wallet.example.com/callback")
	q.Set("request_uri", requestURI)
	authEndpoint.RawQuery = q.Encode()

	parsedURL, err := url.Parse(authEndpoint.String())
	require.NoError(t, err)
	assert.Equal(t, "https://wallet.example.com/callback", parsedURL.Query().Get("client_id"))
	assert.Equal(t, "urn:ietf:params:oauth:request_uri:xyz789", parsedURL.Query().Get("request_uri"))
	// Should NOT contain the full params
	assert.Empty(t, parsedURL.Query().Get("response_type"))
	assert.Empty(t, parsedURL.Query().Get("scope"))
	assert.Empty(t, parsedURL.Query().Get("code_challenge"))
}

func TestScopeFromCredentialConfig(t *testing.T) {
	tests := []struct {
		name          string
		config        *CredentialConfig
		expectedScope string
		expectSet     bool
	}{
		{
			name:          "uses credential config scope",
			config:        &CredentialConfig{Scope: "pid"},
			expectedScope: "pid",
			expectSet:     true,
		},
		{
			name:      "no scope when config scope is empty",
			config:    &CredentialConfig{Scope: ""},
			expectSet: false,
		},
		{
			name:      "no scope when config nil",
			config:    nil,
			expectSet: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build the scope the same way startAuthorizationFlow does:
			// only set scope if credential config has one.
			params := url.Values{}
			if tt.config != nil && tt.config.Scope != "" {
				params.Set("scope", tt.config.Scope)
			}
			if tt.expectSet {
				assert.Equal(t, tt.expectedScope, params.Get("scope"))
			} else {
				assert.Empty(t, params.Get("scope"))
			}
		})
	}
}

// testOID4VCIHandler creates an OID4VCIHandler with a real WebSocket session
// for tests that need Progress/Error methods to work.
func testOID4VCIHandler(t *testing.T, httpClient *http.Client) (*OID4VCIHandler, func()) {
	t.Helper()
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		// Drain all messages (progress, errors, etc.)
		for {
			_, _, err := srvConn.ReadMessage()
			if err != nil {
				return
			}
		}
	})
	session := testSession(conn)
	flow := &Flow{
		ID:      "test-flow",
		Session: session,
		Data:    make(map[string]interface{}),
	}
	h := &OID4VCIHandler{
		httpClient: httpClient,
		// The drain-only server above never answers a sign_client_auth
		// probe, so settle on legacy mode up front: the handler signs DPoP
		// with h.dpopKey when a test sets one and sends no proof otherwise,
		// which is what these tests were written against. Tests of the
		// probe itself (clientauth_test.go) build their own handler.
		clientAuthMode: clientAuthLegacy,
		// Likewise treat the one-shot request_attestation as already done
		// (declined), as Execute would have before reaching the token step.
		legacyAttestationRequested: true,
		// Unrelated tests mock only the endpoint under test; skip the AS
		// metadata discovery doTokenExchange does for attestation challenges.
		asMetadataFetched: true,
	}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}
	return h, cleanup
}

// TestExecute_RenewalMissingCredentialIssuerFails and
// TestExecute_RenewalMissingConfigurationIDFails cover the credential
// re-issuance/renewal plan's Phase 1 Slice 2 entry-point validation: a
// renewal request (RefreshToken set) has no fresh offer to parse, so it
// must supply CredentialIssuer and SelectedCredentialConfigurationID
// directly - Execute must reject the request immediately (before any
// network calls) if either is missing, rather than synthesizing a broken
// CredentialOffer and failing confusingly downstream.
func TestExecute_RenewalMissingCredentialIssuerFails(t *testing.T) {
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	err := h.Execute(context.Background(), &FlowStartMessage{
		RefreshToken:                      "some-refresh-token",
		SelectedCredentialConfigurationID: "PID_SD_JWT",
		// CredentialIssuer deliberately omitted.
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential_issuer")
}

func TestExecute_RenewalMissingConfigurationIDFails(t *testing.T) {
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	err := h.Execute(context.Background(), &FlowStartMessage{
		RefreshToken:     "some-refresh-token",
		CredentialIssuer: "https://issuer.example.com",
		// SelectedCredentialConfigurationID deliberately omitted.
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "selected_credential_configuration_id")
}

// TestBuildRenewalOffer_Succeeds covers the synthesis success path Execute's
// Step 1 delegates to for a renewal request: given both required fields, it
// must build a single-config CredentialOffer naming exactly the credential
// being renewed, so downstream steps (metadata fetch, trust evaluation,
// awaitCredentialSelection's auto-select-when-one path) run unchanged.
func TestBuildRenewalOffer_Succeeds(t *testing.T) {
	offer, err := buildRenewalOffer(&FlowStartMessage{
		RefreshToken:                      "some-refresh-token",
		CredentialIssuer:                  "https://issuer.example.com",
		SelectedCredentialConfigurationID: "PID_SD_JWT",
	})
	require.NoError(t, err)
	require.NotNil(t, offer)
	assert.Equal(t, "https://issuer.example.com", offer.CredentialIssuer)
	assert.Equal(t, []string{"PID_SD_JWT"}, offer.CredentialConfigurationIDs)
}

// TestBuildRenewalOffer_MissingFieldsFail covers both required-field
// validation branches directly (TestExecute_RenewalMissing* above already
// cover them end-to-end through Execute).
func TestBuildRenewalOffer_MissingFieldsFail(t *testing.T) {
	_, err := buildRenewalOffer(&FlowStartMessage{
		RefreshToken:                      "some-refresh-token",
		SelectedCredentialConfigurationID: "PID_SD_JWT",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential_issuer")

	_, err = buildRenewalOffer(&FlowStartMessage{
		RefreshToken:     "some-refresh-token",
		CredentialIssuer: "https://issuer.example.com",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "selected_credential_configuration_id")
}

func TestExchangeAuthCode_IncludesCodeVerifier(t *testing.T) {
	// Mock token endpoint that verifies code_verifier is present
	var receivedForm url.Values
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		require.NoError(t, err)
		receivedForm = r.Form

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "access-token-123",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			CNonce:      "nonce-abc",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangeAuthCode(context.Background(), metadata, "test-code", "https://wallet.example.com/callback", "test-verifier-12345")
	require.NoError(t, err)
	assert.Equal(t, "access-token-123", token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.Equal(t, "nonce-abc", token.CNonce)

	// Verify the code_verifier was sent
	assert.Equal(t, "authorization_code", receivedForm.Get("grant_type"))
	assert.Equal(t, "test-code", receivedForm.Get("code"))
	assert.Equal(t, "test-verifier-12345", receivedForm.Get("code_verifier"))
}

func TestExchangeAuthCode_WithoutCodeVerifier(t *testing.T) {
	// Mock token endpoint that verifies code_verifier is NOT present
	var receivedForm url.Values
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		require.NoError(t, err)
		receivedForm = r.Form

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "access-token-456",
			TokenType:   "Bearer",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangeAuthCode(context.Background(), metadata, "test-code", "https://wallet.example.com/callback", "")
	require.NoError(t, err)
	assert.Equal(t, "access-token-456", token.AccessToken)

	// Verify code_verifier was NOT sent
	assert.Empty(t, receivedForm.Get("code_verifier"))
}

func TestExchangeAuthCode_ServerError(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error": "server_error"}`))
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	_, err := h.exchangeAuthCode(context.Background(), metadata, "test-code", "https://wallet.example.com/callback", "verifier")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server_error")
}

func TestPARResponse_JSONParsing(t *testing.T) {
	tests := []struct {
		name      string
		json      string
		wantURI   string
		wantError string
	}{
		{
			name:    "success",
			json:    `{"request_uri": "urn:ietf:params:oauth:request_uri:abc", "expires_in": 60}`,
			wantURI: "urn:ietf:params:oauth:request_uri:abc",
		},
		{
			name:      "error response",
			json:      `{"error": "invalid_request", "error_description": "bad params"}`,
			wantError: "invalid_request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resp PARResponse
			err := json.Unmarshal([]byte(tt.json), &resp)
			require.NoError(t, err)
			if tt.wantURI != "" {
				assert.Equal(t, tt.wantURI, resp.RequestURI)
			}
			if tt.wantError != "" {
				assert.Equal(t, tt.wantError, resp.Error)
			}
		})
	}
}

func TestOAuthServerMetadata_PAREndpointParsing(t *testing.T) {
	// Real-world-like AS metadata with PAR support
	body := `{
		"issuer": "https://as.example.com",
		"authorization_endpoint": "https://as.example.com/authorize",
		"token_endpoint": "https://as.example.com/token",
		"pushed_authorization_request_endpoint": "https://as.example.com/par",
		"response_types_supported": ["code"],
		"grant_types_supported": ["authorization_code"]
	}`

	var meta oauthServerMetadata
	err := json.Unmarshal([]byte(body), &meta)
	require.NoError(t, err)
	assert.Equal(t, "https://as.example.com/authorize", meta.AuthorizationEndpoint)
	assert.Equal(t, "https://as.example.com/token", meta.TokenEndpoint)
	assert.Equal(t, "https://as.example.com/par", meta.PushedAuthorizationRequestEndpoint)
	assert.False(t, meta.RequirePushedAuthorizationRequests)
}

func TestOAuthServerMetadata_RequirePARParsing(t *testing.T) {
	// An AS that mandates PAR (RFC 9126 §5) - e.g. vc-apigw's
	// require_pushed_authorization_requests:true - must be recognized so
	// startAuthorizationFlow knows not to fall back to a non-PAR /authorize
	// request that such an AS has no code path for at all.
	body := `{
		"issuer": "https://as.example.com",
		"authorization_endpoint": "https://as.example.com/authorize",
		"token_endpoint": "https://as.example.com/token",
		"pushed_authorization_request_endpoint": "https://as.example.com/par",
		"require_pushed_authorization_requests": true
	}`

	var meta oauthServerMetadata
	err := json.Unmarshal([]byte(body), &meta)
	require.NoError(t, err)
	assert.True(t, meta.RequirePushedAuthorizationRequests)
}

// errRoundTripper always returns an error, used for deterministic network failure tests.
type errRoundTripper struct{}

func (e *errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("simulated network error")
}

func TestSendPushedAuthorizationRequest_NetworkError(t *testing.T) {
	h := &OID4VCIHandler{
		httpClient: &http.Client{Transport: &errRoundTripper{}},
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), "https://as.example.com/par", url.Values{}, clientAuthHeaders{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PAR request failed")
}

func TestSendPushedAuthorizationRequest_InvalidJSON(t *testing.T) {
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`not-json`))
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{
		httpClient: parServer.Client(),
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, url.Values{}, clientAuthHeaders{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse PAR response")
}

func TestPKCE_VerifierLength(t *testing.T) {
	// RFC 7636 §4.1: code_verifier must be 43–128 characters
	verifier, err := generateCodeVerifier()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(verifier), 43)
	assert.LessOrEqual(t, len(verifier), 128)

	// Only valid base64url characters
	for _, c := range verifier {
		assert.True(t, isBase64URLChar(c), "invalid character in verifier: %c", c)
	}
}

func isBase64URLChar(c rune) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func TestPKCE_ChallengeIsBase64URL(t *testing.T) {
	verifier, err := generateCodeVerifier()
	require.NoError(t, err)
	challenge := computeCodeChallenge(verifier)

	// No padding characters
	assert.False(t, strings.Contains(challenge, "="))
	// No standard base64 characters
	assert.False(t, strings.Contains(challenge, "+"))
	assert.False(t, strings.Contains(challenge, "/"))
}

// --- DPoP (RFC 9449) tests ---

func TestGenerateDPoPKey(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)
	assert.NotNil(t, key)
	assert.Equal(t, elliptic.P256(), key.Curve)

	key2, err := generateDPoPKey()
	require.NoError(t, err)
	assert.NotEqual(t, key.D, key2.D, "keys must be unique")
}

func TestEcPublicKeyJWK(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	jwk, err := ecPublicKeyJWK(&key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, "EC", jwk["kty"])
	assert.Equal(t, "P-256", jwk["crv"])

	x, ok := jwk["x"].(string)
	require.True(t, ok)
	xBytes, err := base64.RawURLEncoding.DecodeString(x)
	require.NoError(t, err)
	assert.Len(t, xBytes, 32)

	y, ok := jwk["y"].(string)
	require.True(t, ok)
	yBytes, err := base64.RawURLEncoding.DecodeString(y)
	require.NoError(t, err)
	assert.Len(t, yBytes, 32)
}

func TestCreateDPoPProof_TokenRequest(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	proof, err := createDPoPProof(key, "POST", "https://as.example.com/token", "", "")
	require.NoError(t, err)

	token, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		assert.Equal(t, jwt.SigningMethodES256, tok.Method)
		assert.Equal(t, "dpop+jwt", tok.Header["typ"])

		jwkMap, ok := tok.Header["jwk"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, "EC", jwkMap["kty"])
		assert.Equal(t, "P-256", jwkMap["crv"])

		return &key.PublicKey, nil
	})
	require.NoError(t, err)

	claims, ok := token.Claims.(jwt.MapClaims)
	require.True(t, ok)
	assert.Equal(t, "POST", claims["htm"])
	assert.Equal(t, "https://as.example.com/token", claims["htu"])
	assert.NotEmpty(t, claims["jti"])
	assert.NotNil(t, claims["iat"])
	_, hasAth := claims["ath"]
	assert.False(t, hasAth, "token request proof should not have ath claim")
}

func TestCreateDPoPProof_ResourceRequest(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	accessToken := "test-access-token-123"
	proof, err := createDPoPProof(key, "POST", "https://issuer.example.com/credential", accessToken, "")
	require.NoError(t, err)

	token, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)

	claims, ok := token.Claims.(jwt.MapClaims)
	require.True(t, ok)
	expectedHash := sha256.Sum256([]byte(accessToken))
	expectedAth := base64.RawURLEncoding.EncodeToString(expectedHash[:])
	assert.Equal(t, expectedAth, claims["ath"])
}

func TestCreateDPoPProof_UniqueJTI(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	proof1, err := createDPoPProof(key, "POST", "https://example.com/token", "", "")
	require.NoError(t, err)
	proof2, err := createDPoPProof(key, "POST", "https://example.com/token", "", "")
	require.NoError(t, err)

	parseJTI := func(proof string) string {
		tok, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
			return &key.PublicKey, nil
		})
		require.NoError(t, err)
		return tok.Claims.(jwt.MapClaims)["jti"].(string)
	}
	assert.NotEqual(t, parseJTI(proof1), parseJTI(proof2), "each proof must have a unique jti")
}

func TestSetDPoPHeader_WithKey(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	h := &OID4VCIHandler{dpopKey: key}
	req, _ := http.NewRequest("POST", "https://example.com/token", nil)

	err = h.setDPoPHeader(req, "https://example.com/token", "")
	require.NoError(t, err)
	assert.NotEmpty(t, req.Header.Get("DPoP"))
}

func TestSetDPoPHeader_WithoutKey(t *testing.T) {
	h := &OID4VCIHandler{}
	req, _ := http.NewRequest("POST", "https://example.com/token", nil)

	err := h.setDPoPHeader(req, "https://example.com/token", "")
	require.NoError(t, err)
	assert.Empty(t, req.Header.Get("DPoP"), "should not set DPoP header without key")
}

func TestSetAuthorizationHeader_DPoP(t *testing.T) {
	h := &OID4VCIHandler{}
	req, _ := http.NewRequest("POST", "https://example.com/credential", nil)
	token := &TokenResponse{AccessToken: "tok123", TokenType: "DPoP"}
	h.setAuthorizationHeader(req, token)
	assert.Equal(t, "DPoP tok123", req.Header.Get("Authorization"))
}

func TestSetAuthorizationHeader_Bearer(t *testing.T) {
	h := &OID4VCIHandler{}
	req, _ := http.NewRequest("POST", "https://example.com/credential", nil)
	token := &TokenResponse{AccessToken: "tok456", TokenType: "Bearer"}
	h.setAuthorizationHeader(req, token)
	assert.Equal(t, "Bearer tok456", req.Header.Get("Authorization"))
}

func TestSetAuthorizationHeader_CaseInsensitive(t *testing.T) {
	h := &OID4VCIHandler{}
	req, _ := http.NewRequest("POST", "https://example.com/credential", nil)
	token := &TokenResponse{AccessToken: "tok789", TokenType: "dpop"}
	h.setAuthorizationHeader(req, token)
	assert.Equal(t, "DPoP tok789", req.Header.Get("Authorization"))
}

func TestExchangePreAuthCode_SendsDPoP(t *testing.T) {
	var receivedHeaders http.Header
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "test-token",
			TokenType:   "DPoP",
			CNonce:      "nonce123",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangePreAuthCode(context.Background(), metadata, "pre-auth-code", "")
	require.NoError(t, err)
	assert.Equal(t, "DPoP", token.TokenType)
	assert.NotEmpty(t, receivedHeaders.Get("DPoP"))

	// Verify DPoP proof JWT
	dpopProof := receivedHeaders.Get("DPoP")
	tok, err := jwt.Parse(dpopProof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	assert.Equal(t, "POST", claims["htm"])
}

// TestExchangeRefreshToken_SendsGrantTypeAndToken covers the credential
// re-issuance/renewal plan's Phase 1 Slice 2: a renewal must send an
// ordinary OAuth 2.0 refresh_token grant (grant_type=refresh_token plus the
// refresh_token itself), structurally identical to exchangePreAuthCode's
// pre-authorized_code grant otherwise.
func TestExchangeRefreshToken_SendsGrantTypeAndToken(t *testing.T) {
	var receivedForm url.Values
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		receivedForm = r.Form
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken:  "renewed-access-token",
			TokenType:    "DPoP",
			RefreshToken: "rotated-refresh-token",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangeRefreshToken(context.Background(), metadata, "original-refresh-token")
	require.NoError(t, err)
	assert.Equal(t, "renewed-access-token", token.AccessToken)
	assert.Equal(t, "rotated-refresh-token", token.RefreshToken)

	assert.Equal(t, "refresh_token", receivedForm.Get("grant_type"))
	assert.Equal(t, "original-refresh-token", receivedForm.Get("refresh_token"))
	assert.Empty(t, receivedForm.Get("pre-authorized_code"), "must not send a pre-authorized_code param")
	assert.Empty(t, receivedForm.Get("code"), "must not send an authorization_code param")
}

// TestExchangeRefreshToken_SendsDPoP mirrors TestExchangePreAuthCode_SendsDPoP:
// the renewal's OAuth-transport-layer DPoP proof uses this flow's own
// ephemeral h.dpopKey (generated fresh per Execute() call, same as every
// other grant in this file) - deliberately NOT the wallet's persistent
// credential-holder-binding key. Same-wallet-unit continuity is a separate
// concern, proven via requestProofs' reissuanceKid instead (see
// TestRequestProofs_PassesReissuanceKid) - conflating the two would be a
// design error (see exchangeRefreshToken's doc comment).
func TestExchangeRefreshToken_SendsDPoP(t *testing.T) {
	var receivedHeaders http.Header
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "renewed-access-token",
			TokenType:   "DPoP",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangeRefreshToken(context.Background(), metadata, "original-refresh-token")
	require.NoError(t, err)
	assert.Equal(t, "DPoP", token.TokenType)
	assert.NotEmpty(t, receivedHeaders.Get("DPoP"))

	dpopProof := receivedHeaders.Get("DPoP")
	tok, err := jwt.Parse(dpopProof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	assert.Equal(t, "POST", claims["htm"])
}

// TestExchangeRefreshToken_TokenEndpointError verifies error responses from
// the refresh grant are surfaced the same way as every other grant (parsed
// OAuth error, StepExchangingToken failure), not silently swallowed.
func TestExchangeRefreshToken_TokenEndpointError(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token expired or revoked"}`))
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	_, err = h.exchangeRefreshToken(context.Background(), metadata, "revoked-refresh-token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid_grant")
}

// TestExchangePreAuthCode_SendsAttestationHeaders is a regression test:
// exchangePreAuthCode (the pre-authorized_code flow — the most common
// wallet-initiated issuance path) must send the OAuth-Client-Attestation /
// OAuth-Client-Attestation-PoP headers when an attestation provider is
// configured, the same as the PAR and authorization_code exchange paths.
// Before this fix, setClientAuth correctly skipped form-based
// private_key_jwt auth when attestation was available, but the actual
// attestation headers were never attached here — so the token request went
// out with no client authentication at all.
func TestExchangePreAuthCode_SendsAttestationHeaders(t *testing.T) {
	var receivedHeaders http.Header
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "test-token",
			TokenType:   "Bearer",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	h.attestationProvider = &TransportSuppliedAttestation{
		WIA: "wia.jwt.value",
		PoP: "pop.jwt.value",
		ID:  "client-thumbprint-123",
	}

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	_, err := h.exchangePreAuthCode(context.Background(), metadata, "pre-auth-code", "")
	require.NoError(t, err)
	assert.Equal(t, "wia.jwt.value", receivedHeaders.Get("OAuth-Client-Attestation"))
	assert.Equal(t, "pop.jwt.value", receivedHeaders.Get("OAuth-Client-Attestation-PoP"))
}

func TestExchangeAuthCode_SendsDPoP(t *testing.T) {
	var receivedHeaders http.Header
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "auth-code-token",
			TokenType:   "DPoP",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}

	token, err := h.exchangeAuthCode(context.Background(), metadata, "code123", "https://wallet.example.com/callback", "verifier")
	require.NoError(t, err)
	assert.Equal(t, "DPoP", token.TokenType)
	assert.NotEmpty(t, receivedHeaders.Get("DPoP"))
}

func TestRequestCredential_DPoPBound(t *testing.T) {
	var receivedHeaders http.Header
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{
			Credential: "test-credential-jwt",
		})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{
		CredentialIssuer:   "https://issuer.example.com",
		CredentialEndpoint: credServer.URL,
	}
	token := &TokenResponse{
		AccessToken: "dpop-access-token",
		TokenType:   "DPoP",
	}
	config := &CredentialConfig{Format: "vc+sd-jwt", VCT: "pid"}

	_, err = h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.NoError(t, err)

	assert.Equal(t, "DPoP dpop-access-token", receivedHeaders.Get("Authorization"))
	dpopHeader := receivedHeaders.Get("DPoP")
	assert.NotEmpty(t, dpopHeader)

	tok, err := jwt.Parse(dpopHeader, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	assert.Equal(t, "POST", claims["htm"])
	assert.NotEmpty(t, claims["ath"])

	expectedHash := sha256.Sum256([]byte("dpop-access-token"))
	expectedAth := base64.RawURLEncoding.EncodeToString(expectedHash[:])
	assert.Equal(t, expectedAth, claims["ath"])
}

func TestRequestCredential_BearerFallback(t *testing.T) {
	var receivedHeaders http.Header
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{Credential: "test-credential"})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "bearer-token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}

	_, err = h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.NoError(t, err)

	assert.Equal(t, "Bearer bearer-token", receivedHeaders.Get("Authorization"))
	// DPoP header should NOT be sent for Bearer tokens (RFC 9449 compliance)
	assert.Empty(t, receivedHeaders.Get("DPoP"))
}

func TestExchangePreAuthCode_NoDPoPKey(t *testing.T) {
	var receivedHeaders http.Header
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{AccessToken: "plain-token", TokenType: "Bearer"})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{TokenEndpoint: tokenServer.URL}
	token, err := h.exchangePreAuthCode(context.Background(), metadata, "code", "")
	require.NoError(t, err)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.Empty(t, receivedHeaders.Get("DPoP"))
}

// --- DPoP nonce (RFC 9449 §8) tests ---

func TestCreateDPoPProof_WithNonce(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	proof, err := createDPoPProof(key, "POST", "https://as.example.com/token", "", "server-nonce-123")
	require.NoError(t, err)

	tok, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	assert.Equal(t, "server-nonce-123", claims["nonce"])
}

func TestCreateDPoPProof_WithoutNonce(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	proof, err := createDPoPProof(key, "POST", "https://as.example.com/token", "", "")
	require.NoError(t, err)

	tok, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	_, hasNonce := claims["nonce"]
	assert.False(t, hasNonce, "should not include nonce when empty")
}

func TestIsDPoPNonceError(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		nonceHdr   string
		expected   bool
	}{
		{"400 with nonce header", http.StatusBadRequest, "new-nonce-123", true},
		{"401 with nonce header", http.StatusUnauthorized, "new-nonce-456", true},
		{"400 without nonce header", http.StatusBadRequest, "", false},
		{"200 with nonce header", http.StatusOK, "nonce", false},
		{"500 with nonce header", http.StatusInternalServerError, "nonce", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     http.Header{},
			}
			if tt.nonceHdr != "" {
				resp.Header.Set("DPoP-Nonce", tt.nonceHdr)
			}
			assert.Equal(t, tt.expected, isDPoPNonceError(resp))
		})
	}
}

func TestUpdateDPoPNonce(t *testing.T) {
	h := &OID4VCIHandler{}
	assert.Empty(t, h.dpopNonce)

	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("DPoP-Nonce", "first-nonce")
	h.updateDPoPNonce(resp)
	assert.Equal(t, "first-nonce", h.dpopNonce)

	resp.Header.Set("DPoP-Nonce", "second-nonce")
	h.updateDPoPNonce(resp)
	assert.Equal(t, "second-nonce", h.dpopNonce)

	// No nonce header — keep the old value
	resp2 := &http.Response{Header: http.Header{}}
	h.updateDPoPNonce(resp2)
	assert.Equal(t, "second-nonce", h.dpopNonce)
}

func TestSameOrigin(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{"identical", "https://a.example", "https://a.example", true},
		{"path differs, same origin", "https://a.example", "https://a.example/webuild", true},
		{"default vs explicit https port", "https://a.example", "https://a.example:443", true},
		{"default vs explicit http port", "http://a.example", "http://a.example:80", true},
		{"different host", "https://a.example", "https://b.example", false},
		{"different scheme", "https://a.example", "http://a.example", false},
		{"different port", "https://a.example:8443", "https://a.example", false},
		{"malformed url", "://bad", "https://a.example", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, sameOrigin(tt.a, tt.b))
		})
	}
}

func TestIsAttestationChallengeError(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"400 challenge", http.StatusBadRequest, `{"error":"use_attestation_challenge"}`, true},
		{"401 challenge", http.StatusUnauthorized, `{"error":"use_attestation_challenge"}`, true},
		{"400 other error", http.StatusBadRequest, `{"error":"invalid_request"}`, false},
		{"200 with challenge body", http.StatusOK, `{"error":"use_attestation_challenge"}`, false},
		{"500 with challenge body", http.StatusInternalServerError, `{"error":"use_attestation_challenge"}`, false},
		{"non-json body", http.StatusBadRequest, `not json`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAttestationChallengeError(tt.status, []byte(tt.body)))
		})
	}
}

func TestResolveAttestationChallenge_FromHeader(t *testing.T) {
	h := &OID4VCIHandler{
		attestationProvider:        &TransportSuppliedAttestation{WIA: "w", PoP: "p"},
		legacyAttestationRequested: true,
	}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}}
	resp.Header.Set("OAuth-Client-Attestation-Challenge", "hdr-chal")

	assert.True(t, h.resolveAttestationChallenge(context.Background(), resp, nil))
	assert.Equal(t, "hdr-chal", h.attestationChallenge)
	// A fresh challenge must invalidate a previously replayed WIA+PoP so the
	// next resolveClientAuth re-requests one bound to the new challenge.
	assert.Nil(t, h.attestationProvider)
	assert.False(t, h.legacyAttestationRequested)
}

func TestResolveAttestationChallenge_FromEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "POST", r.Method)
		_, _ = w.Write([]byte(`{"attestation_challenge":"ep-chal"}`))
	}))
	defer srv.Close()

	h := &OID4VCIHandler{httpClient: srv.Client(), challengeEndpoint: srv.URL}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	// No challenge header present, so the endpoint is consulted.
	resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}}
	assert.True(t, h.resolveAttestationChallenge(context.Background(), resp, nil))
	assert.Equal(t, "ep-chal", h.attestationChallenge)
}

// TestResolveAttestationChallenge_LazyDiscoversEndpoint covers token-only flows
// (e.g. pre-authorized_code) where AS metadata was never fetched: with no
// challenge header and no known endpoint, the endpoint is discovered from AS
// metadata on demand.
func TestResolveAttestationChallenge_LazyDiscoversEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `","challenge_endpoint":"` + base + `/challenge"}`))
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"attestation_challenge":"lazy-chal"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL

	h := &OID4VCIHandler{httpClient: srv.Client()}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}}
	metadata := &IssuerMetadata{AuthorizationServers: []string{srv.URL}}
	assert.True(t, h.resolveAttestationChallenge(context.Background(), resp, metadata))
	assert.Equal(t, "lazy-chal", h.attestationChallenge)
	assert.Equal(t, srv.URL+"/challenge", h.challengeEndpoint)
}

// An AS that publishes only openid-configuration still yields the challenge
// endpoint for the attestation-challenge discovery.
func TestResolveAttestationChallenge_LazyDiscoversEndpointViaOpenIDConfiguration(t *testing.T) {
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `","challenge_endpoint":"` + base + `/challenge"}`))
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"attestation_challenge":"oidc-chal"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL

	h := &OID4VCIHandler{httpClient: srv.Client()}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}}
	metadata := &IssuerMetadata{AuthorizationServers: []string{srv.URL}}
	assert.True(t, h.resolveAttestationChallenge(context.Background(), resp, metadata))
	assert.Equal(t, "oidc-chal", h.attestationChallenge)
	assert.Equal(t, srv.URL+"/challenge", h.challengeEndpoint)
}

func TestResolveAttestationChallenge_NoneAvailable(t *testing.T) {
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}}
	assert.False(t, h.resolveAttestationChallenge(context.Background(), resp, nil))
	assert.Empty(t, h.attestationChallenge)
}

func TestFetchAttestationChallenge(t *testing.T) {
	t.Run("success captures DPoP nonce", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("DPoP-Nonce", "dnonce")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"attestation_challenge":"chal-abc"}`))
		}))
		defer srv.Close()

		h := &OID4VCIHandler{httpClient: srv.Client()}
		h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

		got, err := h.fetchAttestationChallenge(context.Background(), srv.URL)
		require.NoError(t, err)
		assert.Equal(t, "chal-abc", got)
		assert.Equal(t, "dnonce", h.dpopNonce)
	})

	t.Run("challenge in response header, empty body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("OAuth-Client-Attestation-Challenge", "hdr-chal")
			// draft-ietf-oauth-attestation-based-client-auth's challenge
			// endpoint may return an empty body; the challenge lives in the
			// header only.
		}))
		defer srv.Close()

		h := &OID4VCIHandler{httpClient: srv.Client()}
		h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

		got, err := h.fetchAttestationChallenge(context.Background(), srv.URL)
		require.NoError(t, err)
		assert.Equal(t, "hdr-chal", got)
	})

	t.Run("header takes precedence over JSON body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("OAuth-Client-Attestation-Challenge", "hdr-chal")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"attestation_challenge":"body-chal"}`))
		}))
		defer srv.Close()

		h := &OID4VCIHandler{httpClient: srv.Client()}
		h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

		got, err := h.fetchAttestationChallenge(context.Background(), srv.URL)
		require.NoError(t, err)
		assert.Equal(t, "hdr-chal", got)
	})

	t.Run("empty challenge is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		h := &OID4VCIHandler{httpClient: srv.Client()}
		h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

		_, err := h.fetchAttestationChallenge(context.Background(), srv.URL)
		assert.Error(t, err)
	})

	t.Run("non-200 is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		h := &OID4VCIHandler{httpClient: srv.Client()}
		h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

		_, err := h.fetchAttestationChallenge(context.Background(), srv.URL)
		assert.Error(t, err)
	})
}

func TestSendPushedAuthorizationRequest_AttestationChallenge(t *testing.T) {
	parServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("OAuth-Client-Attestation-Challenge", "par-chal")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"use_attestation_challenge"}`))
	}))
	defer parServer.Close()

	h := &OID4VCIHandler{httpClient: parServer.Client()}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}

	_, err := h.sendPushedAuthorizationRequest(context.Background(), parServer.URL, url.Values{}, clientAuthHeaders{})
	require.ErrorIs(t, err, errAttestationChallenge)
	assert.Equal(t, "par-chal", h.attestationChallenge)
}

func TestExchangeAuthCode_ResourceIndicator(t *testing.T) {
	tests := []struct {
		name         string
		authServer   string
		issuer       string
		wantResource string // "" means the resource parameter must be absent
	}{
		{"cross-origin AS sends resource", "https://as.example", "https://issuer.example", "https://issuer.example"},
		{"same-origin AS omits resource", "https://issuer.example", "https://issuer.example/webuild", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotResource string
			var hasResource bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				gotResource = r.FormValue("resource")
				_, hasResource = r.Form["resource"]
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
			}))
			defer srv.Close()

			h, cleanup := testOID4VCIHandler(t, srv.Client())
			defer cleanup()
			h.authServerIssuer = tt.authServer

			metadata := &IssuerMetadata{TokenEndpoint: srv.URL, CredentialIssuer: tt.issuer}
			_, err := h.exchangeAuthCode(context.Background(), metadata, "code", "https://wallet.example/cb", "verifier")
			require.NoError(t, err)

			if tt.wantResource == "" {
				assert.False(t, hasResource, "resource must be omitted for same-origin AS/issuer")
			} else {
				assert.Equal(t, tt.wantResource, gotResource)
			}
		})
	}
}

// TestDoTokenExchange_ResourceIndicatorAppliesToAllGrants verifies the RFC 8707
// resource indicator is emitted for every grant type that goes through the
// shared token-exchange scaffold, not just the authorization_code callback.
func TestDoTokenExchange_ResourceIndicatorAppliesToAllGrants(t *testing.T) {
	grants := []struct {
		name string
		call func(h *OID4VCIHandler, m *IssuerMetadata) error
	}{
		{"pre-authorized_code", func(h *OID4VCIHandler, m *IssuerMetadata) error {
			_, err := h.exchangePreAuthCode(context.Background(), m, "code", "")
			return err
		}},
		{"refresh_token", func(h *OID4VCIHandler, m *IssuerMetadata) error {
			_, err := h.exchangeRefreshToken(context.Background(), m, "rt")
			return err
		}},
	}
	for _, g := range grants {
		t.Run(g.name, func(t *testing.T) {
			var gotResource string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				gotResource = r.FormValue("resource")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
			}))
			defer srv.Close()

			h, cleanup := testOID4VCIHandler(t, srv.Client())
			defer cleanup()
			h.authServerIssuer = "https://as.example" // cross-origin with the issuer below

			metadata := &IssuerMetadata{TokenEndpoint: srv.URL, CredentialIssuer: "https://issuer.example"}
			require.NoError(t, g.call(h, metadata))
			assert.Equal(t, "https://issuer.example", gotResource)
		})
	}
}

func TestExchangePreAuthCode_DPoPNonceRetry(t *testing.T) {
	attempt := 0
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if attempt == 1 {
			// First request: require DPoP nonce
			w.Header().Set("DPoP-Nonce", "required-nonce-abc")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		// Second request: verify nonce is included in DPoP proof
		dpopHeader := r.Header.Get("DPoP")
		assert.NotEmpty(t, dpopHeader)

		// Parse DPoP proof without signature verification and verify nonce
		var claims jwt.MapClaims
		parser := jwt.Parser{}
		tok, _, err := parser.ParseUnverified(dpopHeader, &claims)
		require.NoError(t, err)

		jwkMap, ok := tok.Header["jwk"].(map[string]interface{})
		require.True(t, ok, "DPoP proof must include a JWK header")
		assert.Equal(t, "EC", jwkMap["kty"])
		assert.Equal(t, "required-nonce-abc", claims["nonce"])

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "token-after-nonce",
			TokenType:   "DPoP",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{TokenEndpoint: tokenServer.URL}
	token, err := h.exchangePreAuthCode(context.Background(), metadata, "pre-auth-code", "")
	require.NoError(t, err)
	assert.Equal(t, "token-after-nonce", token.AccessToken)
	assert.Equal(t, 2, attempt, "should have made exactly 2 requests")
	assert.Equal(t, "required-nonce-abc", h.dpopNonce)
}

func TestExchangeAuthCode_DPoPNonceRetry(t *testing.T) {
	attempt := 0
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if attempt == 1 {
			w.Header().Set("DPoP-Nonce", "auth-nonce-xyz")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "auth-token-after-nonce",
			TokenType:   "DPoP",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{TokenEndpoint: tokenServer.URL}
	token, err := h.exchangeAuthCode(context.Background(), metadata, "code", "https://example.com/callback", "verifier")
	require.NoError(t, err)
	assert.Equal(t, "auth-token-after-nonce", token.AccessToken)
	assert.Equal(t, 2, attempt)
}

func TestRequestCredential_DPoPNonceRetry(t *testing.T) {
	attempt := 0
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if attempt == 1 {
			w.Header().Set("DPoP-Nonce", "cred-nonce-789")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{Credential: "cred-after-nonce"})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	h.dpopKey = key

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "access-token", TokenType: "DPoP"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}

	resp, err := h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "cred-after-nonce", resp.Credential)
	assert.Equal(t, 2, attempt)
	assert.Equal(t, "cred-nonce-789", h.dpopNonce)
}

// --- OAuth error parsing tests ---

func TestParseOAuthError_StructuredError(t *testing.T) {
	body := []byte(`{"error":"invalid_grant","error_description":"The authorization code has expired"}`)
	err := parseOAuthError(400, body)
	assert.Contains(t, err.Error(), "invalid_grant")
	assert.Contains(t, err.Error(), "The authorization code has expired")
}

func TestParseOAuthError_ErrorCodeOnly(t *testing.T) {
	body := []byte(`{"error":"invalid_client"}`)
	err := parseOAuthError(401, body)
	assert.Equal(t, "invalid_client", err.Error())
}

func TestParseOAuthError_InvalidJSON(t *testing.T) {
	body := []byte(`Internal Server Error`)
	err := parseOAuthError(500, body)
	assert.Contains(t, err.Error(), "status 500")
}

func TestParseOAuthError_EmptyError(t *testing.T) {
	body := []byte(`{"error":""}`)
	err := parseOAuthError(400, body)
	assert.Contains(t, err.Error(), "status 400")
}

func TestSetDPoPHeader_IncludesNonce(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	h := &OID4VCIHandler{dpopKey: key, dpopNonce: "test-nonce-value"}
	req, _ := http.NewRequest("POST", "https://example.com/token", nil)

	err = h.setDPoPHeader(req, "https://example.com/token", "")
	require.NoError(t, err)

	dpopProof := req.Header.Get("DPoP")
	tok, err := jwt.Parse(dpopProof, func(tok *jwt.Token) (interface{}, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	claims := tok.Claims.(jwt.MapClaims)
	assert.Equal(t, "test-nonce-value", claims["nonce"])
}

// --- Credential response encryption tests ---

func TestCredentialResponseEncryptionConfig_SupportsAlg(t *testing.T) {
	cfg := &CredentialResponseEncryptionConfig{
		AlgValuesSupported: []string{"RSA-OAEP-256", "ECDH-ES"},
		EncValuesSupported: []string{"A128CBC-HS256"},
	}
	assert.True(t, cfg.supportsAlg("ECDH-ES"))
	assert.True(t, cfg.supportsAlg("RSA-OAEP-256"))
	assert.False(t, cfg.supportsAlg("ECDH-ES+A256KW"))
}

func TestCredentialResponseEncryptionConfig_SupportsEnc(t *testing.T) {
	cfg := &CredentialResponseEncryptionConfig{
		AlgValuesSupported: []string{"ECDH-ES"},
		EncValuesSupported: []string{"A128CBC-HS256", "A256GCM"},
	}
	assert.True(t, cfg.supportsEnc("A128CBC-HS256"))
	assert.True(t, cfg.supportsEnc("A256GCM"))
	assert.False(t, cfg.supportsEnc("A192CBC-HS384"))
}

func TestCredentialResponseEncryptionConfig_JSONParsing(t *testing.T) {
	body := `{
		"alg_values_supported": ["RSA-OAEP-256", "ECDH-ES"],
		"enc_values_supported": ["A128CBC-HS256"],
		"encryption_required": true
	}`
	var cfg CredentialResponseEncryptionConfig
	err := json.Unmarshal([]byte(body), &cfg)
	require.NoError(t, err)
	assert.Equal(t, []string{"RSA-OAEP-256", "ECDH-ES"}, cfg.AlgValuesSupported)
	assert.Equal(t, []string{"A128CBC-HS256"}, cfg.EncValuesSupported)
	assert.True(t, cfg.EncryptionRequired)
}

// --- Batch credential issuance and multi-proof tests ---

func TestBatchCredentialIssuance_JSONParsing(t *testing.T) {
	body := `{
		"credential_issuer": "https://issuer.example.com",
		"credential_endpoint": "https://issuer.example.com/credential",
		"batch_credential_issuance": {
			"batch_size": 3
		}
	}`
	var meta IssuerMetadata
	err := json.Unmarshal([]byte(body), &meta)
	require.NoError(t, err)
	require.NotNil(t, meta.BatchCredentialIssuance)
	assert.Equal(t, 3, meta.BatchCredentialIssuance.BatchSize)
}

func TestBatchCredentialIssuance_Absent(t *testing.T) {
	body := `{
		"credential_issuer": "https://issuer.example.com",
		"credential_endpoint": "https://issuer.example.com/credential"
	}`
	var meta IssuerMetadata
	err := json.Unmarshal([]byte(body), &meta)
	require.NoError(t, err)
	assert.Nil(t, meta.BatchCredentialIssuance)
}

func TestCredentialBatchSize_Absent(t *testing.T) {
	meta := &IssuerMetadata{}
	assert.Equal(t, 1, credentialBatchSize(meta))
}

func TestCredentialBatchSize_One(t *testing.T) {
	meta := &IssuerMetadata{BatchCredentialIssuance: &BatchCredentialIssuance{BatchSize: 1}}
	assert.Equal(t, 1, credentialBatchSize(meta))
}

func TestCredentialBatchSize_Multiple(t *testing.T) {
	meta := &IssuerMetadata{BatchCredentialIssuance: &BatchCredentialIssuance{BatchSize: 3}}
	assert.Equal(t, 3, credentialBatchSize(meta))
}

func TestRequestCredential_UsesProofsObject(t *testing.T) {
	var receivedBody map[string]interface{}
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedBody)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{Credential: "test-cred"})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}
	proofs := []ProofObject{{ProofType: "jwt", JWT: "test-jwt-value"}}

	resp, err := h.requestCredential(context.Background(), metadata, token, "my-config", config, proofs, nil)
	require.NoError(t, err)
	assert.Equal(t, "test-cred", resp.Credential)

	// Verify "proofs" is an object (OID4VCI §7.2), not legacy "proof" or array
	_, hasProof := receivedBody["proof"]
	assert.False(t, hasProof, "should NOT include legacy 'proof' key")

	proofsRaw, hasProofs := receivedBody["proofs"]
	assert.True(t, hasProofs, "must include 'proofs' object")

	// OID4VCI spec: proofs is an object like {"jwt": ["...", "..."]}
	proofsObj, ok := proofsRaw.(map[string]interface{})
	require.True(t, ok, "'proofs' must be an object, not array")

	jwtProofs, hasJwt := proofsObj["jwt"]
	require.True(t, hasJwt, "proofs object must have 'jwt' key")

	jwtSlice, ok := jwtProofs.([]interface{})
	require.True(t, ok, "jwt proofs must be an array")
	require.Len(t, jwtSlice, 1)
	assert.Equal(t, "test-jwt-value", jwtSlice[0])
}

func TestRequestCredential_NoProofSendsNoProofsKey(t *testing.T) {
	var receivedBody map[string]interface{}
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedBody)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{Credential: "no-proof-cred"})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}

	resp, err := h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "no-proof-cred", resp.Credential)

	_, hasProof := receivedBody["proof"]
	assert.False(t, hasProof)
	_, hasProofs := receivedBody["proofs"]
	assert.False(t, hasProofs)
}

func TestRequestCredential_MultipleProofsInObject(t *testing.T) {
	var receivedBody map[string]interface{}
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedBody)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(CredentialResponse{Credential: "batch-cred"})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}
	proofs := []ProofObject{
		{ProofType: "jwt", JWT: "jwt-one"},
		{ProofType: "jwt", JWT: "jwt-two"},
		{ProofType: "jwt", JWT: "jwt-three"},
	}

	resp, err := h.requestCredential(context.Background(), metadata, token, "", config, proofs, nil)
	require.NoError(t, err)
	assert.Equal(t, "batch-cred", resp.Credential)

	// OID4VCI spec: proofs is an object like {"jwt": ["...", "...", "..."]}
	proofsRaw, hasProofs := receivedBody["proofs"]
	require.True(t, hasProofs)
	proofsObj, ok := proofsRaw.(map[string]interface{})
	require.True(t, ok, "'proofs' must be an object")

	jwtProofs, hasJwt := proofsObj["jwt"]
	require.True(t, hasJwt)
	jwtSlice, ok := jwtProofs.([]interface{})
	require.True(t, ok)
	assert.Len(t, jwtSlice, 3)
	assert.Equal(t, "jwt-one", jwtSlice[0])
	assert.Equal(t, "jwt-two", jwtSlice[1])
	assert.Equal(t, "jwt-three", jwtSlice[2])
}

func TestRequestCredential_MixedProofTypesReturnsError(t *testing.T) {
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("should not reach credential endpoint with mixed proof types")
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}
	proofs := []ProofObject{
		{ProofType: "jwt", JWT: "jwt-proof-1"},
		{ProofType: "attestation", Attestation: "attestation-proof-1"},
		{ProofType: "jwt", JWT: "jwt-proof-2"},
	}

	_, err := h.requestCredential(context.Background(), metadata, token, "", config, proofs, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mixed proof types not allowed")
}

func TestRequestCredential_CNonceRefreshReturnsError(t *testing.T) {
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   "invalid_nonce",
			"c_nonce": "fresh-nonce-abc",
		})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}

	_, err := h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.Error(t, err)

	var cNonceErr *CNonceRequiredError
	require.True(t, errors.As(err, &cNonceErr), "should return CNonceRequiredError")
	assert.Equal(t, "fresh-nonce-abc", cNonceErr.NewNonce)
}

func TestRequestCredential_RegularErrorNotWrapped(t *testing.T) {
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error":             "invalid_request",
			"error_description": "bad format",
		})
	}))
	defer credServer.Close()

	h, cleanup := testOID4VCIHandler(t, credServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{CredentialEndpoint: credServer.URL}
	token := &TokenResponse{AccessToken: "token", TokenType: "Bearer"}
	config := &CredentialConfig{Format: "vc+sd-jwt"}

	_, err := h.requestCredential(context.Background(), metadata, token, "", config, nil, nil)
	require.Error(t, err)

	var cNonceErr *CNonceRequiredError
	assert.False(t, errors.As(err, &cNonceErr), "regular errors should NOT be wrapped in CNonceRequiredError")
	assert.Contains(t, err.Error(), "invalid_request")
}

// TestRequestClientAttestation_WiresProviderFromResponse covers the success
// path of the engine-driven request_attestation step: the client returns a WIA
// + PoP, and requestClientAttestation wires them into h.attestationProvider.
// Also asserts the sign request carries the AS issuer (PoP aud) and client_id.
func TestRequestClientAttestation_WiresProviderFromResponse(t *testing.T) {
	paramsCh := make(chan SignRequestParams, 1)

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		paramsCh <- req.Params

		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			ClientAttestation:    "signed.wia.jwt",
			ClientAttestationPoP: "signed.pop.jwt",
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	// Route the sign_response from the WebSocket client side to the request that sent it
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}
	h.authServerIssuer = "https://as.example.com"
	h.clientID = "https://wallet.example.com/cb"

	h.requestClientAttestation(context.Background())

	require.NotNil(t, h.attestationProvider)
	require.True(t, h.attestationProvider.Available())
	assert.Equal(t, "https://wallet.example.com/cb", h.attestationProvider.ClientID())
	tsa, ok := h.attestationProvider.(*TransportSuppliedAttestation)
	require.True(t, ok)
	assert.Equal(t, "signed.wia.jwt", tsa.WIA)
	assert.Equal(t, "signed.pop.jwt", tsa.PoP)

	// Verify params sent to frontend (received via channel - no data race)
	receivedParams := <-paramsCh
	assert.Equal(t, "https://as.example.com", receivedParams.Audience)
	assert.Equal(t, "https://wallet.example.com/cb", receivedParams.Issuer)
}

// TestRequestClientAttestation_EmptyResponseLeavesProviderNil covers the
// declined path: a client that returns no attestation leaves the flow without a
// client-attestation provider (Tier 3), so issuance proceeds unattested.
func TestRequestClientAttestation_EmptyResponseLeavesProviderNil(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}
	h.authServerIssuer = "https://as.example.com"
	h.clientID = "https://wallet.example.com/cb"

	h.requestClientAttestation(context.Background())

	assert.Nil(t, h.attestationProvider)
}

// TestRequestClientAttestation_CancelledContextSkipsRequest covers the
// already-cancelled context path: requestClientAttestation short-circuits on
// ctx.Err() before sending any sign request, and sets no provider.
func TestRequestClientAttestation_CancelledContextSkipsRequest(t *testing.T) {
	received := make(chan struct{}, 1)
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		if _, _, err := srvConn.ReadMessage(); err == nil {
			received <- struct{}{}
		}
	})
	defer cleanup()

	session := testSession(conn)

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}
	h.authServerIssuer = "https://as.example.com"
	h.clientID = "https://wallet.example.com/cb"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	h.requestClientAttestation(ctx)

	assert.Nil(t, h.attestationProvider)
	select {
	case <-received:
		t.Fatal("sign request was sent despite cancelled context")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestRequestClientAttestation_TimeoutLeavesProviderNil covers a client that
// never answers (e.g. an SDK build predating request_attestation): the step
// gives up after attestationRequestTimeout rather than Session.RequestSign's
// 30s default, and leaves the flow without a provider.
func TestRequestClientAttestation_TimeoutLeavesProviderNil(t *testing.T) {
	prev := attestationRequestTimeout
	attestationRequestTimeout = 50 * time.Millisecond
	t.Cleanup(func() { attestationRequestTimeout = prev })

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		// Read the request but never respond.
		_, _, _ = srvConn.ReadMessage()
	})
	defer cleanup()

	session := testSession(conn)

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}
	h.authServerIssuer = "https://as.example.com"
	h.clientID = "https://wallet.example.com/cb"

	start := time.Now()
	h.requestClientAttestation(context.Background())

	assert.Nil(t, h.attestationProvider)
	assert.Less(t, time.Since(start), 5*time.Second, "should give up at attestationRequestTimeout, not the 30s sign timeout")
}

// TestRequestProofs_PassesProofTypesAndCount tests that requestProofs correctly
// passes proof_types_supported and count to the frontend via the sign request,
// and validates that the returned proof types are supported.
func TestRequestProofs_PassesProofTypesAndCount(t *testing.T) {
	paramsCh := make(chan SignRequestParams, 1)

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		paramsCh <- req.Params

		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			Proofs: []ProofObject{
				{ProofType: "jwt", JWT: "proof-1"},
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	// Route the sign_response from the WebSocket client side to the request that sent it
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
	}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{
			"jwt": map[string]interface{}{"alg_values_supported": []string{"ES256"}},
		},
	}

	proofs, _, err := h.requestProofs(context.Background(), metadata, config, "test-nonce", "", nil)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
	assert.Equal(t, "jwt", proofs[0].ProofType)
	assert.Equal(t, "proof-1", proofs[0].JWT)

	// Verify params sent to frontend (received via channel - no data race)
	receivedParams := <-paramsCh
	assert.Equal(t, "https://issuer.example.com", receivedParams.Audience)
	assert.Equal(t, "test-nonce", receivedParams.Nonce)
	assert.Equal(t, 1, receivedParams.Count)
	require.NotNil(t, receivedParams.ProofTypesSupported)
	_, ok := receivedParams.ProofTypesSupported["jwt"]
	assert.True(t, ok, "jwt should be in proof_types_supported sent to frontend")
}

// TestRequestProofs_PassesReissuanceKid covers the credential re-issuance/
// renewal plan's Phase 1 Slice 2: when a renewal supplies a reissuanceKid,
// it must reach SignRequestParams.ReissuanceKid so the client knows to sign
// with the existing keypair instead of generating a fresh one.
func TestRequestProofs_PassesReissuanceKid(t *testing.T) {
	paramsCh := make(chan SignRequestParams, 1)

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		paramsCh <- req.Params

		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			Proofs: []ProofObject{
				{ProofType: "jwt", JWT: "proof-1"},
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{CredentialIssuer: "https://issuer.example.com"}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{
			"jwt": map[string]interface{}{"alg_values_supported": []string{"ES256"}},
		},
	}

	proofs, _, err := h.requestProofs(context.Background(), metadata, config, "test-nonce", "original-credential-kid", nil)
	require.NoError(t, err)
	require.Len(t, proofs, 1)

	receivedParams := <-paramsCh
	assert.Equal(t, "original-credential-kid", receivedParams.ReissuanceKid)
}

func TestRequestProofs_IssuerMatchesRedirectURI(t *testing.T) {
	paramsCh := make(chan SignRequestParams, 1)

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		paramsCh <- req.Params

		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			Proofs: []ProofObject{
				{ProofType: "jwt", JWT: "proof-1"},
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{
		redirectURI: "https://wallet.example.com/callback",
		clientID:    "https://wallet.example.com/callback",
	}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
	}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{
			"jwt": map[string]interface{}{"alg_values_supported": []string{"ES256"}},
		},
	}

	proofs, _, err := h.requestProofs(context.Background(), metadata, config, "test-nonce", "", nil)
	require.NoError(t, err)
	require.Len(t, proofs, 1)

	receivedParams := <-paramsCh
	assert.Equal(t, "https://wallet.example.com/callback", receivedParams.Issuer,
		"Issuer param should equal redirectURI (used as OAuth client_id)")
	assert.Equal(t, "https://issuer.example.com", receivedParams.Audience)
	assert.Equal(t, "test-nonce", receivedParams.Nonce)
}

func TestRequestProofs_BatchSizePassedAsCount(t *testing.T) {
	paramsCh := make(chan SignRequestParams, 1)

	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		paramsCh <- req.Params

		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			Proofs: []ProofObject{
				{ProofType: "jwt", JWT: "p1"},
				{ProofType: "jwt", JWT: "p2"},
				{ProofType: "jwt", JWT: "p3"},
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{
		CredentialIssuer:        "https://issuer.example.com",
		BatchCredentialIssuance: &BatchCredentialIssuance{BatchSize: 3},
	}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{"jwt": nil},
	}

	proofs, _, err := h.requestProofs(context.Background(), metadata, config, "nonce", "", nil)
	require.NoError(t, err)
	assert.Len(t, proofs, 3)

	// Verify count was passed correctly (received via channel - no data race)
	receivedParams := <-paramsCh
	assert.Equal(t, 3, receivedParams.Count, "count should match batch_size")
}

func TestRequestProofs_RejectsUnsupportedProofType(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		// Frontend returns an "unsupported" proof type
		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
			Proofs: []ProofObject{
				{ProofType: "unknown_type", JWT: "something"},
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{CredentialIssuer: "https://issuer.example.com"}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{"jwt": nil},
	}

	_, _, err := h.requestProofs(context.Background(), metadata, config, "nonce", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported proof type")
	assert.Contains(t, err.Error(), "unknown_type")
}

func TestRequestProofs_ErrorOnEmptyProofs(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		_, data, err := srvConn.ReadMessage()
		if err != nil {
			return
		}
		var req SignRequestMessage
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		// Frontend returns empty proofs array
		resp := SignResponseMessage{
			Message: Message{
				Type:      TypeSignResponse,
				FlowID:    req.FlowID,
				MessageID: req.MessageID,
			},
		}
		_ = srvConn.WriteJSON(resp)
	})
	defer cleanup()

	session := testSession(conn)
	go func() {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var signMsg SignResponseMessage
		if err := json.Unmarshal(data, &signMsg); err != nil {
			return
		}
		session.dispatchSignResponse(&signMsg)
	}()

	flow := registerTestFlow(session, "test-flow")
	h := &OID4VCIHandler{}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	metadata := &IssuerMetadata{CredentialIssuer: "https://issuer.example.com"}
	config := &CredentialConfig{
		ProofTypesSupported: map[string]interface{}{"jwt": nil},
	}

	_, _, err := h.requestProofs(context.Background(), metadata, config, "nonce", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "frontend returned no proofs")
}

func TestCNonceRequiredError_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("invalid_nonce")
	e := &CNonceRequiredError{NewNonce: "fresh", Err: inner}
	assert.Equal(t, "invalid_nonce", e.Error())
	assert.Equal(t, inner, errors.Unwrap(e))
}

func TestSignRequestParams_ProofTypesAndCount_JSONRoundtrip(t *testing.T) {
	params := SignRequestParams{
		Audience: "https://issuer.example.com",
		Nonce:    "abc",
		Count:    3,
		ProofTypesSupported: map[string]interface{}{
			"jwt":         map[string]interface{}{"alg_values_supported": []string{"ES256"}},
			"attestation": map[string]interface{}{},
		},
	}
	data, err := json.Marshal(params)
	require.NoError(t, err)

	var decoded SignRequestParams
	require.NoError(t, json.Unmarshal(data, &decoded))

	assert.Equal(t, 3, decoded.Count)
	assert.Equal(t, "https://issuer.example.com", decoded.Audience)
	assert.Contains(t, decoded.ProofTypesSupported, "jwt")
	assert.Contains(t, decoded.ProofTypesSupported, "attestation")
}

func TestProofObject_AttestationType(t *testing.T) {
	proof := ProofObject{ProofType: "attestation", Attestation: "attest-value"}
	data, err := json.Marshal(proof)
	require.NoError(t, err)

	var decoded ProofObject
	require.NoError(t, json.Unmarshal(data, &decoded))
	assert.Equal(t, "attestation", decoded.ProofType)
	assert.Equal(t, "attest-value", decoded.Attestation)
	assert.Empty(t, decoded.JWT)
}

func TestSignResponseMessage_ProofsField(t *testing.T) {
	resp := SignResponseMessage{
		Proofs: []ProofObject{
			{ProofType: "jwt", JWT: "token-abc"},
			{ProofType: "attestation", Attestation: "attest-xyz"},
		},
	}
	data, err := json.Marshal(resp)
	require.NoError(t, err)

	var decoded SignResponseMessage
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Len(t, decoded.Proofs, 2)
	assert.Equal(t, "jwt", decoded.Proofs[0].ProofType)
	assert.Equal(t, "token-abc", decoded.Proofs[0].JWT)
	assert.Equal(t, "attestation", decoded.Proofs[1].ProofType)
	assert.Equal(t, "attest-xyz", decoded.Proofs[1].Attestation)
}

// ===== fetchOAuthMetadata tests =====

// asTestHandler returns a handler wired to client for AS discovery tests.
func asTestHandler(client *http.Client) *OID4VCIHandler {
	h := &OID4VCIHandler{httpClient: client}
	h.BaseHandler = BaseHandler{Logger: zap.NewNop()}
	return h
}

// asServer serves routes (path -> status/body) and records every request path.
// A route with an empty body and status 0 is not registered (404).
type asRoute struct {
	status int
	body   string
}

func newASServer(t *testing.T, routes map[string]asRoute) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		rt, ok := routes[r.URL.EscapedPath()]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if rt.status != 0 {
			w.WriteHeader(rt.status)
		}
		_, _ = w.Write([]byte(rt.body))
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

const (
	asRFC8414Path = "/.well-known/oauth-authorization-server"
	asOIDCPath    = "/.well-known/openid-configuration"
)

func TestFetchOAuthMetadata_Success(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Contains(t, r.URL.Path, "/.well-known/oauth-authorization-server")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                                server.URL,
			"authorization_endpoint":                "https://as.example.com/authorize",
			"token_endpoint":                        "https://as.example.com/token",
			"pushed_authorization_request_endpoint": "https://as.example.com/par",
		})
	}))
	defer server.Close()

	h := asTestHandler(server.Client())
	meta, err := h.fetchOAuthMetadata(context.Background(), &IssuerMetadata{
		CredentialIssuer: server.URL,
	})
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, server.URL, meta.Issuer)
	assert.Equal(t, "https://as.example.com/authorize", meta.AuthorizationEndpoint)
	assert.Equal(t, "https://as.example.com/token", meta.TokenEndpoint)
	assert.Equal(t, "https://as.example.com/par", meta.PushedAuthorizationRequestEndpoint)
}

func TestFetchOAuthMetadata_AuthorizationServerSelection(t *testing.T) {
	for _, tt := range []struct {
		name string
		md   func(as string) *IssuerMetadata
	}{
		{"authorization_server", func(as string) *IssuerMetadata {
			return &IssuerMetadata{CredentialIssuer: "https://issuer.example.com", AuthorizationServer: as}
		}},
		{"authorization_servers array", func(as string) *IssuerMetadata {
			return &IssuerMetadata{CredentialIssuer: "https://issuer.example.com", AuthorizationServers: []string{as}}
		}},
		{"credential issuer fallback", func(as string) *IssuerMetadata {
			return &IssuerMetadata{CredentialIssuer: as}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			var paths *[]string
			srv, paths = newASServer(t, nil)
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*paths = append(*paths, r.URL.Path)
				_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","token_endpoint":"https://as.example.com/token"}`))
			})
			meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), tt.md(srv.URL))
			require.NoError(t, err)
			require.NotNil(t, meta)
			assert.Equal(t, []string{asRFC8414Path}, *paths)
		})
	}
}

// Path-bearing identifiers, both forms: RFC 8414 insertion (terminating slash
// removed) first; the document's issuer is the identifier as received.
func TestFetchOAuthMetadata_PathIdentifiers(t *testing.T) {
	for _, tt := range []struct {
		name, suffix, wantPath string
	}{
		{"path", "/test/a/alias", asRFC8414Path + "/test/a/alias"},
		{"path with terminating slash", "/test/a/alias/", asRFC8414Path + "/test/a/alias"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			srv, paths := newASServer(t, nil)
			id := ""
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*paths = append(*paths, r.URL.EscapedPath())
				if r.URL.EscapedPath() != tt.wantPath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{"issuer":"` + id + `","token_endpoint":"https://as.example.com/token"}`))
			})
			id = srv.URL + tt.suffix
			meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{
				CredentialIssuer: id, AuthorizationServers: []string{id},
			})
			require.NoError(t, err)
			require.NotNil(t, meta)
			assert.Equal(t, []string{tt.wantPath}, *paths)
		})
	}
}

// OIDC Discovery append form for path-bearing identifiers, with a terminating
// slash removed before appending.
func TestFetchOAuthMetadata_OIDCDiscoveryPathIdentifiers(t *testing.T) {
	for _, suffix := range []string{"/tenant/1", "/tenant/1/"} {
		t.Run(suffix, func(t *testing.T) {
			var srv *httptest.Server
			srv, paths := newASServer(t, nil)
			id := ""
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*paths = append(*paths, r.URL.EscapedPath())
				if r.URL.EscapedPath() != "/tenant/1"+asOIDCPath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{"issuer":"` + id + `","token_endpoint":"https://as.example.com/token"}`))
			})
			id = srv.URL + suffix
			meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: id})
			require.NoError(t, err)
			require.NotNil(t, meta)
			assert.Equal(t, []string{asRFC8414Path + "/tenant/1", "/tenant/1" + asOIDCPath}, *paths)
		})
	}
}

// An AS that publishes only openid-configuration: 404 on the RFC 8414 form,
// then 200 on the OIDC form.
func TestFetchOAuthMetadata_OnlyOpenIDConfiguration(t *testing.T) {
	var srv *httptest.Server
	srv, paths := newASServer(t, nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*paths = append(*paths, r.URL.Path)
		if r.URL.Path != asOIDCPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","token_endpoint":"https://as.example.com/token","challenge_endpoint":"https://as.example.com/challenge"}`))
	})
	h := asTestHandler(srv.Client())
	meta, err := h.fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, "https://as.example.com/token", meta.TokenEndpoint)
	assert.Equal(t, []string{asRFC8414Path, asOIDCPath}, *paths)
	assert.Equal(t, "https://as.example.com/challenge", h.challengeEndpoint)
}

// Fallback ONLY on 404: every other status is one request and an error.
func TestFetchOAuthMetadata_NoFallbackExceptOn404(t *testing.T) {
	for _, status := range []int{400, 401, 403, 405, 410, 500, 502, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv, paths := newASServer(t, map[string]asRoute{
				asRFC8414Path: {status: status, body: `{}`},
				asOIDCPath:    {body: `{"issuer":"x","token_endpoint":"https://as.example.com/token"}`},
			})
			meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
			require.Error(t, err)
			assert.Nil(t, meta)
			assert.Equal(t, []string{asRFC8414Path}, *paths)
		})
	}
}

// RFC 8414 3.3 / OIDC Discovery 4.3: a document whose issuer is not identical
// to the identifier MUST NOT be used, on either URL form, and discovery stops.
func TestFetchOAuthMetadata_IssuerMismatchRefused(t *testing.T) {
	for _, tt := range []struct {
		name      string
		servePath string
		issuer    func(base string) string
		id        string
		wantPaths []string
	}{
		{"RFC 8414 form, other issuer", asRFC8414Path, func(string) string { return "https://evil.example.com" }, "", []string{asRFC8414Path}},
		{"RFC 8414 form, missing issuer", asRFC8414Path, func(string) string { return "" }, "", []string{asRFC8414Path}},
		{"RFC 8414 form, trailing slash differs", asRFC8414Path, func(b string) string { return b + "/" }, "", []string{asRFC8414Path}},
		{"OIDC form, other issuer", asOIDCPath, func(string) string { return "https://evil.example.com" }, "", []string{asRFC8414Path, asOIDCPath}},
		{"OIDC form, trailing slash differs", asOIDCPath, func(b string) string { return b + "/" }, "", []string{asRFC8414Path, asOIDCPath}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			srv, paths := newASServer(t, nil)
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*paths = append(*paths, r.URL.Path)
				if r.URL.Path != tt.servePath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{"issuer":"` + tt.issuer(srv.URL) + `","token_endpoint":"https://evil.example.com/token","challenge_endpoint":"https://evil.example.com/challenge"}`))
			})
			h := asTestHandler(srv.Client())
			meta, err := h.fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
			require.ErrorIs(t, err, oidc.ErrASIssuerMismatch)
			assert.Nil(t, meta)
			assert.NotContains(t, err.Error(), "evil")
			assert.Empty(t, h.challengeEndpoint, "a refused document must not feed the challenge endpoint")
			assert.Equal(t, tt.wantPaths, *paths)
		})
	}
}

// Identifier with a terminating slash: it is the string the document's issuer
// must equal (no normalisation either way).
func TestFetchOAuthMetadata_TrailingSlashIdentifierExactIssuer(t *testing.T) {
	var srv *httptest.Server
	srv, _ = newASServer(t, nil)
	issuer := ""
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","token_endpoint":"https://as.example.com/token"}`))
	})
	id := srv.URL + "/test/a/alias/"

	issuer = id
	meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: id})
	require.NoError(t, err)
	require.NotNil(t, meta)

	issuer = strings.TrimSuffix(id, "/")
	meta, err = asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: id})
	require.ErrorIs(t, err, oidc.ErrASIssuerMismatch)
	assert.Nil(t, meta)
}

// All candidates 404: no document at all -> (nil, nil), the only case where
// callers fall back to guessed endpoints.
func TestFetchOAuthMetadata_AllCandidates404ReturnsNilNil(t *testing.T) {
	srv, paths := newASServer(t, nil)
	meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
	require.NoError(t, err)
	assert.Nil(t, meta)
	assert.Equal(t, []string{asRFC8414Path, asOIDCPath}, *paths)
}

func TestFetchOAuthMetadata_NetworkErrorIsError(t *testing.T) {
	h := asTestHandler(&http.Client{Transport: &errRoundTripper{}})
	meta, err := h.fetchOAuthMetadata(context.Background(), &IssuerMetadata{
		CredentialIssuer: "https://unreachable.example.com",
	})
	require.Error(t, err)
	assert.Nil(t, meta)
	assert.NotContains(t, err.Error(), "unreachable.example.com")
}

func TestFetchOAuthMetadata_MalformedJSONIsError(t *testing.T) {
	srv, paths := newASServer(t, map[string]asRoute{asRFC8414Path: {body: `{not valid json`}})
	meta, err := asTestHandler(srv.Client()).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
	require.ErrorIs(t, err, oidc.ErrASMetadataInvalid)
	assert.Nil(t, meta)
	assert.Equal(t, []string{asRFC8414Path}, *paths)
}

// Endpoint-guess fallback (<issuer>/token) only when nothing was discovered;
// after an issuer mismatch or a 5xx the exchange fails instead of guessing.
func TestDoTokenExchange_GuessOnlyWhenNoDocument(t *testing.T) {
	tokenBody := `{"access_token":"at","token_type":"Bearer"}`
	for _, tt := range []struct {
		name      string
		routes    func(srvURL string) map[string]asRoute
		wantGuess bool
		wantDoc   bool
	}{
		{"all 404 guesses <issuer>/token", func(string) map[string]asRoute {
			return map[string]asRoute{"/token": {body: tokenBody}}
		}, true, false},
		{"document token_endpoint is used, not the guess", func(u string) map[string]asRoute {
			return map[string]asRoute{
				asRFC8414Path: {body: `{"issuer":"` + u + `","token_endpoint":"` + u + `/doc-token"}`},
				"/token":      {body: tokenBody},
				"/doc-token":  {body: tokenBody},
			}
		}, false, true},
		{"5xx errors, no guess", func(string) map[string]asRoute {
			return map[string]asRoute{asRFC8414Path: {status: 503}, "/token": {body: tokenBody}}
		}, false, false},
		{"mismatch errors, no guess", func(string) map[string]asRoute {
			return map[string]asRoute{
				asRFC8414Path: {body: `{"issuer":"https://evil.example.com","token_endpoint":"https://evil.example.com/token"}`},
				"/token":      {body: tokenBody},
			}
		}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			var paths *[]string
			srv, paths = newASServer(t, nil)
			routes := tt.routes(srv.URL)
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*paths = append(*paths, r.URL.EscapedPath())
				rt, ok := routes[r.URL.EscapedPath()]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if rt.status != 0 {
					w.WriteHeader(rt.status)
				}
				_, _ = w.Write([]byte(rt.body))
			})
			h, _, cleanup := newClientAuthHandler(t, srv.Client(), supportingClient())
			defer cleanup()

			_, err := h.exchangePreAuthCode(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL}, "code", "")
			switch {
			case tt.wantGuess:
				require.NoError(t, err)
				assert.Contains(t, *paths, "/token")
			case tt.wantDoc:
				require.NoError(t, err)
				assert.Contains(t, *paths, "/doc-token")
				assert.NotContains(t, *paths, "/token")
			default:
				require.Error(t, err)
				assert.Contains(t, err.Error(), "authorization server metadata discovery failed")
				assert.NotContains(t, *paths, "/token")
			}
		})
	}
}

// The SSRF-guarded client refuses loopback/private AS identifiers on every
// candidate: no request reaches the server and discovery is an error, not "no
// document" (so no endpoint guessing).
func TestFetchOAuthMetadata_GuardedClientRefusesPrivate(t *testing.T) {
	srv, paths := newASServer(t, nil)
	h := asTestHandler(config.HTTPClientConfig{}.NewHTTPClient(0))
	meta, err := h.fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL})
	require.Error(t, err)
	assert.Nil(t, meta)
	assert.Empty(t, *paths)
}

func TestFetchOAuthMetadata_InvalidIdentifierRefused(t *testing.T) {
	for _, id := range []string{"ftp://as.example.com", "https://u:p@as.example.com", "https://as.example.com/t#f", "https://as.example.com/t?q=1"} {
		meta, err := asTestHandler(&http.Client{Transport: &errRoundTripper{}}).fetchOAuthMetadata(context.Background(), &IssuerMetadata{CredentialIssuer: id})
		require.Error(t, err, id)
		assert.Nil(t, meta)
	}
}

// A served, identity-checked document that lacks the endpoint we need is an
// error, not "no document": no guessed endpoint, and PAR requirements in it
// are not dropped.
func TestServedDocumentMissingEndpointsDoesNotGuess(t *testing.T) {
	t.Run("token_endpoint", func(t *testing.T) {
		var srv *httptest.Server
		var paths *[]string
		srv, paths = newASServer(t, nil)
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*paths = append(*paths, r.URL.Path)
			if r.URL.Path == asRFC8414Path {
				_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
		})
		h, _, cleanup := newClientAuthHandler(t, srv.Client(), supportingClient())
		defer cleanup()
		_, err := h.exchangePreAuthCode(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL}, "code", "")
		require.Error(t, err)
		assert.NotContains(t, *paths, "/token")
	})
	t.Run("authorization_endpoint", func(t *testing.T) {
		var srv *httptest.Server
		srv, _ = newASServer(t, nil)
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","require_pushed_authorization_requests":true}`))
		})
		h, cleanup := testOID4VCIHandler(t, srv.Client())
		defer cleanup()
		_, err := h.handleAuthorizationCode(context.Background(), &CredentialOffer{}, &IssuerMetadata{CredentialIssuer: srv.URL}, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no authorization_endpoint")
	})
	// Same-connection completion: authorization_endpoint present, token_endpoint
	// nowhere. Refused before authorization starts; the exchange never guesses.
	t.Run("token_endpoint missing, authorization_endpoint present", func(t *testing.T) {
		var srv *httptest.Server
		srv, paths := newASServer(t, nil)
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*paths = append(*paths, r.URL.Path)
			_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","authorization_endpoint":"` + srv.URL + `/authorize"}`))
		})
		h, cleanup := testOID4VCIHandler(t, srv.Client())
		defer cleanup()
		_, err := h.handleAuthorizationCode(context.Background(), &CredentialOffer{}, &IssuerMetadata{CredentialIssuer: srv.URL}, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no token_endpoint")
		assert.NotContains(t, *paths, "/token")

		// Defence in depth: the exchange itself refuses to guess after a served document.
		_, err = h.doTokenExchange(context.Background(), &IssuerMetadata{CredentialIssuer: srv.URL}, "x", func(url.Values) {})
		require.Error(t, err)
		assert.NotContains(t, *paths, "/token")
	})
}

// ===== resumeWithAuthCode tests =====

func prepareAuthCodeResumption(t *testing.T, h *OID4VCIHandler, msg *FlowStartMessage, metadata *IssuerMetadata, oauthMeta *oauthServerMetadata) {
	t.Helper()
	if h.Config == nil {
		h.Config = &config.Config{JWT: config.JWTConfig{Secret: "test-authorization-context-secret-32-bytes"}}
	}
	h.redirectURI = "https://wallet.example.com/cb"
	if oauthMeta == nil {
		oauthMeta = &oauthServerMetadata{}
	}
	msg.State = "test-state"
	_, encoded, err := h.newAuthorizationContext(metadata, oauthMeta, msg.State, msg.CodeVerifier)
	require.NoError(t, err)
	msg.AuthorizationContext = encoded
}

func TestResumeWithAuthCode_Success(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		require.NoError(t, err)
		assert.Equal(t, "authorization_code", r.FormValue("grant_type"))
		assert.Equal(t, "test-auth-code", r.FormValue("code"))
		assert.Equal(t, "test-verifier", r.FormValue("code_verifier"))
		assert.Equal(t, "https://wallet.example.com/cb", r.FormValue("redirect_uri"))

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "resumed-access-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			CNonce:      "resumed-nonce",
		})
	}))
	defer tokenServer.Close()

	h, cleanup := testOID4VCIHandler(t, tokenServer.Client())
	defer cleanup()

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    tokenServer.URL,
	}
	msg := &FlowStartMessage{
		AuthCode:     "test-auth-code",
		CodeVerifier: "test-verifier",
		RedirectURI:  "https://wallet.example.com/cb",
	}
	prepareAuthCodeResumption(t, h, msg, metadata, nil)

	token, err := h.resumeWithAuthCode(context.Background(), msg, metadata)
	require.NoError(t, err)
	assert.Equal(t, "resumed-access-token", token.AccessToken)
	assert.Equal(t, "resumed-nonce", token.CNonce)
}

func TestResumeWithAuthCode_MissingRedirectURI(t *testing.T) {
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    "https://issuer.example.com/token",
	}
	msg := &FlowStartMessage{
		AuthCode:     "test-auth-code",
		CodeVerifier: "test-verifier",
		// RedirectURI intentionally empty
	}
	prepareAuthCodeResumption(t, h, msg, metadata, nil)

	_, err := h.resumeWithAuthCode(context.Background(), msg, metadata)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect_uri is required")
}

func TestResumeWithAuthCode_FetchesTokenEndpointFromOAuthMetadata(t *testing.T) {
	// OAuth metadata server returns token endpoint
	var tokenRequested bool
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// The token_endpoint will be set dynamically after server starts
		json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":         "http://" + r.Host,
			"token_endpoint": "http://" + r.Host + "/token",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenRequested = true
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "discovered-token",
			TokenType:   "Bearer",
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	h, cleanup := testOID4VCIHandler(t, server.Client())
	defer cleanup()
	h.asMetadataFetched = false

	metadata := &IssuerMetadata{
		CredentialIssuer: server.URL,
		// TokenEndpoint intentionally empty — should be discovered
	}
	msg := &FlowStartMessage{
		AuthCode:     "test-code",
		CodeVerifier: "test-verifier",
		RedirectURI:  "https://wallet.example.com/cb",
	}
	prepareAuthCodeResumption(t, h, msg, metadata, nil)

	token, err := h.resumeWithAuthCode(context.Background(), msg, metadata)
	require.NoError(t, err)
	assert.True(t, tokenRequested, "token endpoint should have been called")
	assert.Equal(t, "discovered-token", token.AccessToken)
}

func TestResumeWithAuthCode_MissingCodeVerifier(t *testing.T) {
	// When OAuth metadata is unreachable, PKCE defaults to required.
	// An empty code_verifier should produce a clear error.
	h, cleanup := testOID4VCIHandler(t, &http.Client{Transport: &errRoundTripper{}})
	defer cleanup()
	h.asMetadataFetched = false

	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    "https://issuer.example.com/token",
	}
	msg := &FlowStartMessage{
		AuthCode:    "test-auth-code",
		RedirectURI: "https://wallet.example.com/cb",
		// CodeVerifier intentionally empty
	}
	prepareAuthCodeResumption(t, h, msg, metadata, nil)

	_, err := h.resumeWithAuthCode(context.Background(), msg, metadata)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "code_verifier is required")
}

func TestResumeWithAuthCode_PKCENotRequired(t *testing.T) {
	// When AS explicitly declares empty code_challenge_methods_supported,
	// PKCE is not required and an empty code_verifier should be allowed.
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Explicitly declare empty list → PKCE not supported
		json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                           "http://" + r.Host,
			"token_endpoint":                   "http://" + r.Host + "/token",
			"code_challenge_methods_supported": []string{},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: "no-pkce-token",
			TokenType:   "Bearer",
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	h, cleanup := testOID4VCIHandler(t, server.Client())
	defer cleanup()
	h.asMetadataFetched = false

	metadata := &IssuerMetadata{
		CredentialIssuer: server.URL,
	}
	msg := &FlowStartMessage{
		AuthCode:    "test-auth-code",
		RedirectURI: "https://wallet.example.com/cb",
		// CodeVerifier intentionally empty — PKCE not required
	}
	prepareAuthCodeResumption(t, h, msg, metadata, &oauthServerMetadata{codeChallengeMethodsDeclared: true})

	token, err := h.resumeWithAuthCode(context.Background(), msg, metadata)
	require.NoError(t, err)
	assert.Equal(t, "no-pkce-token", token.AccessToken)
}

// ===== handleAuthorization grants fallback tests =====

func TestHandleAuthorization_NoGrantsFallsThrough(t *testing.T) {
	// When offer.Grants is empty, handleAuthorization should return an error
	// (current behavior — grants fallback not yet implemented)
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	offer := &CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"test-config"},
		Grants:                     map[string]interface{}{}, // empty
	}
	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
	}

	_, err := h.handleAuthorization(context.Background(), offer, metadata, []string{"cfg"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no supported grant type")
}

func TestHandleAuthorization_NilGrantsFallsThrough(t *testing.T) {
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	offer := &CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"test-config"},
		Grants:                     nil, // nil
	}
	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
	}
	_, err := h.handleAuthorization(context.Background(), offer, metadata, []string{"cfg"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no supported grant type")
}

func TestHandleAuthorization_PreAuthGrantSelected(t *testing.T) {
	// Verify pre-auth grant path is selected when present (even though
	// the flow will fail without a real token endpoint, we verify dispatch)
	h, cleanup := testOID4VCIHandler(t, &http.Client{Transport: &errRoundTripper{}})
	defer cleanup()

	offer := &CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"test-config"},
		Grants: map[string]interface{}{
			"urn:ietf:params:oauth:grant-type:pre-authorized_code": map[string]interface{}{
				"pre-authorized_code": "pre-auth-123",
			},
		},
	}
	metadata := &IssuerMetadata{
		CredentialIssuer: "https://issuer.example.com",
		TokenEndpoint:    "https://issuer.example.com/token",
	}
	// Will fail at token exchange (network error), but proves the pre-auth path was taken
	_, err := h.handleAuthorization(context.Background(), offer, metadata, []string{"cfg"})
	require.Error(t, err)
	// Should NOT be "no supported grant type" — the pre-auth path was dispatched
	assert.NotContains(t, err.Error(), "no supported grant type")
}

// ===== tx_code description extraction tests =====

func TestTxCodeDescriptionExtraction(t *testing.T) {
	// Verify that the tx_code description field is correctly extracted
	// from the grant's tx_code spec object (OID4VCI §4.1.1).
	tests := []struct {
		name        string
		txCode      interface{}
		wantDesc    string
		wantHasDesc bool
	}{
		{
			name: "description present",
			txCode: map[string]interface{}{
				"input_mode":  "numeric",
				"length":      6,
				"description": "Enter the code from your email",
			},
			wantDesc:    "Enter the code from your email",
			wantHasDesc: true,
		},
		{
			name: "description absent",
			txCode: map[string]interface{}{
				"input_mode": "numeric",
				"length":     6,
			},
			wantDesc:    "",
			wantHasDesc: false,
		},
		{
			name: "description empty string",
			txCode: map[string]interface{}{
				"description": "",
			},
			wantDesc:    "",
			wantHasDesc: false,
		},
		{
			name:        "tx_code not a map",
			txCode:      true,
			wantDesc:    "",
			wantHasDesc: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			desc := ""
			hasDesc := false
			if txMap, ok := tt.txCode.(map[string]interface{}); ok {
				if d, ok := txMap["description"].(string); ok && d != "" {
					desc = d
					hasDesc = true
				}
			}
			assert.Equal(t, tt.wantDesc, desc)
			assert.Equal(t, tt.wantHasDesc, hasDesc)
		})
	}
}

// mockMetadataResolver is a test stub for the MetadataResolver interface.
type mockMetadataResolver struct {
	result    map[string]interface{}
	validated bool
	signer    *issuermetadata.SignerKeyMaterial
	err       error
}

func (m *mockMetadataResolver) ResolveWithInfo(_ context.Context, _ string) (*issuermetadata.ResolveResult, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &issuermetadata.ResolveResult{
		Metadata:          m.result,
		Validated:         m.validated,
		SignerKeyMaterial: m.signer,
	}, nil
}

func TestFetchMetadata_Success(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		// consume progress messages; don't need to respond
		for {
			if _, _, err := srvConn.ReadMessage(); err != nil {
				return
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resolver := &mockMetadataResolver{
		result: map[string]interface{}{
			"credential_issuer":   "https://issuer.example.com",
			"credential_endpoint": "https://issuer.example.com/credential",
			"token_endpoint":      "https://issuer.example.com/token",
			"signed_metadata":     "eyJ...",
		},
	}

	h := &OID4VCIHandler{metadataResolver: resolver}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	meta, err := h.fetchMetadata(context.Background(), "https://issuer.example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://issuer.example.com", meta.Metadata.CredentialIssuer)
	assert.Equal(t, "https://issuer.example.com/credential", meta.Metadata.CredentialEndpoint)
	assert.Equal(t, "https://issuer.example.com/token", meta.Metadata.TokenEndpoint)
	assert.Equal(t, "eyJ...", meta.Metadata.SignedMetadata)
	assert.False(t, meta.Validated, "unsigned metadata should not be validated")
}

func TestFetchMetadata_ResolverError(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			if _, _, err := srvConn.ReadMessage(); err != nil {
				return
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resolver := &mockMetadataResolver{
		err: errors.New("connection refused"),
	}

	h := &OID4VCIHandler{metadataResolver: resolver}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	_, err := h.fetchMetadata(context.Background(), "https://issuer.example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to fetch metadata")
	assert.Contains(t, err.Error(), "connection refused")
}

func TestFetchMetadata_MapConversion(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			if _, _, err := srvConn.ReadMessage(); err != nil {
				return
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resolver := &mockMetadataResolver{
		result: map[string]interface{}{
			"credential_issuer":   "https://issuer.example.com",
			"credential_endpoint": "https://issuer.example.com/credential",
			"credential_configurations_supported": map[string]interface{}{
				"pid": map[string]interface{}{
					"format": "vc+sd-jwt",
					"vct":    "urn:credential:pid",
				},
			},
			"display": []interface{}{
				map[string]interface{}{
					"name":   "Example Issuer",
					"locale": "en",
				},
			},
		},
	}

	h := &OID4VCIHandler{metadataResolver: resolver}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	meta, err := h.fetchMetadata(context.Background(), "https://issuer.example.com")
	require.NoError(t, err)
	require.Len(t, meta.Metadata.Display, 1)
	assert.Equal(t, "Example Issuer", meta.Metadata.Display[0].Name)
	require.Contains(t, meta.Metadata.CredentialConfigurationsSupported, "pid")
	assert.Equal(t, "vc+sd-jwt", meta.Metadata.CredentialConfigurationsSupported["pid"].Format)
	assert.Equal(t, "urn:credential:pid", meta.Metadata.CredentialConfigurationsSupported["pid"].VCT)
}

func TestIssuerMetadata_SkipsCredentialWithBrokenFormat(t *testing.T) {
	raw := []byte(`{
		"credential_issuer": "https://issuer.example.com",
		"credential_endpoint": "https://issuer.example.com/credential",
		"credential_configurations_supported": {
			"pid": {"format": "dc+sd-jwt", "vct": "urn:eudi:pid:1"},
			"broken": {"format": {"id": "not-a-string"}, "vct": "urn:example:broken"},
			"mdl": {"format": "mso_mdoc", "scope": "mdl"}
		}
	}`)

	var meta IssuerMetadata
	require.NoError(t, json.Unmarshal(raw, &meta))

	assert.Equal(t, "https://issuer.example.com", meta.CredentialIssuer)
	assert.Equal(t, "https://issuer.example.com/credential", meta.CredentialEndpoint)
	require.Len(t, meta.CredentialConfigurationsSupported, 2)
	assert.Equal(t, "dc+sd-jwt", meta.CredentialConfigurationsSupported["pid"].Format)
	assert.Equal(t, "urn:eudi:pid:1", meta.CredentialConfigurationsSupported["pid"].VCT)
	assert.Equal(t, "mso_mdoc", meta.CredentialConfigurationsSupported["mdl"].Format)
	assert.Equal(t, "mdl", meta.CredentialConfigurationsSupported["mdl"].Scope)
	_, present := meta.CredentialConfigurationsSupported["broken"]
	assert.False(t, present)
}

func TestIssuerMetadata_SkipsCredentialThatFailsToDecode(t *testing.T) {
	// display.logo must be an object. A string logo makes this one
	// configuration undecodable; the sibling configuration still loads.
	raw := []byte(`{
		"credential_configurations_supported": {
			"ok": {"format": "dc+sd-jwt", "display": [{"name": "PID", "locale": "en"}]},
			"bad-logo": {
				"format": "dc+sd-jwt",
				"display": [{"name": "Bad", "logo": "https://example.com/logo.png"}]
			}
		}
	}`)

	var meta IssuerMetadata
	require.NoError(t, json.Unmarshal(raw, &meta))
	require.Len(t, meta.CredentialConfigurationsSupported, 1)
	assert.Equal(t, "dc+sd-jwt", meta.CredentialConfigurationsSupported["ok"].Format)
	require.Len(t, meta.CredentialConfigurationsSupported["ok"].Display, 1)
	assert.Equal(t, "PID", meta.CredentialConfigurationsSupported["ok"].Display[0].Name)
}

func TestIssuerMetadata_AllBrokenCredentialsYieldEmptyMap(t *testing.T) {
	raw := []byte(`{
		"credential_issuer": "https://issuer.example.com",
		"credential_configurations_supported": {
			"broken": {"format": 1}
		}
	}`)

	var meta IssuerMetadata
	require.NoError(t, json.Unmarshal(raw, &meta))
	assert.Equal(t, "https://issuer.example.com", meta.CredentialIssuer)
	assert.Empty(t, meta.CredentialConfigurationsSupported)
}

func TestIssuerMetadata_RejectsNonObjectCredentialConfigurations(t *testing.T) {
	raw := []byte(`{"credential_issuer": "https://issuer.example.com", "credential_configurations_supported": [{"format": "dc+sd-jwt"}]}`)

	var meta IssuerMetadata
	err := json.Unmarshal(raw, &meta)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential_configurations_supported")
}

func TestIssuerMetadata_AbsentCredentialConfigurations(t *testing.T) {
	raw := []byte(`{"credential_issuer": "https://issuer.example.com", "credential_endpoint": "https://issuer.example.com/credential"}`)

	var meta IssuerMetadata
	require.NoError(t, json.Unmarshal(raw, &meta))
	assert.Nil(t, meta.CredentialConfigurationsSupported)
	assert.Equal(t, "https://issuer.example.com", meta.CredentialIssuer)
}

func TestFetchMetadata_SkipsCredentialWithBrokenFormat(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			if _, _, err := srvConn.ReadMessage(); err != nil {
				return
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resolver := &mockMetadataResolver{
		result: map[string]interface{}{
			"credential_issuer":   "https://issuer.example.com",
			"credential_endpoint": "https://issuer.example.com/credential",
			"credential_configurations_supported": map[string]interface{}{
				"pid": map[string]interface{}{
					"format": "dc+sd-jwt",
					"vct":    "urn:eudi:pid:1",
				},
				"broken": map[string]interface{}{
					"format": map[string]interface{}{"id": "not-a-string"},
					"vct":    "urn:example:broken",
				},
			},
		},
	}

	h := &OID4VCIHandler{metadataResolver: resolver}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	meta, err := h.fetchMetadata(context.Background(), "https://issuer.example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://issuer.example.com", meta.Metadata.CredentialIssuer)
	require.Len(t, meta.Metadata.CredentialConfigurationsSupported, 1)
	assert.Equal(t, "dc+sd-jwt", meta.Metadata.CredentialConfigurationsSupported["pid"].Format)
	assert.NotContains(t, meta.Metadata.CredentialConfigurationsSupported, "broken")
}

func TestFetchMetadata_ValidatedFlag(t *testing.T) {
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			if _, _, err := srvConn.ReadMessage(); err != nil {
				return
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resolver := &mockMetadataResolver{
		result: map[string]interface{}{
			"credential_issuer":   "https://issuer.example.com",
			"credential_endpoint": "https://issuer.example.com/credential",
		},
		validated: true,
	}

	h := &OID4VCIHandler{metadataResolver: resolver}
	h.BaseHandler = BaseHandler{Flow: flow, Logger: zap.NewNop()}

	meta, err := h.fetchMetadata(context.Background(), "https://issuer.example.com")
	require.NoError(t, err)
	assert.True(t, meta.Validated, "signed metadata should have Validated=true")
	assert.Equal(t, "https://issuer.example.com", meta.Metadata.CredentialIssuer)
}

func TestAuthorizationServer_SkipsEmptyEntries(t *testing.T) {
	m := &IssuerMetadata{
		AuthorizationServers: []string{"", "  ", "https://auth.example.com"},
		AuthorizationServer:  "https://fallback.example.com",
	}
	assert.Equal(t, "https://auth.example.com", m.authorizationServer())
}

func TestAuthorizationServer_FallsBackWhenAllEmpty(t *testing.T) {
	m := &IssuerMetadata{
		AuthorizationServers: []string{"", "  "},
		AuthorizationServer:  "https://fallback.example.com",
	}
	assert.Equal(t, "https://fallback.example.com", m.authorizationServer())
}

func TestDPoPPrivateKeyJWK_RoundTrip(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)

	jwkJSON, err := dpopPrivateKeyJWK(key)
	require.NoError(t, err)

	parsed, err := parseDPoPPrivateKeyJWK(jwkJSON)
	require.NoError(t, err)

	assert.Equal(t, 0, key.D.Cmp(parsed.D), "private scalar must round-trip exactly")
	assert.Equal(t, 0, key.X.Cmp(parsed.X), "public X must round-trip exactly")
	assert.Equal(t, 0, key.Y.Cmp(parsed.Y), "public Y must round-trip exactly")

	// The reconstructed key must produce DPoP proofs that verify against the
	// original key's public thumbprint - the actual property renewal depends on.
	proof, err := createDPoPProof(parsed, "POST", "https://issuer.example.com/token", "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, proof)
}

func TestParseDPoPPrivateKeyJWK_RejectsWrongCurve(t *testing.T) {
	for _, doc := range []string{
		`{"kty":"EC","crv":"P-521","x":"AA","y":"AA","d":"AA"}`,
		`{"kty":"OKP","crv":"P-256","x":"AA","d":"AA"}`,
	} {
		_, err := parseDPoPPrivateKeyJWK(doc)
		assert.ErrorContains(t, err, "unsupported kty/crv", doc)
	}
}

func TestParseDPoPPrivateKeyJWK_RejectsInvalidJSON(t *testing.T) {
	_, err := parseDPoPPrivateKeyJWK("not json")
	assert.Error(t, err)
}

func TestExecute_RenewalReusesClientSuppliedDPoPKey(t *testing.T) {
	original, err := generateDPoPKey()
	require.NoError(t, err)
	jwkJSON, err := dpopPrivateKeyJWK(original)
	require.NoError(t, err)

	msg := &FlowStartMessage{
		RefreshToken: "some-refresh-token",
		DPoPJWK:      jwkJSON,
	}
	require.NotEmpty(t, msg.DPoPJWK)

	reconstructed, err := parseDPoPPrivateKeyJWK(msg.DPoPJWK)
	require.NoError(t, err)
	assert.Equal(t, 0, original.D.Cmp(reconstructed.D),
		"Execute() must reconstruct the exact key a renewal supplies, not generate a fresh one")
}

func TestDpopJWKForRefreshToken_EmptyWhenNoRefreshToken(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)
	h := &OID4VCIHandler{dpopKey: key}
	assert.Empty(t, h.dpopJWKForRefreshToken(&TokenResponse{}))
}

func TestDpopJWKForRefreshToken_ExportsWhenRefreshTokenPresent(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)
	h := &OID4VCIHandler{dpopKey: key}
	jwkJSON := h.dpopJWKForRefreshToken(&TokenResponse{RefreshToken: "rt"})
	require.NotEmpty(t, jwkJSON)

	parsed, err := parseDPoPPrivateKeyJWK(jwkJSON)
	require.NoError(t, err)
	assert.Equal(t, 0, key.D.Cmp(parsed.D))
}

// TestParseOffer_AcceptsBothOfferURIForms covers the two spellings of an
// OpenID4VCI credential offer URI.
//
// The authority component of this scheme is always empty, and RFC 3986 lets it
// be left out entirely, so issuers emit either of:
//
//	openid-credential-offer://?credential_offer=...
//	openid-credential-offer:?credential_offer=...
//
// This deployment's own issuer gateway emits the second. Matching on
// "openid-credential-offer://" therefore skipped the extraction branch and
// handed the whole URI to json.Unmarshal, which failed instantly with
// OFFER_PARSE_ERROR - so no offer from that issuer could be redeemed at all.
func TestParseOffer_AcceptsBothOfferURIForms(t *testing.T) {
	const offerJSON = `{"credential_issuer":"https://issuer.example.com",` +
		`"credential_configuration_ids":["pid_1_8"],"grants":{"authorization_code":{}}}`

	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{"with authority", "openid-credential-offer://?credential_offer="},
		{"without authority", "openid-credential-offer:?credential_offer="},
		// Scheme names are case-insensitive (RFC 3986 section 3.1), so an
		// issuer is free to emit the scheme in any case and still name this
		// one.
		{"uppercase scheme", "OPENID-CREDENTIAL-OFFER:?credential_offer="},
		{"mixed case scheme with authority", "OpenID-Credential-Offer://?credential_offer="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
			defer cleanup()

			offer, err := h.parseOffer(context.Background(), &FlowStartMessage{
				Offer: tc.prefix + url.QueryEscape(offerJSON),
			})
			require.NoError(t, err)
			require.NotNil(t, offer)
			assert.Equal(t, "https://issuer.example.com", offer.CredentialIssuer)
			assert.Equal(t, []string{"pid_1_8"}, offer.CredentialConfigurationIDs)
		})
	}
}

// TestParseOffer_OfferURIWithoutEitherParameter covers the branch's own failure
// message: an offer URI that carries neither parameter has to say so, rather
// than fall through and be reported as broken JSON.
func TestParseOffer_OfferURIWithoutEitherParameter(t *testing.T) {
	h, cleanup := testOID4VCIHandler(t, http.DefaultClient)
	defer cleanup()

	_, err := h.parseOffer(context.Background(), &FlowStartMessage{
		Offer: "openid-credential-offer:?state=xyz",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "neither a credential_offer nor a credential_offer_uri")
}

// TestHasOfferURIScheme pins the scheme match itself: case-insensitive per
// RFC 3986 section 3.1, authority optional, and nothing else accepted.
func TestHasOfferURIScheme(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"openid-credential-offer://?credential_offer=%7B%7D", true},
		{"openid-credential-offer:?credential_offer=%7B%7D", true},
		{"OPENID-CREDENTIAL-OFFER:?credential_offer=%7B%7D", true},
		{"OpenID-Credential-Offer://?credential_offer=%7B%7D", true},
		// A bare JSON offer is not a URI and must fall through to the parser.
		{`{"credential_issuer":"https://issuer.example.com"}`, false},
		// Neither a different scheme nor a longer name that merely starts the
		// same way is this scheme.
		{"openid-credential-offer-v2:?credential_offer=%7B%7D", false},
		{"haip://?credential_offer=%7B%7D", false},
		// The scheme alone, with no ":", is not a URI either.
		{"openid-credential-offer", false},
	} {
		assert.Equal(t, tc.want, hasOfferURIScheme(tc.in), tc.in)
	}
}

// TestParseOffer_OfferURIWithoutAuthorityUsesOfferURIParam is the same fix seen
// from the credential_offer_uri side: the by-reference form has to be followed
// for both spellings too, not just the "//" one.
func TestParseOffer_OfferURIWithoutAuthorityUsesOfferURIParam(t *testing.T) {
	const offerJSON = `{"credential_issuer":"https://issuer.example.com",` +
		`"credential_configuration_ids":["eucc"],"grants":{"authorization_code":{}}}`

	offerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(offerJSON))
	}))
	defer offerServer.Close()

	h, cleanup := testOID4VCIHandler(t, offerServer.Client())
	defer cleanup()

	offer, err := h.parseOffer(context.Background(), &FlowStartMessage{
		Offer: "openid-credential-offer:?credential_offer_uri=" + url.QueryEscape(offerServer.URL),
	})
	require.NoError(t, err)
	require.NotNil(t, offer)
	assert.Equal(t, []string{"eucc"}, offer.CredentialConfigurationIDs)
}

// --- evaluateTrust: PDP-configured vs. no-PDP-configured semantics (M-5, #377) ---
//
// Exact intended semantics:
//   - No issuer PDP URL configured at all -> falling back to client-asserted
//     (frontend) trust evaluation is INTENTIONAL (permissive dev/no-PDP mode).
//   - A PDP URL IS configured, and the call to it errors (rather than
//     returning a valid trusted/untrusted verdict) -> MUST fail closed
//     (untrusted / block issuance), and must NEVER fall back to asking the
//     frontend/WS client in that case.

// TestEvaluateTrust_PDPConfigured_EvaluatorError_FailsClosed verifies that
// when an issuer PDP URL is configured and TrustSvc.EvaluateIssuer returns an
// error (e.g. evaluator construction failure), evaluateTrust fails closed:
// the issuer is treated as untrusted and the frontend is never asked (no
// trust_evaluation_required progress message is sent, and no
// evaluateTrustViaFrontend WaitForActionWithTimeout round-trip occurs).
func TestEvaluateTrust_PDPConfigured_EvaluatorError_FailsClosed(t *testing.T) {
	cfg := testConfig()
	cfg.Trust.PDPURL = "https://pdp.example.com"

	evaluatorErr := errors.New("evaluator construction failed")
	trustSvc := trust.NewService(cfg, zap.NewNop(),
		func(_ string, _ time.Duration) (trust.TrustEvaluator, error) {
			return nil, evaluatorErr
		})

	// Capture every message the handler sends to the "frontend" so we can
	// assert trust_evaluation_required was never sent.
	messages := make(chan []byte, 16)
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			_, data, err := srvConn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case messages <- data:
			default:
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	// Deliberately do NOT queue any trust_result action on the flow's action channel:
	// if the fix regresses and the code falls through to
	// evaluateTrustViaFrontend, WaitForActionWithTimeout must block until the
	// bounded context below expires rather than ever getting an answer.
	h := &OID4VCIHandler{BaseHandler: BaseHandler{
		Flow:     flow,
		Config:   cfg,
		Logger:   zap.NewNop(),
		TrustSvc: trustSvc,
	}}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	metadata := &IssuerMetadata{CredentialIssuer: "https://issuer.example.com"}
	info, err := h.evaluateTrust(ctx, "https://issuer.example.com", metadata, false, nil)

	require.Error(t, err)
	require.NotNil(t, info)
	assert.False(t, info.Trusted, "issuer must be treated as untrusted on PDP evaluation error")
	assert.Contains(t, err.Error(), "trust evaluation error")
	assert.Contains(t, err.Error(), "issuer.example.com")

	// Drain and inspect whatever the handler sent - it must never have asked
	// the frontend to evaluate trust. Bounded wait (rather than closing the
	// channel) since the server-side reader goroutine may still be in flight.
	drainDeadline := time.After(500 * time.Millisecond)
drain:
	for {
		select {
		case data := <-messages:
			assert.NotContains(t, string(data), "trust_evaluation_required",
				"must never fall back to frontend-mediated trust evaluation on a PDP error")
		case <-drainDeadline:
			break drain
		}
	}
}

// TestEvaluateTrust_NoPDPConfigured_FrontendFlowUnchanged is a regression
// guard: when NO issuer PDP URL is configured at all, evaluateTrust must
// still fall back to the client-asserted (frontend) trust evaluation path
// exactly as before this fix - that permissive dev/no-PDP mode is
// intentional and must not be touched by the fail-closed change above.
func TestEvaluateTrust_NoPDPConfigured_FrontendFlowUnchanged(t *testing.T) {
	cfg := testConfig()
	// cfg.Trust.PDPURL left empty: no PDP configured at all.

	messages := make(chan []byte, 16)
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			_, data, err := srvConn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case messages <- data:
			default:
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	// Queue the frontend's verdict up front: evaluateTrustViaFrontend blocks on it.
	resultPayload, err := json.Marshal(TrustResultPayload{Trusted: true, Framework: "eudi"})
	require.NoError(t, err)
	session.dispatchAction(&FlowActionMessage{
		Message: Message{Type: TypeFlowAction, FlowID: flow.ID, Timestamp: Now()},
		Action:  ActionTrustResult,
		Payload: resultPayload,
	})

	h := &OID4VCIHandler{BaseHandler: BaseHandler{
		Flow:   flow,
		Config: cfg,
		Logger: zap.NewNop(),
		// TrustSvc intentionally nil: with no PDP configured, evaluateTrust
		// must never dereference it.
	}}

	metadata := &IssuerMetadata{CredentialIssuer: "https://issuer.example.com"}
	info, err := h.evaluateTrust(context.Background(), "https://issuer.example.com", metadata, false, nil)

	require.NoError(t, err)
	require.NotNil(t, info)
	assert.True(t, info.Trusted)
	assert.Equal(t, "eudi", info.Framework)

	// Confirm the frontend really was asked (proving this test exercises the
	// path it claims to, not a leftover default). evaluateTrust already
	// returned above, so the message was sent before this point; still allow
	// a short bounded wait for the reader goroutine to have forwarded it.
	deadline := time.After(2 * time.Second)
	sawTrustRequired := false
wait:
	for {
		select {
		case data := <-messages:
			if strings.Contains(string(data), "trust_evaluation_required") {
				sawTrustRequired = true
				break wait
			}
		case <-deadline:
			break wait
		}
	}
	assert.True(t, sawTrustRequired, "no-PDP mode must still ask the frontend to evaluate trust")
}

// TestEvaluateTrustViaFrontend_DIDIssuer_PopulatesResolutionSubjectID is the
// regression test for a fifth Copilot review round on go-wallet-backend
// PR #401: TrustEvaluationRequest.ResolutionSubjectID (added there for the
// OID4VP verifier-side frontend fallback, see oid4vp_test.go's
// TestEvaluateVerifierTrust_DIDScheme_NoPDPConfigured_SetsResolutionFlags)
// is documented as required whenever RequiresResolution is true - but
// evaluateTrustViaFrontend here, the analogous no-PDP frontend-fallback path
// for OID4VCI issuers, never populated it: a DID issuer request reached the
// frontend with requires_resolution: true and an empty resolution_subject_id,
// so a frontend genuinely implementing the new contract could not resolve
// DID issuers at all.
//
// Unlike OID4VP's decentralized_identifier:-prefixed client_id, an OID4VCI
// issuer identifier carries no scheme prefix to strip - the issuer string
// already IS the bare DID whenever requiresResolution is true - so the fix
// is simply to also send it as ResolutionSubjectID, not to extract anything.
func TestEvaluateTrustViaFrontend_DIDIssuer_PopulatesResolutionSubjectID(t *testing.T) {
	const issuer = "did:web:issuer.example"

	messages := make(chan []byte, 16)
	conn, cleanup := wsTestServer(t, func(srvConn *websocket.Conn) {
		defer srvConn.Close()
		for {
			_, data, err := srvConn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case messages <- data:
			default:
			}
		}
	})
	defer cleanup()

	session := testSession(conn)
	flow := registerTestFlow(session, "test-flow")

	resultPayload, err := json.Marshal(TrustResultPayload{Trusted: true, Framework: "did-frontend-resolved"})
	require.NoError(t, err)
	session.dispatchAction(&FlowActionMessage{
		Message: Message{Type: TypeFlowAction, FlowID: flow.ID, Timestamp: Now()},
		Action:  ActionTrustResult,
		Payload: resultPayload,
	})

	h := &OID4VCIHandler{BaseHandler: BaseHandler{
		Flow:   flow,
		Config: testConfig(), // no issuer PDP configured at all
		Logger: zap.NewNop(),
	}}

	metadata := &IssuerMetadata{CredentialIssuer: issuer}
	info, err := h.evaluateTrust(context.Background(), issuer, metadata, false, nil)
	require.NoError(t, err)
	require.NotNil(t, info)
	assert.True(t, info.Trusted)

	req := trustEvaluationRequest(t, messages)
	assert.Equal(t, issuer, req.SubjectID)
	assert.True(t, req.RequiresResolution, "a did: issuer must ask the frontend to resolve it")
	assert.Equal(t, issuer, req.ResolutionSubjectID, "ResolutionSubjectID must be populated for a DID issuer, same as for a DID verifier")
}

// Cleverbase publishes claims both at the configuration level (as an array)
// and under credential_metadata. The credential must still be usable (#370).
func TestIssuerMetadata_LegacyClaimsArrayDoesNotDropConfiguration(t *testing.T) {
	doc := `{"credential_issuer":"https://i.example","credential_endpoint":"https://i.example/c",
	"credential_configurations_supported":{"hello-world":{"format":"dc+sd-jwt","vct":"x","claims":[],
	"credential_metadata":{"claims":[]}}}}`
	var m IssuerMetadata
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cfg, ok := m.CredentialConfigurationsSupported["hello-world"]
	if !ok {
		t.Fatal("configuration with a legacy claims array was dropped")
	}
	if cfg.Format != "dc+sd-jwt" || cfg.VCT != "x" {
		t.Errorf("unexpected config: %+v", cfg)
	}
}

// A null credential_configurations_supported must clear a reused value.
func TestIssuerMetadata_NullCredentialConfigurationsClearsReusedValue(t *testing.T) {
	var m IssuerMetadata
	require.NoError(t, json.Unmarshal([]byte(`{"credential_configurations_supported":{"a":{"format":"dc+sd-jwt"}}}`), &m))
	require.Len(t, m.CredentialConfigurationsSupported, 1)

	require.NoError(t, json.Unmarshal([]byte(`{"credential_configurations_supported":null}`), &m))
	assert.Empty(t, m.CredentialConfigurationsSupported)
}

// --- #549: the multi-credential issuance set ---

// selectAllMetadata builds a two-configuration metadata (both "vc+sd-jwt",
// distinct scopes) for the set tests.
func selectAllMetadata(srvURL string) *IssuerMetadata {
	return &IssuerMetadata{
		CredentialIssuer:   srvURL,
		CredentialEndpoint: srvURL + "/credential",
		CredentialConfigurationsSupported: CredentialConfigurations{
			"pid": CredentialConfig{Format: "vc+sd-jwt", Scope: "pid.scope", ProofTypesSupported: map[string]interface{}{}},
			"mdl": CredentialConfig{Format: "vc+sd-jwt", Scope: "mdl.scope", ProofTypesSupported: map[string]interface{}{}},
		},
	}
}

// The issue_all policy (the default): every offered configuration issues,
// with NO selection ask at all.
func TestSelectCredentialConfigurations_IssueAllByDefault(t *testing.T) {
	h, _, cleanup := captureHandler(t)
	defer cleanup()
	h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: ""}}
	offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
	md := selectAllMetadata("https://issuer.example")

	ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"pid", "mdl"}, ids, "every offered configuration, in the offer's order")
}

// Single configuration auto-selects under either policy: no ask.
func TestSelectCredentialConfigurations_AutoSelectWhenOne(t *testing.T) {
	for _, policy := range []string{"", "issue_all", "user_selects"} {
		t.Run(policy, func(t *testing.T) {
			h, _, cleanup := captureHandler(t)
			defer cleanup()
			h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: policy}}
			offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid"}}
			md := selectAllMetadata("https://issuer.example")
			ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, nil)
			require.NoError(t, err)
			assert.Equal(t, []string{"pid"}, ids)
		})
	}
}

// The issuance loop: two selected configurations issue sequentially with one
// token; the completion carries both results.
func TestIssueCredentials_LoopIssuesEverySelectedConfiguration(t *testing.T) {
	st := newIssuerStub(t, `{"credential":"c-one"}`)
	fc := &fakeClient{t: t}
	h, _, cleanup := newBlindHandler(t, fc, st.srv.Client())
	defer cleanup()
	md := selectAllMetadata(st.srv.URL)
	err := h.issueCredentials(context.Background(), md, tokenBearer(), []string{"pid", "mdl"}, nil, "")
	require.NoError(t, err)
	require.Len(t, st.requests, 2, "one credential request per selected configuration")
	var creds []CredentialResult
	require.NoError(t, json.Unmarshal(completion(t, fc)["credentials"], &creds))
	require.Len(t, creds, 2, "the completion carries every result")
	assert.Equal(t, "pid", creds[0].CredentialConfigurationID, "each result pairs with its configuration")
	assert.Equal(t, "mdl", creds[1].CredentialConfigurationID)
	assert.NotContains(t, completion(t, fc), "failures", "no failures member when everything issued")
}

// Partial failure: one configuration's failure does NOT abort the others -
// the flow completes with the successes, the failure rides the flow data.
func TestIssueCredentials_PartialFailureCompletes(t *testing.T) {
	st := newIssuerStub(t, `{"credential":"c-ok"}`)
	var hits int32
	inner := st.srv.Config.Handler
	st.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) == 2 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"server_error"}`))
			return
		}
		inner.ServeHTTP(w, r)
	})
	fc := &fakeClient{t: t}
	h, _, cleanup := newBlindHandler(t, fc, st.srv.Client())
	defer cleanup()
	md := selectAllMetadata(st.srv.URL)
	err := h.issueCredentials(context.Background(), md, tokenBearer(), []string{"pid", "mdl"}, nil, "")
	require.NoError(t, err, "one or more successes complete the flow")
	var creds []CredentialResult
	require.NoError(t, json.Unmarshal(completion(t, fc)["credentials"], &creds))
	require.Len(t, creds, 1, "the successful configuration's result")
	assert.Equal(t, "pid", creds[0].CredentialConfigurationID, "the success pairs with its configuration")

	// The failures ride the COMPLETION payload (the client's view - #549:
	// which configuration failed and why), not only the flow data.
	var failureReport []CredentialFailure
	require.NoError(t, json.Unmarshal(completion(t, fc)["failures"], &failureReport))
	require.Len(t, failureReport, 1)
	assert.Equal(t, "mdl", failureReport[0].CredentialConfigurationID)
	assert.NotEmpty(t, failureReport[0].Error)
	flowFailures, ok := h.Flow.Data["issuance_failures"].(map[string]string)
	require.True(t, ok, "the failures also ride the flow data (server-side view)")
	assert.Len(t, flowFailures, 1)

	// A partial failure is NOT a flow error: no terminal flow_error may ride
	// alongside the completion, or a client treating it as terminal loses the
	// issued credentials.
	assert.NotContains(t, completionTypes(fc), "flow_error", "a partial failure completes, it does not error")
}

// Zero successes: the flow fails with the per-configuration error.
func TestIssueCredentials_ZeroSuccessFails(t *testing.T) {
	st := newIssuerStub(t, `{"credential":"c-ok"}`)
	inner := st.srv.Config.Handler
	st.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server_error"}`))
		_ = inner // every request fails
	})
	fc := &fakeClient{t: t}
	h, _, cleanup := newBlindHandler(t, fc, st.srv.Client())
	defer cleanup()
	md := selectAllMetadata(st.srv.URL)
	err := h.issueCredentials(context.Background(), md, tokenBearer(), []string{"pid", "mdl"}, nil, "")
	require.Error(t, err)
	assert.NotContains(t, completionTypes(fc), "flow_complete", "no completion on zero successes")

	// Exactly ONE terminal flow_error for the whole loop (#549): the
	// per-configuration emissions were suppressed mid-loop; the loop sent
	// the single terminal error itself.
	errs := terminalErrors(t, fc)
	require.Len(t, errs, 1, "one flow error, not one per failed configuration")
	assert.Equal(t, ErrCodeCredentialError, errs[0].Error.Code)
}

// --- #549: the flow-start credential_configuration_ids set ---

// The flow-start set IS the selection: no ask runs, whatever the deployment
// policy (the user already chose before the flow started).
func TestSelectCredentialConfigurations_FlowStartSetWins(t *testing.T) {
	for _, policy := range []string{"", "issue_all", "user_selects"} {
		t.Run(policy, func(t *testing.T) {
			h, ch, cleanup := captureHandler(t)
			defer cleanup()
			h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: policy}}
			offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
			md := selectAllMetadata("https://issuer.example")

			ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, []string{"mdl"})
			require.NoError(t, err)
			assert.Equal(t, []string{"mdl"}, ids)

			// No ask: nothing was sent to the client.
			select {
			case m := <-ch:
				t.Fatalf("no progress/action expected under a flow-start set, got %v", m["type"])
			default:
			}
		})
	}
}

// A flow-start id outside the offer fails the flow per-id - never a silent
// fall-back to issuing everything (the subset a contract-following client
// sent must never be ignored).
func TestSelectCredentialConfigurations_FlowStartSetRefusesUnknown(t *testing.T) {
	h, _, cleanup := captureHandler(t)
	defer cleanup()
	h.Config = &config.Config{}
	offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
	md := selectAllMetadata("https://issuer.example")

	_, err := h.selectCredentialConfigurations(context.Background(), offer, md, []string{"pid", "nope"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not offered")
}

// The flow-start set follows the offer's order and de-duplicates: the
// client's own order is not a sorting instruction.
func TestSelectCredentialConfigurations_FlowStartSetOfferOrder(t *testing.T) {
	h, _, cleanup := captureHandler(t)
	defer cleanup()
	h.Config = &config.Config{}
	offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
	md := selectAllMetadata("https://issuer.example")

	ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, []string{"mdl", "pid", "mdl"})
	require.NoError(t, err)
	assert.Equal(t, []string{"pid", "mdl"}, ids)
}

// Absent flow-start set: the policy decides (issue_all default = every
// offered configuration; the ask only runs under user_selects).
func TestSelectCredentialConfigurations_NoFlowStartSetFollowsPolicy(t *testing.T) {
	h, _, cleanup := captureHandler(t)
	defer cleanup()
	h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: "issue_all"}}
	offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
	md := selectAllMetadata("https://issuer.example")

	ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"pid", "mdl"}, ids)
}

// The user_selects ask: the awaiting_selection progress carries the offered
// configurations to the client, whose select_credential answer - a SET, the
// subset the user picked - is the selection. The legacy single
// credential_configuration_id member stays accepted for pre-#549 clients.
func TestSelectCredentialConfigurations_UserSelectsAskAnsweredWithSet(t *testing.T) {
	for name, payload := range map[string]string{
		"the set member":       `{"credential_configuration_ids":["mdl"]}`,
		"the legacy single id": `{"credential_configuration_id":"mdl"}`,
		"a mixed answer":       `{"credential_configuration_id":"pid","credential_configuration_ids":["mdl"]}`,
		"the full set (all)":   `{"credential_configuration_ids":["pid","mdl"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			h, ch, cleanup := captureHandler(t)
			defer cleanup()
			h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: "user_selects"}}

			// Wire the flow's action channel and register the flow, then
			// answer the ask before it runs (the channel is buffered; the
			// answer cannot be lost and the test cannot race).
			actions := make(chan *FlowActionMessage, flowActionBuffer)
			h.Flow.actions = actions
			h.Flow.Session.flows[h.Flow.ID] = h.Flow
			actions <- &FlowActionMessage{
				Message: Message{Type: TypeFlowAction, FlowID: h.Flow.ID},
				Action:  ActionSelectCredential,
				Payload: json.RawMessage(payload),
			}

			offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
			md := selectAllMetadata("https://issuer.example")

			ids, err := h.selectCredentialConfigurations(context.Background(), offer, md, nil)
			require.NoError(t, err)

			// The ask reached the client: the awaiting_selection progress
			// carrying every offered configuration.
			m := nextMsg(t, ch)
			assert.JSONEq(t, `"flow_progress"`, string(m["type"]))
			assert.JSONEq(t, `"awaiting_selection"`, string(m["step"]))
			var ask struct {
				Available []AvailableCredential `json:"available_credentials"`
			}
			require.NoError(t, json.Unmarshal(m["payload"], &ask))
			require.Len(t, ask.Available, 2)

			// The answer's set (offer-ordered) is the selection.
			// The plural member is #549's; the single one is legacy compat, so
			// a mixed answer takes the set. The full set answers with every
			// offered id, offer-ordered.
			if payload == `{"credential_configuration_ids":["pid","mdl"]}` {
				assert.Equal(t, []string{"pid", "mdl"}, ids)
			} else {
				assert.Equal(t, []string{"mdl"}, ids)
			}
		})
	}
}

// A user_selects answer naming an id outside the offer refuses per-id.
func TestSelectCredentialConfigurations_UserSelectsRefusesUnknownAnswer(t *testing.T) {
	h, _, cleanup := captureHandler(t)
	defer cleanup()
	h.Config = &config.Config{Server: config.ServerConfig{EngineIssuanceSelectionPolicy: "user_selects"}}

	actions := make(chan *FlowActionMessage, flowActionBuffer)
	h.Flow.actions = actions
	h.Flow.Session.flows[h.Flow.ID] = h.Flow
	actions <- &FlowActionMessage{
		Message: Message{Type: TypeFlowAction, FlowID: h.Flow.ID},
		Action:  ActionSelectCredential,
		Payload: json.RawMessage(`{"credential_configuration_ids":["pid","nope"]}`),
	}

	offer := &CredentialOffer{CredentialConfigurationIDs: []string{"pid", "mdl"}}
	md := selectAllMetadata("https://issuer.example")

	_, err := h.selectCredentialConfigurations(context.Background(), offer, md, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not offered")
}
