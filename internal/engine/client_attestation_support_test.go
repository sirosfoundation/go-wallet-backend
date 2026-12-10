package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthServerMetadata_SupportsClientAttestation(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  string
		want bool
	}{
		"member absent":             {`{"issuer":"https://as.example.com"}`, true},
		"names attestation":         {`{"token_endpoint_auth_methods_supported":["private_key_jwt","attest_jwt_client_auth"]}`, true},
		"names other methods only":  {`{"token_endpoint_auth_methods_supported":["private_key_jwt","none"]}`, false},
		"empty list":                {`{"token_endpoint_auth_methods_supported":[]}`, false},
		"null counts as absent":     {`{"token_endpoint_auth_methods_supported":null}`, true},
		"method name is exact-case": {`{"token_endpoint_auth_methods_supported":["ATTEST_JWT_CLIENT_AUTH"]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var m oauthServerMetadata
			require.NoError(t, json.Unmarshal([]byte(tc.doc), &m))
			assert.Equal(t, tc.want, m.supportsClientAttestation())
		})
	}
	assert.True(t, (*oauthServerMetadata)(nil).supportsClientAttestation(), "no document: attestation is sent")
}

// authMethodsAS is an AS whose metadata carries the given
// token_endpoint_auth_methods_supported member (raw JSON; "" leaves it out)
// and a challenge endpoint. It records token request headers.
type authMethodsAS struct {
	*httptest.Server
	mu            sync.Mutex
	tokenHeaders  []http.Header
	challengeHits int
}

func newAuthMethodsAS(t *testing.T, methods string) *authMethodsAS {
	t.Helper()
	as := &authMethodsAS{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		member := ""
		if methods != "" {
			member = `,"token_endpoint_auth_methods_supported":` + methods
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + as.URL + `","token_endpoint":"` + as.URL + `/token","challenge_endpoint":"` + as.URL + `/challenge"` + member + `}`))
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		as.mu.Lock()
		as.challengeHits++
		as.mu.Unlock()
		w.Header().Set("OAuth-Client-Attestation-Challenge", "chal-1")
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		as.mu.Lock()
		as.tokenHeaders = append(as.tokenHeaders, r.Header.Clone())
		as.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"DPoP"}`))
	})
	as.Server = httptest.NewServer(mux)
	t.Cleanup(as.Close)
	return as
}

// The token request carries client attestation exactly when the AS metadata
// does not rule it out (issue 595).
func TestTokenRequest_ClientAttestationFollowsASMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		methods  string
		attested bool
	}{
		"member absent":            {"", true},
		"names attestation":        {`["attest_jwt_client_auth"]`, true},
		"names other methods only": {`["private_key_jwt"]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			as := newAuthMethodsAS(t, tc.methods)
			client := supportingClient()
			h, _, cleanup := newClientAuthHandler(t, as.Client(), client)
			defer cleanup()

			metadata := &IssuerMetadata{CredentialIssuer: as.URL, TokenEndpoint: as.URL + "/token"}
			_, err := h.exchangePreAuthCode(context.Background(), metadata, "code", "")
			require.NoError(t, err)

			require.Len(t, as.tokenHeaders, 1)
			hdr := as.tokenHeaders[0]
			assert.Equal(t, "dpop-proof-1", hdr.Get("DPoP"), "the DPoP proof is sent either way")
			reqs := client.seen()
			require.Len(t, reqs, 1)
			if tc.attested {
				assert.Equal(t, "wia.jwt", hdr.Get("OAuth-Client-Attestation"))
				assert.Equal(t, "pop-1", hdr.Get("OAuth-Client-Attestation-PoP"))
				assert.NotEmpty(t, reqs[0].Params.Audience)
				assert.Equal(t, 1, as.challengeHits)
				return
			}
			assert.Empty(t, hdr.Values("OAuth-Client-Attestation"))
			assert.Empty(t, hdr.Values("OAuth-Client-Attestation-PoP"))
			assert.Empty(t, reqs[0].Params.Audience, "the client is not asked for an attestation")
			assert.Zero(t, as.challengeHits, "no challenge is fetched for an attestation that is not sent")
		})
	}
}

// The pushed authorization request follows the same metadata member.
func TestPARClientAuth_ClientAttestationFollowsASMetadata(t *testing.T) {
	t.Run("client-held key", func(t *testing.T) {
		client := supportingClient()
		h, _, cleanup := newClientAuthHandler(t, http.DefaultClient, client)
		defer cleanup()

		auth, err := h.parClientAuth(context.Background())
		require.NoError(t, err)
		assert.True(t, auth.attested())

		h.noClientAttestation = true
		auth, err = h.parClientAuth(context.Background())
		require.NoError(t, err)
		assert.False(t, auth.attested())
		assert.Len(t, client.seen(), 1, "the client is asked once, for the attested request only")
	})
	t.Run("attestation supplied up front", func(t *testing.T) {
		h := &OID4VCIHandler{
			clientAuthMode:      clientAuthLegacy,
			attestationProvider: &TransportSuppliedAttestation{WIA: "wia.jwt", PoP: "pop.jwt"},
		}
		auth, err := h.parClientAuth(context.Background())
		require.NoError(t, err)
		assert.True(t, auth.attested())

		h.noClientAttestation = true
		auth, err = h.parClientAuth(context.Background())
		require.NoError(t, err)
		assert.False(t, auth.attested())
	})
}
