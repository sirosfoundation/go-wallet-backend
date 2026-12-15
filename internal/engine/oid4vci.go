package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/issuermetadata"
	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/oidc"
	"github.com/sirosfoundation/go-wallet-backend/pkg/trust"
)

// MetadataResolver resolves OpenID4VCI issuer metadata.
type MetadataResolver interface {
	ResolveWithInfo(ctx context.Context, issuerURL string) (*issuermetadata.ResolveResult, error)
}

// CredentialIssuerLookup looks up registered credential issuers by identifier within a tenant.
// This interface is satisfied by storage.IssuerStore.
type CredentialIssuerLookup interface {
	GetByIdentifier(ctx context.Context, tenantID domain.TenantID, identifier string) (*domain.CredentialIssuer, error)
}

// OID4VCIHandler handles OpenID4VCI credential issuance flows
type OID4VCIHandler struct {
	BaseHandler
	httpClient           *http.Client
	metadataResolver     MetadataResolver
	issuerLookup         CredentialIssuerLookup // optional; nil-safe
	dpopKey              *ecdsa.PrivateKey      // ephemeral DPoP key pair (RFC 9449)
	dpopNonce            string                 // server-provided DPoP nonce (RFC 9449 §8)
	attestationChallenge string                 // server-provided Client Attestation PoP challenge (attestation-based client auth)
	challengeEndpoint    string                 // AS challenge endpoint for fetching attestation challenges
	noClientAttestation  bool                   // the AS metadata says it does not take client attestation (see supportsClientAttestation)
	dpopAlgs             []string               // the AS's dpop_signing_alg_values_supported; nil when it declares none
	dpopKeyDeferred      bool                   // legacy mode was settled before AS discovery: the key is generated at the first DPoP proof
	asDocumentServed     bool                   // a matching AS document was served (token_endpoint guess is then forbidden)
	asMetadataFetched    bool                   // AS metadata fetch attempted (see fetchOAuthMetadata)
	redirectURI          string
	// encryptedNotificationRegistered is set once the notification context of
	// an encrypted response has been registered for this issuance, so a later
	// step (deferred polling, completion) cannot recreate a context the client
	// already consumed with an early credential_notification. The issuance
	// loop resets it per configuration (#549): one guard per response, not one
	// for the whole flow.
	encryptedNotificationRegistered bool
	// issuanceMultiConfig is set while the issuance loop runs over more than
	// one configuration (#549): the per-configuration failure paths then
	// suppress their own terminal flow_error (issuanceFailure) - a mid-loop
	// failure must not end the flow while later configurations still issue -
	// and the loop emits the flow's single terminal error itself.
	issuanceMultiConfig bool
	// suppressedIssuanceFailure records the first per-configuration failure
	// whose terminal flow_error a multi-configuration loop suppressed, so the
	// loop can emit exactly one flow error when no configuration issued.
	suppressedIssuanceFailure *issuanceStepFailure
	// authorizationDetails is what the client asked to be sent on the
	// Authorization Request - see FlowStartMessage.AuthorizationDetails for
	// why the Wallet decides this and the engine only forwards it.
	authorizationDetails []AuthorizationDetail
	clientID             string            // effective OAuth client_id; defaults to redirectURI, overridden by registered issuer's ClientID
	clientJWK            *ecdsa.PrivateKey // client private key for private_key_jwt authentication (optional)
	clientKID            string            // key ID from client JWK (for JWT kid header)
	authServerIssuer     string            // AS issuer URL (for private_key_jwt aud claim)

	// Client attestation provider for OAuth-Client-Attestation-based auth
	// (draft-ietf-oauth-attestation-based-client-auth-04).
	// When available, takes precedence over private_key_jwt.
	// Legacy mode only (see clientAuthMode): in client-held mode the WIA and
	// a fresh PoP arrive with every SignActionSignClientAuth response.
	attestationProvider ClientAttestationProvider
	// legacyAttestationRequested records that the one-shot
	// SignActionRequestAttestation of legacy mode has been sent, so a flow
	// whose client declined is not asked again on every request.
	legacyAttestationRequested bool

	// clientAuthMode and dpopKeyID implement engine-requested DPoP signing
	// (go-wallet-backend#317): see clientauth.go. dpopKey above is only set
	// in legacy mode.
	clientAuthMode clientAuthMode
	dpopKeyID      string
}

// NewOID4VCIHandlerFactory returns a FlowHandlerFactory that shares the given
// MetadataResolver across all handler instances, so the resolver's TTL cache
// deduplicates metadata fetches across flows.
// issuerLookup is optional (nil-safe); when provided, fetchMetadata also returns
// the registered-issuer record from backend storage so callers have the same
// enriched view as the /v1/resolve HTTP endpoint.
func NewOID4VCIHandlerFactory(resolver MetadataResolver, issuerLookup CredentialIssuerLookup) FlowHandlerFactory {
	return func(flow *Flow, cfg *config.Config, logger *zap.Logger, trustSvc *TrustService, registry *RegistryClient, verifiers storage.VerifierStore, trustCache *TrustCache) (FlowHandler, error) {
		return &OID4VCIHandler{
			BaseHandler: BaseHandler{
				Flow:     flow,
				Config:   cfg,
				Logger:   logger,
				TrustSvc: trustSvc,
				Registry: registry,
			},
			httpClient:       cfg.HTTPClient.NewHTTPClient(0),
			metadataResolver: resolver,
			issuerLookup:     issuerLookup,
		}, nil
	}
}

// OID4VCI data structures

// oauthServerMetadata contains the OAuth Authorization Server metadata fields
// relevant for the OID4VCI authorization code flow.
type oauthServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint"`
	RequirePushedAuthorizationRequests         bool     `json:"require_pushed_authorization_requests"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	ChallengeEndpoint                          string   `json:"challenge_endpoint"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	codeChallengeMethodsDeclared               bool
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	tokenEndpointAuthMethodsDeclared           bool
	// DPoPSigningAlgValuesSupported is the JWS algorithms the AS takes for
	// DPoP proofs (RFC 9449 section 5.1).
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
}

// clientAuthAttestation is the client authentication method name of
// attestation-based client authentication
// (draft-ietf-oauth-attestation-based-client-auth).
const clientAuthAttestation = "attest_jwt_client_auth"

// UnmarshalJSON preserves whether code_challenge_methods_supported was present
// so supportsPKCE can distinguish an absent field from an explicit empty list.
func (m *oauthServerMetadata) UnmarshalJSON(data []byte) error {
	type alias struct {
		Issuer                                     string    `json:"issuer"`
		AuthorizationEndpoint                      string    `json:"authorization_endpoint"`
		TokenEndpoint                              string    `json:"token_endpoint"`
		PushedAuthorizationRequestEndpoint         string    `json:"pushed_authorization_request_endpoint"`
		RequirePushedAuthorizationRequests         bool      `json:"require_pushed_authorization_requests"`
		AuthorizationResponseIssParameterSupported bool      `json:"authorization_response_iss_parameter_supported"`
		ChallengeEndpoint                          string    `json:"challenge_endpoint"`
		CodeChallengeMethodsSupported              *[]string `json:"code_challenge_methods_supported"`
		TokenEndpointAuthMethodsSupported          *[]string `json:"token_endpoint_auth_methods_supported"`
		DPoPSigningAlgValuesSupported              []string  `json:"dpop_signing_alg_values_supported"`
	}
	var aux alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	m.Issuer = aux.Issuer
	m.AuthorizationEndpoint = aux.AuthorizationEndpoint
	m.TokenEndpoint = aux.TokenEndpoint
	m.PushedAuthorizationRequestEndpoint = aux.PushedAuthorizationRequestEndpoint
	m.RequirePushedAuthorizationRequests = aux.RequirePushedAuthorizationRequests
	m.AuthorizationResponseIssParameterSupported = aux.AuthorizationResponseIssParameterSupported
	m.ChallengeEndpoint = aux.ChallengeEndpoint
	m.codeChallengeMethodsDeclared = aux.CodeChallengeMethodsSupported != nil
	if aux.CodeChallengeMethodsSupported != nil {
		m.CodeChallengeMethodsSupported = *aux.CodeChallengeMethodsSupported
	}
	m.DPoPSigningAlgValuesSupported = aux.DPoPSigningAlgValuesSupported
	m.tokenEndpointAuthMethodsDeclared = aux.TokenEndpointAuthMethodsSupported != nil
	if aux.TokenEndpointAuthMethodsSupported != nil {
		m.TokenEndpointAuthMethodsSupported = *aux.TokenEndpointAuthMethodsSupported
	}
	return nil
}

// supportsClientAttestation reports whether client attestation is sent to
// this authorization server. A declared token_endpoint_auth_methods_supported
// that does not name attest_jwt_client_auth says the server does not take it;
// when the member is absent the attestation is sent, and a server that does
// not know it ignores the headers. The list governs the pushed authorization
// request endpoint too (RFC 9126 section 2).
func (m *oauthServerMetadata) supportsClientAttestation() bool {
	if m == nil || !m.tokenEndpointAuthMethodsDeclared {
		return true
	}
	return slices.Contains(m.TokenEndpointAuthMethodsSupported, clientAuthAttestation)
}

// supportsPKCE returns true if the AS metadata indicates S256 PKCE support,
// or if code_challenge_methods_supported is absent (assume support per OID4VCI spec).
// An explicitly empty list is treated as "no PKCE support declared".
func (m *oauthServerMetadata) supportsPKCE() bool {
	if !m.codeChallengeMethodsDeclared {
		// Not declared — assume S256 is supported (OID4VCI spec default)
		return true
	}
	for _, method := range m.CodeChallengeMethodsSupported {
		if method == "S256" {
			return true
		}
	}
	return false
}

// generateCodeVerifier creates a cryptographically random PKCE code_verifier (RFC 7636 §4.1).
func generateCodeVerifier() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("failed to generate code verifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// computeCodeChallenge computes the S256 PKCE code_challenge for a given verifier (RFC 7636 §4.2).
func computeCodeChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// CredentialOffer represents an OpenID4VCI credential offer
type CredentialOffer struct {
	CredentialIssuer           string                 `json:"credential_issuer"`
	CredentialConfigurationIDs []string               `json:"credential_configuration_ids"`
	Grants                     map[string]interface{} `json:"grants,omitempty"`
}

// IssuerMetadata represents OpenID4VCI issuer metadata
type IssuerMetadata struct {
	CredentialIssuer                  string                   `json:"credential_issuer"`
	CredentialEndpoint                string                   `json:"credential_endpoint"`
	TokenEndpoint                     string                   `json:"token_endpoint,omitempty"`
	NonceEndpoint                     string                   `json:"nonce_endpoint,omitempty"`
	NotificationEndpoint              string                   `json:"notification_endpoint,omitempty"`
	AuthorizationServer               string                   `json:"authorization_server,omitempty"`
	AuthorizationServers              []string                 `json:"authorization_servers,omitempty"`
	Display                           []IssuerDisplay          `json:"display,omitempty"`
	CredentialConfigurationsSupported CredentialConfigurations `json:"credential_configurations_supported,omitempty"`
	// Credential response encryption configuration
	CredentialResponseEncryption *CredentialResponseEncryptionConfig `json:"credential_response_encryption,omitempty"`
	// Credential request encryption configuration (OID4VCI 1.0 §10, §12.2.4)
	CredentialRequestEncryption *CredentialRequestEncryptionConfig `json:"credential_request_encryption,omitempty"`
	// Batch credential issuance configuration (OID4VCI §E.1)
	BatchCredentialIssuance *BatchCredentialIssuance `json:"batch_credential_issuance,omitempty"`
	// mDOC IACA certificates URL
	MdocIacasURI string `json:"mdoc_iacas_uri,omitempty"`
	// Signed metadata JWT (contains x5c or jwk for trust evaluation)
	SignedMetadata string `json:"signed_metadata,omitempty"`
	// Inline JWKS for issuer keys
	JWKS json.RawMessage `json:"jwks,omitempty"`
	// JWKS URI for issuer keys
	JWKsURI string `json:"jwks_uri,omitempty"`
}

// authorizationServer returns the authorization server URL, preferring
// authorization_servers (array, OID4VCI 1.0 Final) over authorization_server (singular, deprecated).
func (m *IssuerMetadata) authorizationServer() string {
	for _, s := range m.AuthorizationServers {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return m.AuthorizationServer
}

// reports whether two URLs share scheme, host, and
// (default-normalized) port.
func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Hostname(), ub.Hostname()) &&
		originPort(ua) == originPort(ub)
}

// returns the effective port for a URL, filling in the scheme's
// default when none is explicit so https://h and https://h:443 compare equal.
func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// BatchCredentialIssuance contains batch credential issuance configuration from issuer metadata.
type BatchCredentialIssuance struct {
	BatchSize int `json:"batch_size"`
}

// IssuerDisplay represents issuer display information
type IssuerDisplay struct {
	Name   string    `json:"name"`
	Locale string    `json:"locale,omitempty"`
	Logo   *LogoInfo `json:"logo,omitempty"`
}

// CredentialConfig represents a credential configuration
type CredentialConfig struct {
	Format              string                 `json:"format"`
	VCT                 string                 `json:"vct,omitempty"`
	Doctype             string                 `json:"doctype,omitempty"`
	Scope               string                 `json:"scope,omitempty"`
	Display             []CredentialDisplay    `json:"display,omitempty"`
	ProofTypesSupported map[string]interface{} `json:"proof_types_supported,omitempty"`
	// Claims is the pre-1.0 location of claim metadata; 1.0 moved it under
	// credential_metadata. Kept raw and unread so an issuer that publishes it
	// in either shape (some send an array) does not fail the whole document (#370).
	Claims json.RawMessage `json:"claims,omitempty"`
	// CredentialMetadata is the 1.0/1.1 credential_metadata member, kept raw.
	// The engine reads only its org.siros.secret_seed advertisement (see
	// secretSeedAdvertised); display data is never taken from it here.
	CredentialMetadata json.RawMessage `json:"credential_metadata,omitempty"`
}

// CredentialConfigurations is credential_configurations_supported, decoded
// one entry at a time.
//
// A configuration that does not match CredentialConfig is omitted. That
// includes a format value that is not a string, and any other field in that
// same object whose JSON type does not match (encoding/json rejects the
// whole object once one field fails). The rest of the issuer metadata,
// including every credential that does parse, is kept.
type CredentialConfigurations map[string]CredentialConfig

// UnmarshalJSON decodes each credential configuration independently.
//
// The map itself must be a JSON object. A document-level type error (an
// array or a scalar in place of the map) is still returned, because there
// is no individual credential to skip.
func (c *CredentialConfigurations) UnmarshalJSON(data []byte) error {
	if strings.TrimSpace(string(data)) == "null" {
		// Clear, as encoding/json does for a map, so a reused value never
		// keeps the previous document's configurations.
		*c = nil
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("credential_configurations_supported: %w", err)
	}
	parsed := make(CredentialConfigurations, len(raw))
	for id, entry := range raw {
		var cfg CredentialConfig
		if err := json.Unmarshal(entry, &cfg); err != nil {
			continue
		}
		// A malformed org.siros.secret_seed advertisement means the
		// configuration is not offered (privatedata-spec 5A.3).
		if present, ok := SecretSeedAdvertisement(cfg.CredentialMetadata); present && !ok {
			continue
		}
		// Likewise for a malformed org.siros.holder_commitments advertisement.
		if present, _, ok := HolderCommitmentsAdvertisement(cfg.CredentialMetadata); present && !ok {
			continue
		}
		parsed[id] = cfg
	}
	*c = parsed
	return nil
}

// CredentialDisplay represents credential display information
type CredentialDisplay struct {
	Name            string    `json:"name"`
	Description     string    `json:"description,omitempty"`
	Locale          string    `json:"locale,omitempty"`
	Logo            *LogoInfo `json:"logo,omitempty"`
	TextColor       string    `json:"text_color,omitempty"`
	BackgroundColor string    `json:"background_color,omitempty"`
}

// TokenResponse represents OAuth token endpoint response
type TokenResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	CNonce          string `json:"c_nonce,omitempty"`
	CNonceExpiresIn int    `json:"c_nonce_expires_in,omitempty"`
	// AuthorizationDetails is what the Authorization Server granted in
	// response to the ones we asked for (OID4VCI 1.0 §6). When it names
	// credential identifiers, the Credential Request must use one of them
	// instead of a credential_configuration_id - see requestCredential.
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitempty"`
}

// CredentialResponse represents credential endpoint response
type CredentialResponse struct {
	Credential      interface{}   `json:"credential,omitempty"`
	Credentials     []interface{} `json:"credentials,omitempty"`
	CNonce          string        `json:"c_nonce,omitempty"`
	CNonceExpiresIn int           `json:"c_nonce_expires_in,omitempty"`
	TransactionID   string        `json:"transaction_id,omitempty"`
	Interval        int           `json:"interval,omitempty"`
	NotificationID  string        `json:"notification_id,omitempty"`
	// CredentialMetadata is the raw response-level credential_metadata of a
	// PLAIN response. It may carry a secret (org.siros.secret_seed): never log
	// it; only displayMetadata(...) of it may leave the engine.
	CredentialMetadata json.RawMessage `json:"credential_metadata,omitempty"`

	// The fields below are local state, never part of the wire format.

	// Encrypted records that the issuer answered with a JWE encrypted to the
	// client's key. The engine relayed it unread: Credential, Credentials,
	// CNonce and NotificationID are then empty, and only TransactionID,
	// Interval and CredentialCount (what the client reported) are set.
	Encrypted bool `json:"-"`
	// CredentialCount is the number of credentials in an encrypted response,
	// as reported by the client.
	CredentialCount int `json:"-"`
	// ResponseEncryption is the encryption the request asked for, when it was
	// actually sent, so deferred requests ask for the same.
	ResponseEncryption *responseEncryption `json:"-"`
}

// AvailableCredential represents a credential available for selection
type AvailableCredential struct {
	ID      string             `json:"id"`
	Display *CredentialDisplay `json:"display,omitempty"`
	Format  string             `json:"format"`
	VCT     string             `json:"vct,omitempty"`
}

// CredentialResponseEncryptionConfig represents the issuer's credential_response_encryption metadata.
type CredentialResponseEncryptionConfig struct {
	AlgValuesSupported []string `json:"alg_values_supported"`
	EncValuesSupported []string `json:"enc_values_supported"`
	EncryptionRequired bool     `json:"encryption_required"`
}

// supportsAlg returns true if the encryption config supports the given algorithm.
func (c *CredentialResponseEncryptionConfig) supportsAlg(alg string) bool {
	for _, a := range c.AlgValuesSupported {
		if a == alg {
			return true
		}
	}
	return false
}

// supportsEnc returns true if the encryption config supports the given content encryption.
func (c *CredentialResponseEncryptionConfig) supportsEnc(enc string) bool {
	for _, e := range c.EncValuesSupported {
		if e == enc {
			return true
		}
	}
	return false
}

// dpopKeyAlgorithm is a JWS algorithm of an engine-held DPoP key.
type dpopKeyAlgorithm struct {
	alg    string
	curve  elliptic.Curve
	method jwt.SigningMethod
}

// dpopKeyAlgorithms are the algorithms an engine-held DPoP key signs with, in
// order of preference, each with the curve of its key.
var dpopKeyAlgorithms = []dpopKeyAlgorithm{
	{"ES256", elliptic.P256(), jwt.SigningMethodES256},
	{"ES384", elliptic.P384(), jwt.SigningMethodES384},
}

// errNoDPoPAlgorithm reports an AS whose dpop_signing_alg_values_supported
// names no algorithm an engine-held key signs with.
var errNoDPoPAlgorithm = errors.New("authorization server supports no DPoP signing algorithm of the engine (ES256, ES384)")

// generateDPoPKey creates an ephemeral P-256 key pair for DPoP proofs (RFC 9449).
func generateDPoPKey() (*ecdsa.PrivateKey, error) {
	return generateDPoPKeyFor(nil)
}

// generateDPoPKeyFor creates an ephemeral DPoP key for the first algorithm of
// dpopKeyAlgorithms that supported names. A nil supported (the AS declares no
// dpop_signing_alg_values_supported) gives a P-256 key; a declared empty list
// names no algorithm and is refused.
func generateDPoPKeyFor(supported []string) (*ecdsa.PrivateKey, error) {
	for _, a := range dpopKeyAlgorithms {
		if supported == nil || slices.Contains(supported, a.alg) {
			return ecdsa.GenerateKey(a.curve, rand.Reader)
		}
	}
	return nil, errNoDPoPAlgorithm
}

// dpopSigningMethod returns the JWS algorithm of a DPoP key, which its curve
// decides.
func dpopSigningMethod(key *ecdsa.PrivateKey) (jwt.SigningMethod, error) {
	for _, a := range dpopKeyAlgorithms {
		if key.Curve == a.curve {
			return a.method, nil
		}
	}
	return nil, errors.New("unsupported DPoP key curve")
}

// dpopPrivateKeyJWK exports the DPoP key as a private JWK so the client can
// hold onto it (in its own privatedata store) across the renewal boundary.
// vc's refresh_token grant binds the token to the exact DPoP key used at
// initial issuance (RFC 9449/ARF 3.0 §6.6.6.2.2 sender-constraining) and a
// later renewal must present that same key - but this handler generates a
// fresh ephemeral h.dpopKey per flow and never persists it itself (per this
// codebase's rule that only the client, via privatedata, holds keys
// long-term). Round-tripping the JWK through the client is what lets a
// later renewal reconstruct the identical key in-memory for that one
// exchange, instead of the backend storing it.
func dpopPrivateKeyJWK(key *ecdsa.PrivateKey) (string, error) {
	fields, err := ecPublicKeyJWK(&key.PublicKey)
	if err != nil {
		return "", fmt.Errorf("dpopPrivateKeyJWK: %w", err)
	}
	raw, err := key.Bytes()
	if err != nil {
		return "", fmt.Errorf("dpopPrivateKeyJWK: %w", err)
	}
	fields["d"] = base64.RawURLEncoding.EncodeToString(raw)
	b, err := json.Marshal(fields)
	if err != nil {
		return "", fmt.Errorf("dpopPrivateKeyJWK: marshal: %w", err)
	}
	return string(b), nil
}

// parseDPoPPrivateKeyJWK reconstructs the ecdsa.PrivateKey a client supplies
// on a renewal request, previously obtained via dpopPrivateKeyJWK.
func parseDPoPPrivateKeyJWK(jwkJSON string) (*ecdsa.PrivateKey, error) {
	var raw struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		D   string `json:"d"`
	}
	if err := json.Unmarshal([]byte(jwkJSON), &raw); err != nil {
		return nil, fmt.Errorf("parseDPoPPrivateKeyJWK: invalid JSON: %w", err)
	}
	var curve elliptic.Curve
	for _, a := range dpopKeyAlgorithms {
		if raw.Kty == "EC" && raw.Crv == jwk.NameForCurve(a.curve) {
			curve = a.curve
		}
	}
	if curve == nil {
		return nil, fmt.Errorf("parseDPoPPrivateKeyJWK: unsupported kty/crv %q/%q", raw.Kty, raw.Crv)
	}
	d, err := base64.RawURLEncoding.DecodeString(raw.D)
	if err != nil {
		return nil, fmt.Errorf("parseDPoPPrivateKeyJWK: invalid d: %w", err)
	}
	priv, err := ecdsa.ParseRawPrivateKey(curve, d)
	if err != nil {
		return nil, fmt.Errorf("parseDPoPPrivateKeyJWK: invalid key material: %w", err)
	}
	return priv, nil
}

// ecPublicKeyJWK returns the public JWK of a DPoP key (P-256 or P-384) as a map.
func ecPublicKeyJWK(pub *ecdsa.PublicKey) (map[string]interface{}, error) {
	if pub == nil || !slices.ContainsFunc(dpopKeyAlgorithms, func(a dpopKeyAlgorithm) bool { return a.curve == pub.Curve }) {
		return nil, errors.New("ecPublicKeyJWK: unsupported DPoP key curve")
	}
	fields, err := jwk.FromPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("ecPublicKeyJWK: %w", err)
	}
	return fields, nil
}

// createDPoPProof creates a DPoP proof JWT per RFC 9449 §4.2.
// accessToken should be empty for token endpoint requests, non-empty for resource requests.
// nonce is the server-provided DPoP nonce (may be empty).
func createDPoPProof(key *ecdsa.PrivateKey, htm, htu, accessToken, nonce string) (string, error) {
	claims := jwt.MapClaims{
		"jti": uuid.New().String(),
		"htm": htm,
		"htu": htu,
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		// ath: base64url(SHA-256(access_token)) per RFC 9449 §4.2
		h := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(h[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}

	method, err := dpopSigningMethod(key)
	if err != nil {
		return "", err
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = "dpop+jwt"
	pubJWK, err := ecPublicKeyJWK(&key.PublicKey)
	if err != nil {
		return "", err
	}
	tok.Header["jwk"] = pubJWK

	return tok.SignedString(key)
}

// setDPoPHeader adds a DPoP proof header to the request if h.dpopKey is set.
// For token requests, accessToken should be empty; for resource requests it should contain the access token.
func (h *OID4VCIHandler) setDPoPHeader(req *http.Request, htu, accessToken string) error {
	if h.dpopKey == nil {
		return nil
	}
	proof, err := createDPoPProof(h.dpopKey, req.Method, htu, accessToken, h.dpopNonce)
	if err != nil {
		return fmt.Errorf("failed to create DPoP proof: %w", err)
	}
	req.Header.Set("DPoP", proof)
	return nil
}

// updateDPoPNonce stores a server-provided DPoP nonce for subsequent requests (RFC 9449 §8).
func (h *OID4VCIHandler) updateDPoPNonce(resp *http.Response) {
	if nonce := resp.Header.Get("DPoP-Nonce"); nonce != "" {
		h.dpopNonce = nonce
	}
}

// isDPoPNonceError returns true if the response indicates a DPoP nonce is required.
func isDPoPNonceError(resp *http.Response) bool {
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized {
		return false
	}
	return resp.Header.Get("DPoP-Nonce") != ""
}

// maxTokenAttempts bounds the token request retry loop (see doTokenExchange).
const maxTokenAttempts = 4

// errAttestationChallenge is returned internally once a use_attestation_challenge
// rejection has been handled and a fresh challenge obtained, signalling the caller
// to retry the request with the Client Attestation PoP carrying it.
var errAttestationChallenge = errors.New("attestation challenge required")

// isAttestationChallengeError reports whether an error response is an AS demand
// for a server-provided challenge in the Client Attestation PoP
// (draft-ietf-oauth-attestation-based-client-auth).
func isAttestationChallengeError(statusCode int, body []byte) bool {
	if statusCode != http.StatusBadRequest && statusCode != http.StatusUnauthorized {
		return false
	}
	var oauthErr OAuthError
	if err := json.Unmarshal(body, &oauthErr); err == nil {
		return oauthErr.Error == "use_attestation_challenge"
	}
	return false
}

// resolveAttestationChallenge obtains a fresh Client Attestation PoP challenge
// after a use_attestation_challenge rejection. It prefers a challenge echoed in
// the response's OAuth-Client-Attestation-Challenge header and otherwise POSTs
// the AS challenge endpoint, lazily discovering that endpoint from AS metadata
// (via metadata, when non-nil) for token-only flows that never fetched it. It
// stores the challenge and, in legacy mode, discards the previously requested
// WIA+PoP so the next resolveClientAuth re-requests one bound to it. Returns
// false when no challenge could be obtained.
func (h *OID4VCIHandler) resolveAttestationChallenge(ctx context.Context, resp *http.Response, metadata *IssuerMetadata) bool {
	challenge := resp.Header.Get("OAuth-Client-Attestation-Challenge")
	if challenge == "" {
		// A spec-conformant AS returns the challenge in the header above; the
		// endpoint is a fallback. Discover it lazily so token-only flows (which
		// may skip AS-metadata fetch when token_endpoint is already known) can
		// still use it.
		if h.challengeEndpoint == "" && metadata != nil {
			// Sets h.challengeEndpoint on success; a discovery failure just
			// means no endpoint is known (no challenge can be obtained).
			if _, err := h.fetchOAuthMetadata(ctx, metadata); err != nil {
				h.Logger.Debug("attestation challenge endpoint discovery failed", zap.Error(err))
			}
		}
		if h.challengeEndpoint != "" {
			var err error
			challenge, err = h.fetchAttestationChallenge(ctx, h.challengeEndpoint)
			if err != nil {
				h.Logger.Debug("failed to obtain attestation challenge", zap.Error(err))
				return false
			}
		}
	}
	if challenge == "" {
		return false
	}
	h.attestationChallenge = challenge
	// Force the legacy one-shot attestation to be re-requested with the challenge.
	h.attestationProvider = nil
	h.legacyAttestationRequested = false
	return true
}

// prepareAttestationChallenge fetches a challenge from the AS challenge
// endpoint before a new PoP is signed, so the request is not first rejected
// with use_attestation_challenge. Failure is not fatal.
func (h *OID4VCIHandler) prepareAttestationChallenge(ctx context.Context) {
	if h.attestationChallenge != "" || h.challengeEndpoint == "" {
		return
	}
	challenge, err := h.fetchAttestationChallenge(ctx, h.challengeEndpoint)
	if err != nil {
		h.Logger.Debug("failed to prefetch attestation challenge; proceeding without", zap.Error(err))
		return
	}
	h.attestationChallenge = challenge
}

// spendAttestationChallenge retires the pending challenge once the AS has
// accepted a request carrying it. In legacy mode the WIA+PoP is requested once
// and replayed, so a PoP bound to the now-spent challenge must not be replayed
// on the next request (e.g. the token request after PAR): drop it so the next
// resolveLegacyClientAuth re-requests one with a fresh challenge. A pre-supplied
// attestation (legacyAttestationRequested false) is left alone.
func (h *OID4VCIHandler) spendAttestationChallenge() {
	if h.attestationChallenge == "" {
		return
	}
	h.attestationChallenge = ""
	if h.clientAuthMode == clientAuthLegacy && h.legacyAttestationRequested && h.attestationProvider != nil {
		h.attestationProvider = nil
		h.legacyAttestationRequested = false
	}
}

// fetchAttestationChallenge POSTs the AS challenge endpoint to obtain a fresh
// Client Attestation PoP challenge. A DPoP-Nonce response header, if present,
// is captured for subsequent DPoP proofs.
func (h *OID4VCIHandler) fetchAttestationChallenge(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("creating attestation challenge request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("attestation challenge request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	h.updateDPoPNonce(resp)

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return "", fmt.Errorf("challenge endpoint returned status %d: %s", resp.StatusCode, string(body))
	}

	// draft-ietf-oauth-attestation-based-client-auth's challenge endpoint
	// returns the fresh challenge in the OAuth-Client-Attestation-Challenge
	// response header - the body may be empty. A JSON
	// {"attestation_challenge": ...} body is accepted as a compatibility
	// fallback for ASes that don't follow that convention.
	if challenge := resp.Header.Get("OAuth-Client-Attestation-Challenge"); challenge != "" {
		return challenge, nil
	}

	var challengeResp struct {
		AttestationChallenge string `json:"attestation_challenge"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxErrorBodyBytes)).Decode(&challengeResp); err != nil {
		return "", fmt.Errorf("parsing challenge response: %w", err)
	}
	if challengeResp.AttestationChallenge == "" {
		return "", errors.New("challenge endpoint returned empty attestation_challenge")
	}
	return challengeResp.AttestationChallenge, nil
}

// fetchNonce calls the OID4VCI Nonce Endpoint (§7) to obtain a fresh c_nonce.
// Per the spec, the Nonce Endpoint does not require authentication.
// Returns the nonce value or an error.
func (h *OID4VCIHandler) fetchNonce(ctx context.Context, nonceEndpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", nonceEndpoint, nil)
	if err != nil {
		return "", fmt.Errorf("creating nonce request: %w", err)
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("nonce request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return "", fmt.Errorf("nonce endpoint returned status %d: %s", resp.StatusCode, string(body))
	}

	var nonceResp struct {
		CNonce          string `json:"c_nonce"`
		CNonceExpiresIn int    `json:"c_nonce_expires_in,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&nonceResp); err != nil {
		return "", fmt.Errorf("parsing nonce response: %w", err)
	}
	if nonceResp.CNonce == "" {
		return "", errors.New("nonce endpoint returned empty c_nonce")
	}
	h.Logger.Debug("obtained c_nonce from nonce endpoint", zap.String("nonce_endpoint", nonceEndpoint))
	return nonceResp.CNonce, nil
}

// parseECPrivateKeyJWK parses a JSON-encoded EC private JWK into an *ecdsa.PrivateKey
// and returns the key ID (kid) if present.
func parseECPrivateKeyJWK(jwkJSON string) (*ecdsa.PrivateKey, string, error) {
	var raw struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		D   string `json:"d"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal([]byte(jwkJSON), &raw); err != nil {
		return nil, "", fmt.Errorf("parsing JWK JSON: %w", err)
	}
	if raw.Kty != "EC" {
		return nil, "", fmt.Errorf("unsupported key type %q, expected EC", raw.Kty)
	}

	var curve elliptic.Curve
	switch raw.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		return nil, "", fmt.Errorf("unsupported curve %q", raw.Crv)
	}

	dBytes, err := base64.RawURLEncoding.DecodeString(raw.D)
	if err != nil {
		return nil, "", fmt.Errorf("decoding d: %w", err)
	}

	// ParseRawPrivateKey derives the public key from d itself rather than
	// trusting the JWK's own x/y fields (which this function previously
	// decoded and stuffed in unchecked) - strictly more correct, and drops
	// the deprecated PublicKey.X/Y/PrivateKey.D field construction.
	key, err := ecdsa.ParseRawPrivateKey(curve, dBytes)
	if err != nil {
		return nil, "", fmt.Errorf("parsing raw private key: %w", err)
	}
	return key, raw.Kid, nil
}

// createClientAssertion creates a client_assertion JWT for private_key_jwt authentication
// per RFC 7523 §2.2 and OpenID Connect Core §9.
// The aud claim MUST be the authorization server's issuer identifier (not the token endpoint).
func createClientAssertion(key *ecdsa.PrivateKey, kid, clientID, audience string) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": clientID,
		"sub": clientID,
		"aud": audience,
		"jti": uuid.New().String(),
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}

	signingMethod := jwt.SigningMethodES256
	if key.Curve == elliptic.P384() {
		signingMethod = jwt.SigningMethodES384
	}

	tok := jwt.NewWithClaims(signingMethod, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	return tok.SignedString(key)
}

// setClientAuth adds client authentication parameters to the request form data.
// Priority: attestation-based auth (§3.1) > private_key_jwt > client_id only.
// When the request carries attestation (attested, resolved beforehand by
// resolveClientAuth), client_id is still set in form data (some AS require it)
// but the actual auth is via the OAuth-Client-Attestation HTTP headers.
func (h *OID4VCIHandler) setClientAuth(data url.Values, attested bool) error {
	data.Set("client_id", h.clientID)

	// When the request is attested, form-body auth is not used; the
	// attestation goes in HTTP headers.
	if attested {
		return nil
	}

	if h.clientJWK == nil {
		return nil
	}
	assertion, err := createClientAssertion(h.clientJWK, h.clientKID, h.clientID, h.authServerIssuer)
	if err != nil {
		return fmt.Errorf("failed to create client assertion: %w", err)
	}
	data.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	data.Set("client_assertion", assertion)
	return nil
}

// parClientAuth resolves the client authentication of a pushed authorization
// request: client attestation, unless the AS metadata says it does not take it.
func (h *OID4VCIHandler) parClientAuth(ctx context.Context) (clientAuthHeaders, error) {
	return h.resolveClientAuth(ctx, clientAuthNeeds{attestation: !h.noClientAttestation})
}

// attestationRequestTimeout bounds how long requestClientAttestation waits for
// the client's sign_response. Shorter than Session.RequestSign's 30s default
// because this step is best-effort and, unlike proof/presentation signing,
// involves no user interaction: the client only fetches its WIA and signs a
// PoP. A package var rather than a const so tests can shorten it.
var attestationRequestTimeout = 10 * time.Second

// requestClientAttestation asks the client to supply a Wallet Instance
// Attestation (WIA) and matching PoP, then wires up h.attestationProvider so
// the PAR/token request carries OAuth-Client-Attestation[-PoP] headers
// (draft-ietf-oauth-attestation-based-client-auth §3.1).
//
// It runs here because the PoP audience (h.authServerIssuer) is only known
// after metadata fetch. The client signs the PoP locally; its instance key
// never reaches the backend.
//
// Any failure leaves h.attestationProvider unchanged and the flow proceeds without
// client attestation (falling back to private_key_jwt or client_id when
// configured); an issuer that requires attestation rejects on its own.
func (h *OID4VCIHandler) requestClientAttestation(ctx context.Context) {
	// Skip entirely if the context is already done
	if err := ctx.Err(); err != nil {
		return
	}
	// Bound the wait: a client that predates SignActionRequestAttestation
	// never answers, and Session.RequestSign's default 30s would stall every
	// such issuance before falling back to other client auth.
	ctx, cancel := context.WithTimeout(ctx, attestationRequestTimeout)
	defer cancel()
	resp, err := h.RequestSign(ctx, SignActionRequestAttestation, SignRequestParams{
		Audience:             h.authServerIssuer,     // PoP aud = the AS the token request is sent to
		Issuer:               h.clientID,             // WIA sub / PoP iss = this flow's effective client_id
		AttestationChallenge: h.attestationChallenge, // server challenge for the PoP, when one was demanded
	})
	if err != nil {
		h.Logger.Debug("client attestation request skipped",
			zap.String("client_id", h.clientID),
			zap.Error(err))
		return
	}
	if resp.ClientAttestation == "" || resp.ClientAttestationPoP == "" {
		h.Logger.Debug("client returned no attestation; proceeding without",
			zap.String("client_id", h.clientID))
		return
	}
	h.attestationProvider = &TransportSuppliedAttestation{
		WIA: resp.ClientAttestation,
		PoP: resp.ClientAttestationPoP,
		ID:  h.clientID,
	}
	h.Logger.Info("using OAuth-Client-Attestation authentication (engine-requested, client-signed PoP)",
		zap.String("auth_server_issuer", h.authServerIssuer),
		zap.String("client_id", h.clientID))
}

// OAuthError represents a structured OAuth 2.0 error response (RFC 6749 §5.2).
type OAuthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

// parseOAuthError attempts to parse a structured OAuth error from a response body.
// Returns the parsed error or a generic error with the status code.
// safeErrorCode returns an OAuth error code for logging: only a short token of
// [A-Za-z0-9_.-] qualifies, anything else is reported as "unrecognized".
func safeErrorCode(code string) string {
	if code == "" {
		return ""
	}
	if len(code) > 64 {
		return "unrecognized"
	}
	for _, r := range code {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
		default:
			return "unrecognized"
		}
	}
	return code
}

func parseOAuthError(statusCode int, body []byte) error {
	var oauthErr OAuthError
	if err := json.Unmarshal(body, &oauthErr); err == nil && oauthErr.Error != "" {
		if oauthErr.ErrorDescription != "" {
			return fmt.Errorf("%s: %s", oauthErr.Error, oauthErr.ErrorDescription)
		}
		return fmt.Errorf("%s", oauthErr.Error)
	}
	return fmt.Errorf("endpoint returned status %d", statusCode)
}

// setAuthorizationHeader sets the Authorization header using DPoP scheme when the token
// was DPoP-bound, otherwise uses Bearer.
func (h *OID4VCIHandler) setAuthorizationHeader(req *http.Request, token *TokenResponse) {
	if strings.EqualFold(token.TokenType, "DPoP") {
		req.Header.Set("Authorization", "DPoP "+token.AccessToken)
	} else {
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	}
}

// buildRenewalOffer synthesizes a single-config CredentialOffer for a renewal
// request (credential re-issuance/renewal plan, Phase 1 Slice 2) - see
// Execute's Step 1 doc comment for the full rationale on why a renewal has no
// fresh credential_offer to parse. Returns an error if either required
// renewal field is missing from msg.
func buildRenewalOffer(msg *FlowStartMessage) (*CredentialOffer, error) {
	if msg.CredentialIssuer == "" || msg.SelectedCredentialConfigurationID == "" {
		return nil, errors.New("renewal request missing credential_issuer or selected_credential_configuration_id")
	}
	return &CredentialOffer{
		CredentialIssuer:           msg.CredentialIssuer,
		CredentialConfigurationIDs: []string{msg.SelectedCredentialConfigurationID},
	}, nil
}

// Execute runs the OID4VCI flow
func (h *OID4VCIHandler) Execute(ctx context.Context, msg *FlowStartMessage) error {
	ctx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	defer cancel()

	// Add tenant context for X-Tenant-ID propagation
	if h.Flow.Session != nil && h.Flow.Session.TenantID != "" {
		ctx = ContextWithTenant(ctx, h.Flow.Session.TenantID)
	}

	h.authorizationDetails = msg.AuthorizationDetails
	if msg.RedirectURI != "" {
		h.redirectURI = msg.RedirectURI
	}

	// Step 1: Parse credential offer, or synthesize one for a renewal request.
	//
	// A renewal (credential re-issuance/renewal plan, Phase 1 Slice 2) has no
	// fresh credential_offer to parse - the client already knows the issuer
	// and credential_configuration_id from the credential being renewed, and
	// supplies a previously-obtained refresh_token instead. Building a
	// synthetic single-config CredentialOffer lets every downstream step
	// (metadata fetch, trust evaluation, awaitCredentialSelection's existing
	// auto-select-when-one path) run completely unchanged; only token
	// acquisition (Step 5, below) and proof generation (requestProofs) differ.
	var offer *CredentialOffer
	if msg.RefreshToken != "" {
		var err error
		offer, err = buildRenewalOffer(msg)
		if err != nil {
			_ = h.Error(StepParsingOffer, ErrCodeOfferParseError, err.Error())
			return err
		}
	} else {
		var err error
		offer, err = h.parseOffer(ctx, msg)
		if err != nil {
			h.Logger.Debug("failed to parse offer", zap.Error(err))
			_ = h.Error(StepParsingOffer, ErrCodeOfferParseError, ErrCodeOfferParseError.UserFacingMessage())
			return err
		}
	}
	h.SetData("offer", offer)
	h.SetData("credential_issuer", offer.CredentialIssuer)

	// Step 2: Fetch issuer metadata
	metaResult, err := h.fetchMetadata(ctx, offer.CredentialIssuer)
	if err != nil {
		h.Logger.Debug("failed to fetch metadata", zap.Error(err))
		_ = h.Error(StepFetchingMetadata, ErrCodeMetadataFetchErr, ErrCodeMetadataFetchErr.UserFacingMessage())
		return err
	}
	metadata := metaResult.Metadata
	h.SetData("metadata", metadata)

	// Resolve effective client_id for all subsequent OAuth steps.
	// Default to redirect_uri (OID4VCI §7.1 unregistered-client convention).
	// When the issuer is registered and carries a known client_id, use that instead.
	h.clientID = h.redirectURI
	if r := metaResult.RegisteredIssuer; r != nil && r.ClientID != "" {
		h.clientID = r.ClientID
		h.Logger.Info("using registered client_id for issuer",
			zap.String("client_id", h.clientID),
			zap.String("issuer", offer.CredentialIssuer),
		)
	}

	// Parse client JWK for private_key_jwt authentication if registered
	if r := metaResult.RegisteredIssuer; r != nil && r.ClientJWK != "" {
		key, kid, err := parseECPrivateKeyJWK(r.ClientJWK)
		if err != nil {
			h.Logger.Warn("failed to parse registered client JWK, skipping client authentication",
				zap.Error(err),
				zap.String("issuer", offer.CredentialIssuer),
			)
		} else {
			h.clientJWK = key
			h.clientKID = kid
			h.Logger.Info("using private_key_jwt authentication for issuer",
				zap.String("issuer", offer.CredentialIssuer),
				zap.String("kid", kid),
			)
		}
	}

	// Determine AS issuer URL for private_key_jwt aud claim (RFC 7523 §2.2)
	h.authServerIssuer = metadata.authorizationServer()
	if h.authServerIssuer == "" {
		h.authServerIssuer = metadata.CredentialIssuer
	}

	// Wire up client attestation provider for OAuth-Client-Attestation auth
	// (draft-ietf-oauth-attestation-based-client-auth-04).
	// Priority: transport-supplied WIA+PoP > private_key_jwt (already set above).
	//
	// The instance key NEVER resides on the backend. The client (frontend/SDK)
	// holds it wherever its WSCD type keeps instance keys (browser passkey
	// PRF-encrypted storage, iOS Secure Enclave, Android StrongBox/TEE, or a
	// remote HSM via R2PS — see domain.WSCDType) and signs the PoP locally.
	// The backend simply forwards the client-supplied WIA + PoP as HTTP headers.
	//
	// Two ways the WIA arrives, in priority order:
	//  1. Supplied up front on FlowStartMessage (a client that already resolved
	//     the offer/AS itself). Preferred when present.
	//  2. Engine-requested here via SignActionRequestAttestation.
	//     Best-effort / Tier 3.
	//  3. Engine-requested per request via SignActionSignClientAuth, together
	//     with the DPoP proof (client-held mode, go-wallet-backend#317). This
	//     is what resolveClientAuth tries first when neither of the above
	//     applies; it falls back to 2 for clients without the action.
	if msg.ClientAttestation != "" && msg.ClientAttestationPoP != "" {
		h.useSuppliedAttestation(msg.ClientAttestation, msg.ClientAttestationPoP)
		h.Logger.Info("using OAuth-Client-Attestation authentication (client-signed PoP)",
			zap.String("issuer", offer.CredentialIssuer),
			zap.String("client_id", h.clientID),
		)
	}

	// Step 3: Evaluate trust
	trust, err := h.evaluateTrust(ctx, offer.CredentialIssuer, metadata, metaResult.Validated, metaResult.SignerKeyMaterial)
	if err != nil {
		h.Logger.Debug("issuer trust evaluation failed", zap.Error(err))
		_ = h.Error(StepEvaluatingTrust, ErrCodeUntrustedIssuer, ErrCodeUntrustedIssuer.UserFacingMessage())
		return err
	}

	// Step 4: Select the credential configurations - the SET (#549,
	// Platform-Epics#63). Three sources, in order: the client's flow-start
	// credential_configuration_ids (the set the user already chose - the
	// contract's shape), every offered configuration under the issue_all
	// policy (the default), or the user's subset through the user_selects ask.
	// See selectCredentialConfigurations for all three shapes.
	selectedConfigIDs, err := h.selectCredentialConfigurations(ctx, offer, metadata, msg.CredentialConfigurationIDs)
	if err != nil {
		return err
	}
	h.SetData("selected_credential_configuration_ids", selectedConfigIDs)
	if len(selectedConfigIDs) == 1 {
		// The pick-one compat view the pre-#549 consumers (flow-data
		// readers, tests) expect: kept populated for one, absent
		// otherwise (the set member is the source of truth).
		h.SetData("selected_credential_configuration_id", selectedConfigIDs[0])
	}

	// DPoP key (RFC 9449). A renewal must reuse the key its refresh_token
	// was bound to at issuance (vc's refresh_token grant rejects any other
	// key per RFC 9449/ARF 3.0 §6.6.6.2.2): the client-held key named by
	// dpop_key_id, or the engine-held key it relayed as dpop_jwk (see
	// dpopPrivateKeyJWK's doc comment). Any other flow decides who holds the
	// key at its first authenticated request - see resolveClientAuth.
	switch {
	case msg.RefreshToken != "" && msg.DPoPKeyID != "":
		h.clientAuthMode = clientAuthClientHeld
		h.dpopKeyID = msg.DPoPKeyID
	case msg.RefreshToken != "" && msg.DPoPJWK != "":
		h.dpopKey, err = parseDPoPPrivateKeyJWK(msg.DPoPJWK)
		if err != nil {
			h.Logger.Debug("failed to parse client-supplied DPoP JWK", zap.Error(err))
			_ = h.Error(StepRequestingCredential, ErrCodeSignError, ErrCodeSignError.UserFacingMessage())
			return err
		}
		h.clientAuthMode = clientAuthLegacy
	}

	// Step 5: Handle authorization (renewal, resumption, or fresh grant)
	var token *TokenResponse
	if msg.RefreshToken != "" {
		// Renewal: exchange the client-supplied refresh_token instead of
		// running any authorization/pre-authorized_code grant.
		token, err = h.exchangeRefreshToken(ctx, metadata, msg.RefreshToken)
	} else if msg.AuthCode != "" {
		// Resumption: client already completed OAuth and returned with auth code.
		// Verify the offer actually supports the authorization_code grant.
		if _, ok := offer.Grants["authorization_code"]; !ok {
			_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, "credential offer does not support authorization_code grant")
			return errors.New("cannot resume with auth code: credential offer does not support authorization_code grant")
		}
		token, err = h.resumeWithAuthCode(ctx, msg, metadata)
	} else {
		// Normal flow: handle authorization (pre-auth or auth code grant)
		// - for the whole SELECTED SET: the joined scope, an
		// authorization_details entry per selected configuration, one token.
		token, err = h.handleAuthorization(ctx, offer, metadata, selectedConfigIDs)
	}
	if err != nil {
		return err
	}

	// Steps 6-9 per selected configuration: the issuance loop (#549). One
	// token authorizes the whole set; each configuration gets its own
	// proofs (a fresh key per proof in a batch - the linkability rule),
	// nonce cycle, deferred polling and completion entry. A partial
	// failure reports the per-configuration outcome alongside the
	// successes; it does not abort them (the epic's rule).
	return h.issueCredentials(ctx, metadata, token, selectedConfigIDs, trust, msg.ReissuanceKid)
}

// issueCredentialIssues is the per-configuration outcome of the issuance
// loop: the completed results entry on success, the flow-error report on
// a per-configuration failure (#549's partial-failure semantics).
type issuanceOutcome struct {
	configID string
	results  []CredentialResult
	err      error
}

// issueCredentials runs the issuance loop over the SELECTED SET (#549):
// steps 6 to 9 per configuration - the proofs and the credential request
// (with a full retry on a c_nonce refresh), deferred polling, and the
// completion entry - one token authorizing the whole set. Each
// configuration's proofs bind to a FRESH key (two proofs over the same key
// link the credentials; the SDJWT-10.1 linkability rule), which
// requestProofs derives from its position in the batch (reissuanceKid kept
// for the first, matching the renewal semantics).
//
// Partial failure: a configuration that fails does NOT abort the others -
// its failure is reported (an Error progress per the failing step, the
// outcome recorded) alongside every success, and the flow completes with
// whatever issued. Zero successes is a failed flow (the last error
// returned); one or more successes complete the flow with the failures'
// per-configuration error details attached to the flow data.
func (h *OID4VCIHandler) issueCredentials(ctx context.Context, metadata *IssuerMetadata, token *TokenResponse, selectedConfigIDs []string, trust *TrustInfo, reissuanceKid string) error {
	if len(selectedConfigIDs) == 0 {
		return errors.New("no credential configuration selected for issuance")
	}

	// The linkability rule's kid scheme: the FIRST configuration keeps the
	// reissuance kid (the renewal's same-key re-binding, ISSU_65); every
	// other configuration in the batch signs with a fresh key - passed to
	// requestProofs as an empty reissuanceKid below (see requestProofs'
	// fresh-key derivation).
	outcomes := make([]issuanceOutcome, 0, len(selectedConfigIDs))
	var lastErr error
	var succeeded int
	var lastDisplay json.RawMessage
	var lastEncrypted bool
	// #549: in a multi-configuration loop the per-configuration failure
	// paths suppress their terminal flow_error (issuanceFailure); this loop
	// is the only place the flow's terminal error may be sent. The first
	// suppressed failure is remembered for exactly that emission.
	h.issuanceMultiConfig = len(selectedConfigIDs) > 1
	h.suppressedIssuanceFailure = nil
	for _, configID := range selectedConfigIDs {
		// One notification context per configuration response (#549): the
		// encrypted-response registration guard is per response.
		h.encryptedNotificationRegistered = false
		config, ok := metadata.CredentialConfigurationsSupported[configID]
		if !ok {
			// selectCredentialConfigurations validated the offer against
			// this same map, so this cannot happen for a selected id.
			lastErr = fmt.Errorf("selected configuration %q missing from issuer metadata", configID)
			outcomes = append(outcomes, issuanceOutcome{configID: configID, err: lastErr})
			continue
		}
		// The first configuration of the batch carries the reissuance kid;
		// the rest sign fresh (the linkability rule).
		kid := ""
		if configID == selectedConfigIDs[0] {
			kid = reissuanceKid
		}
		results, display, enc, err := h.issueOneCredential(ctx, metadata, token, configID, &config, trust, kid)
		if err != nil {
			lastErr = err
			outcomes = append(outcomes, issuanceOutcome{configID: configID, err: err})
			continue
		}
		succeeded++
		if display != nil {
			// The completion's display metadata: the LAST successful
			// configuration's (the historical single-config member; a
			// multi-config flow carries the last, preserving the member).
			lastDisplay = display
		}
		// credential_response_encrypted: whether ANY configuration's answer
		// was encrypted - the client's read of what it holds (it decrypted
		// each itself); a single configuration behaves exactly as before.
		lastEncrypted = lastEncrypted || enc
		outcomes = append(outcomes, issuanceOutcome{configID: configID, results: results})
	}

	// Zero successes: the flow fails with the last per-configuration error.
	// In a single-configuration flow the failing step already sent its
	// terminal flow_error (issuanceFailure passes it through - the exact
	// pre-#549 behavior); in a multi-configuration loop every
	// per-configuration emission was suppressed, so exactly ONE flow error is
	// sent here, from the first suppressed failure's step and code.
	if succeeded == 0 {
		if lastErr == nil {
			lastErr = errors.New("credential issuance failed")
		}
		if h.issuanceMultiConfig {
			if f := h.suppressedIssuanceFailure; f != nil {
				_ = h.Error(FlowStep(f.step), f.code, f.msg)
			} else {
				_ = h.Error(StepRequestingCredential, ErrCodeCredentialError, ErrCodeCredentialError.UserFacingMessage())
			}
		}
		return lastErr
	}

	// One or more successes: complete with every result, the per-configuration
	// failures reported on the completion itself (#549 - the client must see
	// WHICH configuration failed and why; flow data is a server-side view the
	// completion never serializes).
	var all []CredentialResult
	var failures []CredentialFailure
	flowFailures := make(map[string]string, len(outcomes))
	for _, o := range outcomes {
		if o.err != nil {
			flowFailures[o.configID] = o.err.Error()
			failures = append(failures, CredentialFailure{
				CredentialConfigurationID: o.configID,
				Error:                     o.err.Error(),
			})
			continue
		}
		all = append(all, o.results...)
	}
	if len(failures) > 0 {
		h.SetData("issuance_failures", flowFailures)
		failureDetail := make([]string, 0, len(failures))
		for _, f := range failures {
			failureDetail = append(failureDetail, f.CredentialConfigurationID+": "+f.Error)
		}
		h.Logger.Warn("partial issuance failure",
			zap.String("credential_issuer", metadata.CredentialIssuer),
			zap.Strings("failed", failureDetail),
		)
		// Not an Error (the flow completes): the partial outcome rides the
		// completion's failures member, the flow data and the log; the
		// completion carries every issued credential the same either way.
	}
	h.SetData("issued_credentials", all)
	return h.Flow.Session.sendFlowComplete(h.Flow.ID, all, "", token.RefreshToken, h.dpopJWKForRefreshToken(token), h.dpopKeyIDForRefreshToken(token), lastEncrypted, lastDisplay, failures)
}

// issuanceStepFailure records the step, code and message of a terminal
// flow_error a multi-configuration issuance loop suppressed (#549), so the
// loop can emit the flow's single terminal error from it.
type issuanceStepFailure struct {
	step string
	code ErrorCode
	msg  string
}

// issuanceFailure reports a per-configuration failure step. In a
// single-configuration flow it is exactly the old flow_error, sent by the
// failing step itself. In a multi-configuration issuance loop the terminal
// flow_error is NOT sent mid-loop - a failure must not end the flow while
// later configurations still issue - so the first one is recorded here and
// the loop emits the flow's single terminal error itself (zero successes) or
// reports the failures on the completion (partial success).
func (h *OID4VCIHandler) issuanceFailure(step FlowStep, code ErrorCode, msg string) {
	if !h.issuanceMultiConfig {
		_ = h.Error(step, code, msg)
		return
	}
	if h.suppressedIssuanceFailure == nil {
		h.suppressedIssuanceFailure = &issuanceStepFailure{step: string(step), code: code, msg: msg}
	}
}

// issueOneCredential runs steps 6 to 9 for ONE selected configuration:
// the proofs and the credential request (with a full retry on a c_nonce
// refresh), deferred polling, and the completion results entry.
func (h *OID4VCIHandler) issueOneCredential(ctx context.Context, metadata *IssuerMetadata, token *TokenResponse, selectedConfigID string, selectedConfig *CredentialConfig, trust *TrustInfo, reissuanceKid string) (results []CredentialResult, display json.RawMessage, respEncrypted bool, err error) {
	// Step 6 + 7: Request proofs and credential, with full retry on c_nonce refresh.
	// OID4VCI 1.0: prefer Nonce Endpoint (§7) over token response c_nonce.
	// Fall back to token.CNonce for backward compatibility with pre-1.0 issuers.
	nonce := token.CNonce
	if metadata.NonceEndpoint != "" {
		if n, err := h.fetchNonce(ctx, metadata.NonceEndpoint); err != nil {
			h.Logger.Warn("failed to fetch nonce from endpoint, falling back to token c_nonce",
				zap.Error(err),
				zap.String("fallback_nonce_present", fmt.Sprintf("%v", nonce != "")),
			)
		} else {
			nonce = n
		}
	}
	// Credential response encryption is decided from the issuer metadata
	// before any proof is requested: the client generates the key in its
	// generate_proof answer. The engine never holds a response key.
	respOffer, err := h.negotiateResponseEncryption(metadata, selectedConfig)
	if err != nil {
		return nil, nil, false, err
	}
	if respOffer != nil {
		respOffer.CredentialConfigurationID = selectedConfigID
	}
	if err := h.checkPSCNeedsProof(selectedConfig); err != nil {
		return nil, nil, false, err
	}
	var credential *CredentialResponse
	for retries := 0; retries <= 1; retries++ {
		var proofs []ProofObject
		var respEnc *responseEncryption
		if h.needsProof(selectedConfig) || respOffer != nil {
			var proofErr error
			proofs, respEnc, proofErr = h.requestProofs(ctx, metadata, selectedConfig, nonce, reissuanceKid, respOffer)
			if proofErr != nil {
				h.Logger.Debug("failed to request proofs", zap.Error(proofErr))
				h.issuanceFailure(StepRequestingCredential, ErrCodeSignError, ErrCodeSignError.UserFacingMessage())
				return nil, nil, false, proofErr
			}
		}

		var credErr error
		credential, credErr = h.requestCredential(ctx, metadata, token, selectedConfigID, selectedConfig, proofs, respEnc)
		if credErr != nil {
			var cNonceErr *CNonceRequiredError
			if errors.As(credErr, &cNonceErr) {
				// Issuer signaled a nonce mismatch. Retry ONCE with a fresh nonce
				// (new nonce => new key proofs via generate_proof); never loop.
				if retries == 0 {
					if fresh, ok := h.freshNonceForRetry(ctx, metadata, cNonceErr); ok {
						nonce = fresh
						h.Logger.Debug("nonce refreshed, re-requesting proofs")
						continue
					}
					h.Logger.Debug("issuer reported an invalid nonce but no fresh nonce is obtainable")
				}
				// No retry possible (second attempt, or no fresh nonce): send the
				// flow error here and unwrap the underlying credential error so
				// the caller receives the issuer's message (e.g. "invalid_nonce").
				h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, ErrCodeCredentialError.UserFacingMessage())
				return nil, nil, false, cNonceErr.Err
			}
			return nil, nil, false, credErr
		}
		break
	}

	// Step 8: Handle deferred or immediate issuance
	if credential.TransactionID != "" {
		// Deferred issuance - poll for credential
		_ = h.Progress(StepDeferred, map[string]interface{}{
			"transaction_id": credential.TransactionID,
			"interval":       5,
			"message":        "Credential issuance is pending",
		})

		// Poll for deferred credential
		deferredResp, err := h.pollDeferredCredential(ctx, metadata, token, credential.TransactionID, credential.Interval, credential.ResponseEncryption)
		if err != nil {
			h.Logger.Debug("deferred polling failed", zap.Error(err))
			h.issuanceFailure(StepDeferred, ErrCodeCredentialError, ErrCodeCredentialError.UserFacingMessage())
			return nil, nil, false, err
		}

		// Complete this configuration with the issued credential
		results, respEncrypted, err := h.finishIssuance(ctx, deferredResp, selectedConfigID, selectedConfig, trust, metadata, token)
		return results, displayMetadata(deferredResp), respEncrypted, err
	}

	// Step 9: Complete this configuration (fetch VCTM for display)
	results, respEncrypted, err = h.finishIssuance(ctx, credential, selectedConfigID, selectedConfig, trust, metadata, token)
	return results, displayMetadata(credential), respEncrypted, err
}

// finishIssuance builds the results and completes the flow. When the response
// was encrypted to the client's key the results carry no credential value and
// the completion says so (credential_response_encrypted): the client already
// holds the credentials and the response-level credential_metadata.
// finishIssuance builds ONE configuration's completion results (#549): the
// per-configuration entry the issuance loop collects. The FLOW's completion
// (one sendFlowComplete over every configuration's results) belongs to
// issueCredentials - this returns the results and the response's
// credential_response_encrypted flag, nothing more.
func (h *OID4VCIHandler) finishIssuance(ctx context.Context, resp *CredentialResponse, configID string, config *CredentialConfig, trust *TrustInfo, metadata *IssuerMetadata, token *TokenResponse) ([]CredentialResult, bool, error) {
	// A plain response never delivers a seed (privatedata-spec 5A.4), whether
	// advertised or not: refuse it, without quoting any content.
	if !resp.Encrypted && hasSecretSeedMember(resp.CredentialMetadata) {
		err := errors.New("secret seed credential_metadata arrived in a plain response")
		h.Logger.Warn("rejecting credential response", zap.Error(err))
		h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, "Issuer returned malformed credential metadata")
		return nil, resp.Encrypted, err
	}
	results := h.buildCredentialResults(ctx, resp, configID, config, trust)
	h.registerNotificationContext(metadata, token, resp)
	return results, resp.Encrypted, nil
}

// dpopJWKForRefreshToken exports h.dpopKey as a private JWK for relay to the
// client alongside a refresh_token, so a later renewal can present the same
// key back (see FlowStartMessage.DPoPJWK). Returns "" when there's no
// refresh_token to pair it with, or on export failure - a failure here must
// not fail the overall flow, since the credential itself already issued
// successfully; it just means this particular refresh_token won't be
// renewable later.
func (h *OID4VCIHandler) dpopJWKForRefreshToken(token *TokenResponse) string {
	if token.RefreshToken == "" || h.dpopKey == nil {
		return ""
	}
	keyJWK, err := dpopPrivateKeyJWK(h.dpopKey)
	if err != nil {
		h.Logger.Warn("failed to export DPoP key for refresh_token relay", zap.Error(err))
		return ""
	}
	return keyJWK
}

// registerNotificationContext captures the ephemeral state needed to forward an
// OID4VCI §10 notification for this credential, keyed by flow ID. It is a no-op
// unless the issuer advertised a notification endpoint and returned a
// notification_id. For an encrypted response the engine cannot see the
// notification_id: the context is registered with an empty id, which matches
// whatever id the client then supplies in credential_notification (the client
// read it from the decrypted response). The stored context is short-lived,
// in-memory, and one-shot; no credential data is retained.
func (h *OID4VCIHandler) registerNotificationContext(metadata *IssuerMetadata, token *TokenResponse, resp *CredentialResponse) {
	if metadata == nil || token == nil || resp == nil {
		return
	}
	if metadata.NotificationEndpoint == "" || (resp.NotificationID == "" && !resp.Encrypted) {
		return
	}
	if h.Flow == nil || h.Flow.Session == nil || h.Flow.Session.notifications == nil {
		return
	}
	if resp.Encrypted {
		// The context is one-shot: register it once per issuance. The client
		// may notify before it answers decrypt_credential_response, and a
		// second registration would allow a second, conflicting notification
		// with the same issuance token.
		if h.encryptedNotificationRegistered {
			return
		}
		h.encryptedNotificationRegistered = true
	}
	h.Flow.Session.notifications.put(h.Flow.ID, &notificationContext{
		endpoint:       metadata.NotificationEndpoint,
		accessToken:    token.AccessToken,
		tokenType:      token.TokenType,
		dpopSigner:     h.dpopSigner(),
		dpopNonce:      h.dpopNonce,
		notificationID: resp.NotificationID,
	})
}

// offerURIScheme is the URI scheme of an OpenID4VCI credential offer. It is
// matched without an authority component so that both the "//"-prefixed form
// and the bare form are accepted; see parseOffer.
const offerURIScheme = "openid-credential-offer"

// hasOfferURIScheme reports whether s is a credential-offer URI: whether it
// starts with the offer scheme, followed by ":". Scheme names are
// case-insensitive (RFC 3986 section 3.1), so this comparison is too. An
// issuer that emits OPENID-CREDENTIAL-OFFER:?... names the same scheme.
func hasOfferURIScheme(s string) bool {
	return len(s) > len(offerURIScheme) &&
		s[len(offerURIScheme)] == ':' &&
		strings.EqualFold(s[:len(offerURIScheme)], offerURIScheme)
}

func (h *OID4VCIHandler) parseOffer(ctx context.Context, msg *FlowStartMessage) (*CredentialOffer, error) {
	_ = h.ProgressMessage(StepParsingOffer, "Parsing credential offer")

	var offerStr string

	if msg.Offer != "" {
		// Parse from an openid-credential-offer URI.
		//
		// Match on the scheme alone, not on "openid-credential-offer://".
		// The authority component is empty either way, and RFC 3986 lets it
		// be omitted entirely, so issuers emit both
		//
		//	openid-credential-offer://?credential_offer=...
		//	openid-credential-offer:?credential_offer=...
		//
		// The second is what this deployment's own issuer gateway produces.
		// Requiring the "//" made it fall past this branch and be handed
		// whole to json.Unmarshal below, which failed instantly with
		// OFFER_PARSE_ERROR - so no offer from that issuer could be redeemed.
		offerStr = msg.Offer
		if hasOfferURIScheme(offerStr) {
			// Extract credential_offer parameter
			u, err := url.Parse(offerStr)
			if err != nil {
				return nil, fmt.Errorf("invalid credential offer URI: %w", err)
			}
			offerStr = u.Query().Get("credential_offer")
			if offerStr == "" {
				// Try credential_offer_uri
				offerURI := u.Query().Get("credential_offer_uri")
				if offerURI != "" {
					return h.fetchOfferFromURI(ctx, offerURI)
				}
				return nil, errors.New("credential offer URI carries neither a credential_offer nor a credential_offer_uri parameter")
			}
		}
	} else if msg.CredentialOfferURI != "" {
		return h.fetchOfferFromURI(ctx, msg.CredentialOfferURI)
	} else {
		return nil, errors.New("no offer provided")
	}

	var offer CredentialOffer
	if err := json.Unmarshal([]byte(offerStr), &offer); err != nil {
		return nil, fmt.Errorf("invalid offer JSON: %w", err)
	}

	_ = h.Progress(StepOfferParsed, map[string]interface{}{
		"credential_issuer":            offer.CredentialIssuer,
		"credential_configuration_ids": offer.CredentialConfigurationIDs,
		"grants":                       offer.Grants,
	})

	return &offer, nil
}

func (h *OID4VCIHandler) fetchOfferFromURI(ctx context.Context, uri string) (*CredentialOffer, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", uri, nil)
	if err != nil {
		return nil, err
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch offer: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("offer fetch returned status %d", resp.StatusCode)
	}

	var offer CredentialOffer
	if err := json.NewDecoder(resp.Body).Decode(&offer); err != nil {
		return nil, fmt.Errorf("failed to parse offer: %w", err)
	}

	return &offer, nil
}

// metadataResult bundles parsed issuer metadata with the resolver's trust signal
// and any registered-issuer data from backend storage.
type metadataResult struct {
	Metadata  *IssuerMetadata
	Validated bool // true when the resolver verified a signed metadata JWT
	// SignerKeyMaterial is the verified signer of a signed metadata document
	// (the x5c chain of an application/jwt response). Such a document's payload
	// carries no jwks/signed_metadata, so the PDP can only be given the signer
	// through this field.
	SignerKeyMaterial *issuermetadata.SignerKeyMaterial
	RegisteredIssuer  *domain.CredentialIssuer // non-nil when the issuer is registered in this tenant
}

func (h *OID4VCIHandler) fetchMetadata(ctx context.Context, issuer string) (*metadataResult, error) {
	_ = h.ProgressMessage(StepFetchingMetadata, "Fetching issuer metadata")

	result, err := h.metadataResolver.ResolveWithInfo(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch metadata: %w", err)
	}

	b, err := json.Marshal(result.Metadata)
	if err != nil {
		return nil, fmt.Errorf("marshalling issuer metadata: %w", err)
	}

	var metadata IssuerMetadata
	if err := json.Unmarshal(b, &metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata: %w", err)
	}
	h.logIgnoredCredentialConfigurations(result.Metadata, metadata.CredentialConfigurationsSupported)

	// Look up registered issuer record from backend storage when a lookup is wired.
	// Errors are non-fatal: the issuer may simply not be registered in this tenant.
	var registeredIssuer *domain.CredentialIssuer
	if h.issuerLookup != nil {
		tenantID := TenantFromContext(ctx)
		if tenantID != "" {
			if reg, lookupErr := h.issuerLookup.GetByIdentifier(ctx, domain.TenantID(tenantID), issuer); lookupErr == nil {
				registeredIssuer = reg
				h.Logger.Info("found registered issuer",
					zap.String("tenant_id", tenantID),
					zap.String("issuer", issuer),
					zap.Bool("has_client_jwk", reg.ClientJWK != ""),
					zap.String("client_id", reg.ClientID),
				)
			} else {
				h.Logger.Info("issuer not found in registry",
					zap.String("tenant_id", tenantID),
					zap.String("issuer", issuer),
					zap.Error(lookupErr),
				)
			}
		} else {
			h.Logger.Warn("no tenant ID in context for issuer lookup")
		}
	} else {
		h.Logger.Warn("issuerLookup is nil, skipping registered issuer enrichment")
	}

	_ = h.Progress(StepMetadataFetched, map[string]interface{}{
		"credential_issuer":   metadata.CredentialIssuer,
		"credential_endpoint": metadata.CredentialEndpoint,
		"display":             metadata.Display,
		"validated":           result.Validated,
	})

	return &metadataResult{Metadata: &metadata, Validated: result.Validated, SignerKeyMaterial: result.SignerKeyMaterial, RegisteredIssuer: registeredIssuer}, nil
}

// logIgnoredCredentialConfigurations reports configurations that were present
// in the resolved document but dropped because they could not be decoded.
// A broken credential is ignored so issuance can continue with the others;
// the warning is the only record of what was left out.
func (h *OID4VCIHandler) logIgnoredCredentialConfigurations(source map[string]interface{}, parsed CredentialConfigurations) {
	if h.Logger == nil {
		return
	}
	rawConfigs, ok := source["credential_configurations_supported"].(map[string]interface{})
	if !ok {
		return
	}
	for id, entry := range rawConfigs {
		if _, kept := parsed[id]; kept {
			continue
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			h.Logger.Warn("ignoring credential configuration with a broken format",
				zap.String("credential_configuration_id", id),
				zap.Error(err))
			continue
		}
		var cfg CredentialConfig
		if err := json.Unmarshal(encoded, &cfg); err != nil {
			h.Logger.Warn("ignoring credential configuration with a broken format",
				zap.String("credential_configuration_id", id),
				zap.Error(err))
		} else if present, ok := SecretSeedAdvertisement(cfg.CredentialMetadata); present && !ok {
			// Never log the member: a malformed one may carry seed values.
			h.Logger.Warn("ignoring credential configuration with a malformed secret seed advertisement",
				zap.String("credential_configuration_id", id))
		} else if present, _, ok := HolderCommitmentsAdvertisement(cfg.CredentialMetadata); present && !ok {
			// Never log the member: a malformed one may carry commitment values.
			h.Logger.Warn("ignoring credential configuration with a malformed holder commitments advertisement",
				zap.String("credential_configuration_id", id))
		}
	}
}

// issuerTrustKeyMaterial returns the key material the PDP is asked about: what
// the metadata body yields, else the verified signer of a signed document
// (application/jwt, whose payload carries no jwks or signed_metadata; the
// AuthZEN proxy does the same). The credential types of the offered
// configurations are attached for trust policy.
func (h *OID4VCIHandler) issuerTrustKeyMaterial(ctx context.Context, metadata *IssuerMetadata, signer *issuermetadata.SignerKeyMaterial) *KeyMaterial {
	keyMaterial := h.extractIssuerKeyMaterial(ctx, metadata)
	if keyMaterial == nil {
		keyMaterial = trust.KeyMaterialFromSigner(signer)
	}
	if keyMaterial != nil && keyMaterial.CredentialType == "" {
		keyMaterial.CredentialType = h.collectCredentialTypes(metadata)
	}
	return keyMaterial
}

func (h *OID4VCIHandler) evaluateTrust(ctx context.Context, issuer string, metadata *IssuerMetadata, metadataValidated bool, signer *issuermetadata.SignerKeyMaterial) (*TrustInfo, error) {
	_ = h.ProgressMessage(StepEvaluatingTrust, "Evaluating issuer trust")

	keyMaterial := h.issuerTrustKeyMaterial(ctx, metadata, signer)

	// Try server-side direct evaluation first (preferred path).
	// The backend calls go-trust PDP directly — no frontend round-trip needed.
	// This only activates when an issuer PDP URL is configured.
	trustEndpoint := h.Config.Trust.GetIssuerPDPURL()
	if trustEndpoint != "" {
		evalCtx := ctx
		if h.Flow != nil && h.Flow.Session != nil && h.Flow.Session.TenantID != "" {
			evalCtx = trust.ContextWithTenant(ctx, h.Flow.Session.TenantID)
		}
		directResult, err := h.TrustSvc.EvaluateIssuer(evalCtx, issuer, trustEndpoint, keyMaterial)
		if err != nil {
			// A PDP is configured but the evaluation call itself errored (e.g.
			// evaluator construction failure). This must fail closed: never
			// fall back to client-asserted (frontend) trust evaluation when a
			// PDP was supposed to be authoritative.
			h.Logger.Error("Server-side issuer trust evaluation errored, failing closed",
				zap.String("issuer", issuer),
				zap.Error(err))
			info := &TrustInfo{
				Trusted:   false,
				Framework: "none",
				Reason:    "issuer trust evaluation error",
			}
			return info, fmt.Errorf("untrusted issuer %s: trust evaluation error: %w", issuer, err)
		} else if directResult != nil {
			info := &TrustInfo{
				Trusted:      directResult.Trusted,
				Framework:    directResult.Framework,
				Reason:       directResult.Reason,
				Certificates: directResult.Certificates,
			}

			h.Logger.Info("Server-side issuer trust evaluation",
				zap.String("issuer", issuer),
				zap.Bool("trusted", info.Trusted),
				zap.String("framework", info.Framework))

			// Send result to frontend/SDK as informational progress
			_ = h.Progress(StepTrustEvaluated, map[string]interface{}{
				"issuer_trust_evaluated": true,
				"issuer":                 issuer,
				"trusted":                info.Trusted,
				"framework":              info.Framework,
				"reason":                 info.Reason,
				"certificates":           info.Certificates,
			})

			if !info.Trusted {
				reason := info.Reason
				if reason == "" {
					reason = "issuer not trusted"
				}
				h.Logger.Warn("Blocking untrusted issuer",
					zap.String("issuer", issuer),
					zap.String("reason", reason))
				return info, fmt.Errorf("untrusted issuer %s: %s", issuer, reason)
			}
			return info, nil
		}
	}

	// Fallback: frontend-mediated trust evaluation (legacy path).
	// Only reached when NO issuer PDP URL is configured at all (permissive
	// dev/no-PDP mode). A configured PDP that errors returns above and never
	// falls through to here - see the fail-closed branch above.
	return h.evaluateTrustViaFrontend(ctx, issuer, metadata, metadataValidated, keyMaterial)
}

// evaluateTrustViaFrontend delegates trust evaluation to the frontend/SDK.
// This is the legacy path: the engine sends a trust_evaluation_required progress,
// the frontend calls /v1/evaluate, and sends back a trust_result action.
func (h *OID4VCIHandler) evaluateTrustViaFrontend(ctx context.Context, issuer string, metadata *IssuerMetadata, metadataValidated bool, keyMaterial *KeyMaterial) (*TrustInfo, error) {

	// Check if issuer is a DID - requires resolution via /v1/resolve
	requiresResolution := strings.HasPrefix(issuer, "did:")

	// Build trust evaluation request for frontend
	trustReq := &TrustEvaluationRequest{
		SubjectID:          issuer,
		SubjectType:        SubjectTypeCredentialIssuer,
		RequiresResolution: requiresResolution,
		Context: map[string]interface{}{
			"credential_types":   h.collectCredentialTypes(metadata),
			"metadata_validated": metadataValidated,
		},
	}
	if requiresResolution {
		// Unlike OID4VP's decentralized_identifier:-prefixed client_id (see
		// oid4vp.go's ResolutionSubjectID), an OID4VCI issuer identifier has
		// no scheme prefix to strip in the first place - issuer already IS
		// the bare DID whenever requiresResolution is true, so no
		// didFromClientID-equivalent extraction is needed here. But
		// ResolutionSubjectID is still required by TrustEvaluationRequest's
		// documented contract whenever RequiresResolution is true (see
		// messages.go), and a real frontend implementing that contract has
		// no reason to fall back to SubjectID on its own - so it must be
		// populated explicitly here too, not left empty.
		trustReq.ResolutionSubjectID = issuer
	}

	// Convert key material for frontend (nil for DID schemes - frontend resolves)
	if keyMaterial != nil {
		trustReq.KeyMaterial = &TrustKeyMaterial{
			Type: keyMaterial.Type,
			X5C:  keyMaterial.X5C,
			JWK:  keyMaterial.JWK,
		}
	}

	// Send trust evaluation request to frontend
	// Skip the shared TrustEvaluationRequest.Validate() for issuers: unlike
	// an OID4VP verifier, an OID4VCI issuer has no signed request object for
	// the frontend to verify, so RequestJWT is never applicable here -
	// Validate() would reject every DID issuer over a requirement that
	// genuinely doesn't apply to this flow. ResolutionSubjectID is still
	// populated above whenever RequiresResolution is true, though: that
	// part of the contract does apply here too (a real frontend follows the
	// same documented contract for both issuer and verifier requests).
	if trustReq.SubjectID == "" {
		return nil, errors.New("invalid trust evaluation request: SubjectID is required")
	}
	_ = h.Progress(StepEvaluatingTrust, map[string]interface{}{
		"trust_evaluation_required": true,
		"request":                   trustReq,
	})

	// Wait for frontend to evaluate trust via /v1/evaluate and respond
	// Use shorter timeout for trust evaluation (frontend should respond quickly)
	action, err := h.Flow.Session.WaitForActionWithTimeout(ctx, h.Flow.ID, TrustEvaluationTimeout, ActionTrustResult)
	if err != nil {
		return nil, fmt.Errorf("failed waiting for trust evaluation: %w", err)
	}

	// Parse trust result from frontend
	var trustResult TrustResultPayload
	if err := json.Unmarshal(action.Payload, &trustResult); err != nil {
		return nil, fmt.Errorf("failed to parse trust result: %w", err)
	}

	// Validate and mark as processed
	if err := trustResult.Validate(); err != nil {
		return nil, fmt.Errorf("invalid trust result from frontend: %w", err)
	}

	// Audit log the trust result (for security audit trail)
	h.Logger.Info("Trust evaluation result received",
		zap.String("issuer", issuer),
		zap.Bool("trusted", trustResult.Trusted),
		zap.String("framework", trustResult.Framework),
		zap.String("reason", trustResult.Reason))

	info := &TrustInfo{
		Trusted:   trustResult.Trusted,
		Framework: trustResult.Framework,
		Reason:    trustResult.Reason,
	}

	_ = h.Progress(StepTrustEvaluated, info)

	// Enforce trust decision: always block untrusted issuers
	// (frontend has already evaluated trust via AuthZEN)
	if !info.Trusted {
		reason := info.Reason
		if reason == "" {
			reason = "issuer not trusted"
		}
		h.Logger.Warn("Blocking untrusted issuer",
			zap.String("issuer", issuer),
			zap.String("reason", reason))
		return info, fmt.Errorf("untrusted issuer %s: %s", issuer, reason)
	}

	return info, nil
}

// collectCredentialTypes returns a comma-separated list of VCT/doctype values
// from the issuer metadata's credential configurations.
func (h *OID4VCIHandler) collectCredentialTypes(metadata *IssuerMetadata) string {
	var types []string
	for _, cfg := range metadata.CredentialConfigurationsSupported {
		if cfg.VCT != "" {
			types = append(types, cfg.VCT)
		}
	}
	if len(types) == 1 {
		return types[0]
	}
	return strings.Join(types, ",")
}

// extractIssuerKeyMaterial extracts key material from issuer metadata for trust evaluation.
// Priority: mdoc_iacas_uri > signed_metadata (x5c or jwk) > inline jwks > jwks_uri
// For DIDs (issuerID starts with did:), returns nil to use resolution-only mode.
func (h *OID4VCIHandler) extractIssuerKeyMaterial(ctx context.Context, metadata *IssuerMetadata) *KeyMaterial {
	// Fetch IACA certificates for mDOC
	if metadata.MdocIacasURI != "" {
		certs, err := h.fetchIACACertificates(ctx, metadata.MdocIacasURI)
		if err != nil {
			h.Logger.Warn("Failed to fetch IACA certificates",
				zap.String("uri", metadata.MdocIacasURI),
				zap.Error(err))
		} else if len(certs) > 0 {
			return &KeyMaterial{
				Type: "x5c",
				X5C:  certs,
			}
		}
	}

	// Verify and extract key material from signed_metadata JWT.
	// Uses signature verification to prevent header injection attacks.
	// Security: No fallback to unverified extraction - if verification fails, we reject.
	if metadata.SignedMetadata != "" {
		km, err := trust.VerifyJWTWithEmbeddedKey(metadata.SignedMetadata)
		if err != nil {
			h.Logger.Error("signed_metadata JWT verification failed - rejecting unsigned key material",
				zap.Error(err))
			// Do NOT fall back to unverified extraction - this would allow header injection attacks
			return nil
		}
		return km
	}

	// Inline JWKS in metadata
	if len(metadata.JWKS) > 0 {
		var jwks interface{}
		if err := json.Unmarshal(metadata.JWKS, &jwks); err == nil {
			return &KeyMaterial{
				Type: "jwk",
				JWK:  jwks,
			}
		}
		h.Logger.Warn("Failed to parse inline JWKS from issuer metadata")
	}

	// Fetch JWKS from jwks_uri
	if metadata.JWKsURI != "" {
		jwks, err := trust.FetchJWKS(ctx, metadata.JWKsURI, h.httpClient)
		if err != nil {
			h.Logger.Warn("Failed to fetch JWKS",
				zap.String("uri", metadata.JWKsURI),
				zap.Error(err))
		} else {
			return &KeyMaterial{
				Type: "jwk",
				JWK:  jwks,
			}
		}
	}

	// No key material available - will use resolution-only mode (for DIDs)
	return nil
}

// fetchIACACertificates fetches IACA certificates from mdoc_iacas_uri
func (h *OID4VCIHandler) fetchIACACertificates(ctx context.Context, iacasURL string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", iacasURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IACA fetch returned status %d", resp.StatusCode)
	}

	var iacasResp struct {
		Iacas []struct {
			Certificate string `json:"certificate"`
		} `json:"iacas"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&iacasResp); err != nil {
		return nil, err
	}

	certs := make([]string, 0, len(iacasResp.Iacas))
	for _, iaca := range iacasResp.Iacas {
		if iaca.Certificate != "" {
			certs = append(certs, iaca.Certificate)
		}
	}

	return certs, nil
}

// selectCredentialConfigurations selects the credential configurations the
// flow issues (#549, Platform-Epics#63): a SET of ids, ordered as the offer
// listed them, under the deployment's EngineIssuanceSelectionPolicy.
//
//   - "issue_all" (the default): every offered configuration - no
//     user-selection step runs at all. A host that wants its user asked
//     configures "user_selects".
//   - "user_selects": the awaiting_selection progress + select_credential
//     action run (the consumers' UI state machines key on that progress),
//     and the answer carries a SET of ids: credential_configuration_ids,
//     a subset of the offer - one, several, or all. An answer outside the
//     offer refuses with invalid_credential_configuration; an empty answer
//     declines (the user chose nothing) and fails closed.
//
// A single-configuration offer auto-selects under either policy (the
// historical rule: no ask for one).
func (h *OID4VCIHandler) selectCredentialConfigurations(ctx context.Context, offer *CredentialOffer, metadata *IssuerMetadata, preSelected []string) ([]string, error) {
	// The offer's configurations, in the offer's order, that the issuer's
	// metadata actually carries (an offered id the metadata lacks is
	// dropped here as before - the loop below would fail its
	// configuration_of lookup otherwise).
	available := make([]AvailableCredential, 0, len(offer.CredentialConfigurationIDs))
	for _, configID := range offer.CredentialConfigurationIDs {
		config, ok := metadata.CredentialConfigurationsSupported[configID]
		if !ok {
			continue
		}
		var display *CredentialDisplay
		if len(config.Display) > 0 {
			display = &config.Display[0]
		}
		available = append(available, AvailableCredential{
			ID:      configID,
			Display: display,
			Format:  config.Format,
			VCT:     config.VCT,
		})
	}
	if len(available) == 0 {
		return nil, errors.New("no offered credential configuration is present in the issuer metadata")
	}

	// The flow-start set (#549's contract shape): the client that already
	// chose names its subset in credential_configuration_ids on flow_start.
	// It IS the selection - no ask runs, whatever the policy (the user already
	// chose); every id must be one the offer carries and the metadata knows,
	// and an id outside refuses per-id rather than issuing something nobody
	// chose. The offer's order and de-duplication apply as everywhere.
	if len(preSelected) > 0 {
		offeredByID := make(map[string]bool, len(available))
		for _, a := range available {
			offeredByID[a.ID] = true
		}
		for _, id := range preSelected {
			if !offeredByID[id] {
				return nil, fmt.Errorf("invalid credential configuration %q: not offered", id)
			}
		}
		seen := make(map[string]bool, len(preSelected))
		ordered := make([]string, 0, len(preSelected))
		for _, configID := range offer.CredentialConfigurationIDs {
			if offeredByID[configID] && containsString(preSelected, configID) && !seen[configID] {
				seen[configID] = true
				ordered = append(ordered, configID)
			}
		}
		if len(ordered) == 0 {
			return nil, errors.New("the flow-start selection names no offered credential configuration")
		}
		return ordered, nil
	}

	// Auto-select-when-one, under either policy.
	if len(available) == 1 {
		return []string{available[0].ID}, nil
	}

	// The policy: issue_all skips the ask entirely.
	policy := h.Config.Server.EngineIssuanceSelectionPolicy
	if policy == "" {
		policy = "issue_all"
	}
	if policy == "issue_all" {
		ids := make([]string, 0, len(available))
		for _, a := range available {
			ids = append(ids, a.ID)
		}
		return ids, nil
	}

	// user_selects: the progress + the action, answered with a set.
	_ = h.Progress(StepAwaitingSelection, map[string]interface{}{
		"available_credentials": available,
	})

	action, err := h.WaitForAction(ctx, ActionSelectCredential)
	if err != nil {
		return nil, err
	}

	// The answer's set: credential_configuration_ids (the 1.0/plural
	// member). The single credential_configuration_id member stays
	// accepted as the one-element answer for the pre-#549 clients.
	var selection struct {
		CredentialConfigurationIDs []string `json:"credential_configuration_ids"`
		CredentialConfigurationID  string   `json:"credential_configuration_id"`
	}
	if err := json.Unmarshal(action.Payload, &selection); err != nil {
		_ = h.Error(StepAwaitingSelection, ErrCodeInvalidMessage, "Invalid selection payload")
		return nil, err
	}
	ids := selection.CredentialConfigurationIDs
	if len(ids) == 0 && selection.CredentialConfigurationID != "" {
		ids = []string{selection.CredentialConfigurationID}
	}
	if len(ids) == 0 {
		_ = h.Error(StepAwaitingSelection, ErrCodeInvalidMessage, "Empty selection")
		return nil, errors.New("the selection answer names no credential configuration")
	}

	// Every answered id must be one the offer carried, and the metadata
	// knows: an answer outside the offer refuses (the historical
	// invalid-configuration rule, now per-id for the set).
	offered := make(map[string]bool, len(available))
	for _, a := range available {
		offered[a.ID] = true
	}
	for _, id := range ids {
		if !offered[id] {
			_ = h.Error(StepAwaitingSelection, ErrCodeInvalidMessage, "Invalid credential configuration")
			return nil, fmt.Errorf("invalid credential configuration %q: not offered", id)
		}
	}

	// The offer's order, de-duplicated: the answer's own order is not a
	// sorting instruction (the issuance loop below follows the offer's).
	seen := make(map[string]bool, len(ids))
	ordered := make([]string, 0, len(ids))
	for _, configID := range offer.CredentialConfigurationIDs {
		if offered[configID] && containsString(ids, configID) && !seen[configID] {
			seen[configID] = true
			ordered = append(ordered, configID)
		}
	}
	return ordered, nil
}

// containsString reports whether hay contains needle.
func containsString(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

// selectedScopes joins the selected configurations' scope values (#549):
// de-duplicated, in the offer's order, skipping the configurations that
// declare none (a scope-less configuration authorizes via
// authorization_details or issuer_state, exactly as in the pick-one flow).
func (h *OID4VCIHandler) selectedScopes(metadata *IssuerMetadata, selectedConfigIDs []string) []string {
	var scopes []string
	seen := make(map[string]bool)
	for _, id := range selectedConfigIDs {
		config, ok := metadata.CredentialConfigurationsSupported[id]
		if !ok || config.Scope == "" || seen[config.Scope] {
			continue
		}
		seen[config.Scope] = true
		scopes = append(scopes, config.Scope)
	}
	return scopes
}

func (h *OID4VCIHandler) handleAuthorization(ctx context.Context, offer *CredentialOffer, metadata *IssuerMetadata, selectedConfigIDs []string) (*TokenResponse, error) {
	// Check for pre-authorized code grant: the #549 motivating case - ONE
	// code authorizes the whole SELECTED SET, exactly as it authorizes the
	// one (previously the only) configuration.
	if grants, ok := offer.Grants["urn:ietf:params:oauth:grant-type:pre-authorized_code"]; ok {
		grantMap, ok := grants.(map[string]interface{})
		if ok {
			return h.handlePreAuthorized(ctx, metadata, grantMap)
		}
	}

	// Check for authorization_code grant
	if _, ok := offer.Grants["authorization_code"]; ok {
		return h.handleAuthorizationCode(ctx, offer, metadata, selectedConfigIDs)
	}

	return nil, errors.New("no supported grant type in offer")
}

func (h *OID4VCIHandler) handlePreAuthorized(ctx context.Context, metadata *IssuerMetadata, grant map[string]interface{}) (*TokenResponse, error) {
	preAuthCode, _ := grant["pre-authorized_code"].(string)

	// Fetch OAuth metadata to get token endpoint if not in issuer metadata
	if metadata.TokenEndpoint == "" {
		if _, err := h.discoverTokenEndpoint(ctx, metadata); err != nil {
			return nil, h.failASDiscovery(StepExchangingToken, ErrCodeTokenError, err)
		}
	}

	// Check if TX code required
	if txCodeRequired, ok := grant["tx_code"]; ok && txCodeRequired != nil {
		// Use issuer-provided description from tx_code spec (OID4VCI §4.1.1)
		progressPayload := map[string]interface{}{
			"type":                "tx_code",
			"pre_authorized_code": preAuthCode,
			"tx_code":             txCodeRequired,
			"credential_issuer":   metadata.CredentialIssuer,
		}
		if txMap, ok := txCodeRequired.(map[string]interface{}); ok {
			if desc, ok := txMap["description"].(string); ok && desc != "" {
				progressPayload["message"] = desc
			}
		}
		_ = h.Progress(StepAuthorizationReq, progressPayload)

		action, err := h.WaitForAction(ctx, ActionProvidePin)
		if err != nil {
			return nil, err
		}

		var pinData struct {
			TxCode string `json:"tx_code"`
		}
		if err := json.Unmarshal(action.Payload, &pinData); err != nil {
			return nil, err
		}

		return h.exchangePreAuthCode(ctx, metadata, preAuthCode, pinData.TxCode)
	}

	return h.exchangePreAuthCode(ctx, metadata, preAuthCode, "")
}

func (h *OID4VCIHandler) exchangePreAuthCode(ctx context.Context, metadata *IssuerMetadata, code, txCode string) (*TokenResponse, error) {
	_ = h.ProgressMessage(StepExchangingToken, "Exchanging pre-authorized code for token")

	return h.doTokenExchange(ctx, metadata, "token", func(data url.Values) {
		data.Set("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
		data.Set("pre-authorized_code", code)
		if txCode != "" {
			data.Set("tx_code", txCode)
		}
	})
}

// doTokenExchange is the shared OAuth 2.0 token-endpoint scaffold used by
// every grant type in this file (pre-authorized_code, authorization_code,
// refresh_token): resolves the token endpoint, lets setGrantParams populate
// the grant-specific form fields, applies client auth, sends the
// DPoP-proofed request with DPoP-nonce (RFC 9449 §8) and attestation-challenge
// retries, and decodes the TokenResponse. logContext prefixes the debug log
// line on a non-200 response and the final retry-exhausted error, so failures
// from different grants remain distinguishable in logs without duplicating the
// whole loop.
func (h *OID4VCIHandler) doTokenExchange(ctx context.Context, metadata *IssuerMetadata, logContext string, setGrantParams func(data url.Values)) (*TokenResponse, error) {
	if !h.asMetadataFetched {
		if _, err := h.discoverTokenEndpoint(ctx, metadata); err != nil {
			return nil, h.failASDiscovery(StepExchangingToken, ErrCodeTokenError, err)
		}
	}

	tokenEndpoint := metadata.TokenEndpoint
	if tokenEndpoint == "" && h.asDocumentServed {
		// Defence in depth for every path that reaches here after discovery:
		// never guess when a matching document was served without token_endpoint.
		return nil, h.failASDiscovery(StepExchangingToken, ErrCodeTokenError,
			errors.New("authorization server metadata has no token_endpoint"))
	}
	if tokenEndpoint == "" {
		// No token_endpoint discovered (no AS document at all, or none in it):
		// construct from issuer
		tokenEndpoint = strings.TrimSuffix(metadata.CredentialIssuer, "/") + "/token"
	}

	// Token exchange with DPoP nonce (RFC 9449 §8) and attestation challenge
	// (attestation-based client auth) retries.
	// The budget covers one nonce retry and one challenge retry in either
	// order, plus a second challenge retry when the AS consumed the challenge
	// of the nonce-rejected request, plus the final attempt.
	for attempt := 0; attempt < maxTokenAttempts; attempt++ {
		resp, err := h.sendTokenRequest(ctx, metadata, tokenEndpoint, setGrantParams)
		if err != nil {
			// No caller reports a token exchange failure, so the client
			// hears of it here. The text is fixed, except for the DPoP
			// algorithm mismatch, whose message names no secret.
			msg := ErrCodeTokenError.UserFacingMessage()
			if errors.Is(err, errNoDPoPAlgorithm) {
				msg = errNoDPoPAlgorithm.Error()
			}
			h.Logger.Debug(logContext+" request failed", zap.Error(err))
			_ = h.Error(StepExchangingToken, ErrCodeTokenError, msg)
			return nil, err
		}

		// Check for DPoP nonce requirement — retry with server-provided nonce
		if attempt < maxTokenAttempts-1 && isDPoPNonceError(resp) {
			h.updateDPoPNonce(resp)
			_ = resp.Body.Close()
			continue
		}
		h.updateDPoPNonce(resp)

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
			_ = resp.Body.Close()
			// Retry with the server-provided challenge in the attestation PoP.
			if attempt < maxTokenAttempts-1 && isAttestationChallengeError(resp.StatusCode, body) && h.resolveAttestationChallenge(ctx, resp, metadata) {
				h.Logger.Debug(logContext + " endpoint requires attestation challenge, retrying with challenge")
				continue
			}
			h.Logger.Debug(logContext+" endpoint error", zap.Int("status", resp.StatusCode), zap.String("body", string(body)))
			_ = h.Error(StepExchangingToken, ErrCodeTokenError, ErrCodeTokenError.UserFacingMessage())
			return nil, parseOAuthError(resp.StatusCode, body)
		}
		h.spendAttestationChallenge() // the AS accepted it

		var token TokenResponse
		if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("failed to parse token response: %w", err)
		}
		_ = resp.Body.Close()

		_ = h.ProgressMessage(StepTokenObtained, "Access token obtained")
		return &token, nil
	}

	return nil, fmt.Errorf("%s request failed after nonce/challenge retries", logContext)
}

// sendTokenRequest builds and sends one token request. Resolving client auth
// comes first: whether the request is attested decides the form-body auth, and
// each attempt needs a fresh DPoP proof (new nonce) and, in client-held mode, a
// fresh attestation PoP.
func (h *OID4VCIHandler) sendTokenRequest(ctx context.Context, metadata *IssuerMetadata, tokenEndpoint string, setGrantParams func(data url.Values)) (*http.Response, error) {
	auth, err := h.resolveClientAuth(ctx, clientAuthNeeds{
		attestation: !h.noClientAttestation,
		dpop:        true,
		htm:         "POST",
		htu:         tokenEndpoint,
	})
	if err != nil {
		return nil, err
	}

	data := url.Values{}
	setGrantParams(data)
	// RFC 8707 resource indicator (cross-origin AS/issuer only): applied here
	// so every grant type (pre-authorized_code, authorization_code,
	// refresh_token) audience-restricts the access token to the Credential
	// Issuer, matching the PAR-time decision (both derive it from the same
	// metadata, as RFC 8707 requires).
	if !sameOrigin(h.authServerIssuer, metadata.CredentialIssuer) {
		data.Set("resource", metadata.CredentialIssuer)
	}
	if err := h.setClientAuth(data, auth.attested()); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	auth.apply(req)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	return resp, nil
}

// exchangeRefreshToken performs an OAuth 2.0 refresh_token grant against the
// issuer's token endpoint - the renewal path (credential re-issuance/renewal
// plan, Phase 1 Slice 2) taken instead of any authorization/pre-authorized_code
// grant when FlowStartMessage.RefreshToken is set. Structurally identical to
// exchangePreAuthCode (same DPoP-nonce-retry/client-auth/error-handling
// scaffold, same TokenResponse decode) - only the grant_type/parameter differs.
//
// This is deliberately a plain OAuth-transport-layer refresh (using this
// handler's own ephemeral per-flow h.dpopKey, exactly like every other grant
// in this file) - it does NOT attempt same-wallet-unit continuity itself.
// That's a separate concern, proven instead via requestProofs' reissuanceKid
// (see SignRequestParams.ReissuanceKid's doc comment): the client signs the
// renewal's holder-binding proof with the ORIGINAL credential's key, which
// the issuer can match against cnf.jwk. Conflating the two would be a
// design error - see the plan's explicit note on why they answer different
// questions ("is this OAuth token request from whoever we gave the refresh
// token to" vs. "is this credential request from whoever holds the original
// credential's key").
func (h *OID4VCIHandler) exchangeRefreshToken(ctx context.Context, metadata *IssuerMetadata, refreshToken string) (*TokenResponse, error) {
	_ = h.ProgressMessage(StepExchangingToken, "Exchanging refresh token for a renewed credential batch")

	return h.doTokenExchange(ctx, metadata, "refresh token", func(data url.Values) {
		data.Set("grant_type", "refresh_token")
		data.Set("refresh_token", refreshToken)
	})
}

// discoverTokenEndpoint runs AS discovery for a token request. It sets
// metadata.TokenEndpoint from the document when issuer metadata supplied none.
//
//   - Token endpoint already known: discovery is best effort (it still feeds the
//     optional challenge endpoint and PKCE hints); a failed or refused document
//     is not used and not fatal.
//   - Not known: a failure, or a served document without token_endpoint, is an
//     error. Only when no document exists at all ((nil, nil)) may the caller
//     guess <issuer>/token.
func (h *OID4VCIHandler) discoverTokenEndpoint(ctx context.Context, metadata *IssuerMetadata) (*oauthServerMetadata, error) {
	oauthMeta, err := h.fetchOAuthMetadata(ctx, metadata)
	if metadata.TokenEndpoint != "" {
		if err != nil {
			h.Logger.Debug("authorization server metadata discovery failed", zap.Error(err))
			return nil, nil
		}
		return oauthMeta, nil
	}
	if err != nil {
		return nil, err
	}
	if oauthMeta == nil {
		return nil, nil
	}
	if oauthMeta.TokenEndpoint == "" {
		return nil, errors.New("authorization server metadata has no token_endpoint")
	}
	metadata.TokenEndpoint = oauthMeta.TokenEndpoint
	return oauthMeta, nil
}

// failASDiscovery tells the client the flow failed (sanitized, fixed text: the
// underlying error is logged, never sent) and returns err.
func (h *OID4VCIHandler) failASDiscovery(step FlowStep, code ErrorCode, err error) error {
	h.Logger.Warn("authorization server metadata discovery failed", zap.Error(err))
	_ = h.Error(step, code, code.UserFacingMessage())
	return err
}

// maxASMetadataBytes bounds an authorization server metadata document.
const maxASMetadataBytes = 1 << 20

// fetchOAuthMetadata discovers the OAuth Authorization Server metadata of the
// AS named by the issuer metadata (else the credential issuer itself).
//
// Candidate URLs are tried in order (RFC 8414 section 3.1, then OIDC Discovery
// section 4), falling back ONLY on HTTP 404; the document's "issuer" must equal
// the AS identifier exactly (RFC 8414 section 3.3). See
// oidc.FetchAuthorizationServerMetadata.
//
// Return values:
//   - (meta, nil): a document was found and its issuer matches.
//   - (nil, nil): discovery found NO document at all (every candidate 404). This
//     is the only case in which callers may fall back to guessed endpoints
//     (<issuer>/token, <AS>/authorize).
//   - (nil, err): a document was served but must not be used (issuer mismatch,
//     invalid), or the request failed (5xx, 401/403, network, timeout). Callers
//     must NOT guess endpoints; err carries no issuer-controlled text.
func (h *OID4VCIHandler) fetchOAuthMetadata(ctx context.Context, metadata *IssuerMetadata) (*oauthServerMetadata, error) {
	h.asMetadataFetched = true
	authServer := metadata.authorizationServer()
	if authServer == "" {
		authServer = metadata.CredentialIssuer
	}

	body, err := oidc.FetchAuthorizationServerMetadata(ctx, h.httpClient, authServer, maxASMetadataBytes)
	if errors.Is(err, oidc.ErrASMetadataNotFound) {
		return nil, nil
	}
	if err != nil {
		// Do not wrap the transport error: it can carry the issuer-controlled URL.
		var statusErr *oidc.ASMetadataStatusError
		switch {
		case errors.As(err, &statusErr), errors.Is(err, oidc.ErrASIssuerMismatch), errors.Is(err, oidc.ErrASMetadataInvalid), errors.Is(err, oidc.ErrASIdentifierInvalid):
			return nil, fmt.Errorf("authorization server metadata discovery failed: %w", err)
		default:
			return nil, errors.New("authorization server metadata discovery failed: request error")
		}
	}

	var oauthMeta oauthServerMetadata
	if err := json.Unmarshal(body, &oauthMeta); err != nil {
		return nil, fmt.Errorf("authorization server metadata discovery failed: %w", oidc.ErrASMetadataInvalid)
	}
	h.asDocumentServed = true
	h.noClientAttestation = !oauthMeta.supportsClientAttestation()
	h.dpopAlgs = oauthMeta.DPoPSigningAlgValuesSupported
	// Remember the challenge endpoint for attestation-PoP challenge retrieval.
	if oauthMeta.ChallengeEndpoint != "" {
		h.challengeEndpoint = oauthMeta.ChallengeEndpoint
	}
	return &oauthMeta, nil
}

func (h *OID4VCIHandler) handleAuthorizationCode(ctx context.Context, offer *CredentialOffer, metadata *IssuerMetadata, selectedConfigIDs []string) (*TokenResponse, error) {
	authServer := metadata.authorizationServer()
	if authServer == "" {
		authServer = metadata.CredentialIssuer
	}
	fallbackEndpoint := strings.TrimSuffix(authServer, "/") + "/authorize"

	oauthMeta, err := h.fetchOAuthMetadata(ctx, metadata)
	if err != nil {
		return nil, h.failASDiscovery(StepAuthorizationReq, ErrCodeAuthorizationFail, err)
	}
	if oauthMeta != nil && oauthMeta.AuthorizationEndpoint == "" {
		// A served, identity-checked document without authorization_endpoint is
		// not a "no document" case: no guess, and its other members (such as
		// require_pushed_authorization_requests) must not be dropped.
		return nil, h.failASDiscovery(StepAuthorizationReq, ErrCodeAuthorizationFail,
			errors.New("authorization server metadata has no authorization_endpoint"))
	}
	if oauthMeta != nil && oauthMeta.TokenEndpoint == "" && metadata.TokenEndpoint == "" {
		// The code would later be sent to a guessed <issuer>/token: refuse before
		// starting authorization, as discoverTokenEndpoint does for the other grants.
		return nil, h.failASDiscovery(StepAuthorizationReq, ErrCodeAuthorizationFail,
			errors.New("authorization server metadata has no token_endpoint"))
	}
	if oauthMeta == nil {
		// Fallback: discovery found no document at all (every candidate 404);
		// never reached after an issuer mismatch or a failed request): construct auth URL directly, no PAR
		return h.startAuthorizationFlow(ctx, offer, metadata, selectedConfigIDs, &oauthServerMetadata{
			AuthorizationEndpoint: fallbackEndpoint,
		})
	}
	return h.startAuthorizationFlow(ctx, offer, metadata, selectedConfigIDs, oauthMeta)
}

func (h *OID4VCIHandler) startAuthorizationFlow(ctx context.Context, offer *CredentialOffer, metadata *IssuerMetadata, selectedConfigIDs []string, oauthMeta *oauthServerMetadata) (*TokenResponse, error) {
	if h.redirectURI == "" {
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, "redirect_uri is required for authorization code flow")
		return nil, errors.New("redirect_uri is required for authorization code flow")
	}
	redirectURI := h.redirectURI

	// Generate PKCE code verifier and challenge (RFC 7636)
	codeVerifier, err := generateCodeVerifier()
	if err != nil {
		return nil, err
	}
	codeChallenge := computeCodeChallenge(codeVerifier)

	// Generate OAuth state parameter for CSRF protection (RFC 6749 §10.12)
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return nil, fmt.Errorf("failed to generate state parameter: %w", err)
	}
	oauthState := base64.RawURLEncoding.EncodeToString(stateBytes)
	transaction, authorizationContext, err := h.newAuthorizationContext(metadata, oauthMeta, oauthState, codeVerifier)
	if err != nil {
		return nil, h.failAuthorizationResponse(err)
	}

	// Parse and validate the authorization endpoint URL once
	authEndpoint, err := url.Parse(oauthMeta.AuthorizationEndpoint)
	if err != nil || authEndpoint.Scheme == "" {
		return nil, fmt.Errorf("invalid authorization endpoint URL: %q", oauthMeta.AuthorizationEndpoint)
	}

	pkceEnabled := oauthMeta.supportsPKCE()

	// Build common authorization parameters
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", h.clientID) // registered client_id or redirect_uri for unregistered clients
	params.Set("redirect_uri", redirectURI)
	params.Set("state", oauthState)
	// The SELECTED SET's joined scope (#549): every selected
	// configuration's scope value, space-joined per RFC 6749 §3.3
	// (space-delimited), de-duplicated and in the offer's order. One
	// configuration behaves exactly as before (its scope, unchanged).
	if scopes := h.selectedScopes(metadata, selectedConfigIDs); len(scopes) > 0 {
		params.Set("scope", strings.Join(scopes, " "))
	}
	// RFC 8707 resource indicator: audience-restrict the access token to the
	// Credential Issuer, but only when its resource server is a different origin
	// than the authorization server (see sameOrigin). Both this PAR step and the
	// later token request derive the same decision from the same metadata, so
	// they always agree on whether resource is present (RFC 8707 requires them
	// to match).
	if !sameOrigin(h.authServerIssuer, metadata.CredentialIssuer) {
		params.Set("resource", metadata.CredentialIssuer)
	}
	// DIIP requires a Wallet to be able to ask for a credential configuration
	// by `authorization_details` as well as by `scope`. The wallet decides
	// (see FlowStartMessage.AuthorizationDetails); this forwards it. Both may
	// be present - OID4VCI allows it, and an AS that understands only one
	// still gets what it needs.
	if requested := requestAuthorizationDetails(h.authorizationDetails); len(requested) > 0 {
		if encoded, err := json.Marshal(requested); err == nil {
			params.Set("authorization_details", string(encoded))
		} else {
			h.Logger.Warn("could not encode authorization_details; continuing without it",
				zap.Error(err))
		}
	}
	// An issuer-initiated offer carries the issuance session in `issuer_state`,
	// which identifies the credential server-side just as `scope` and
	// `authorization_details` do. Parsed here rather than below the guard so
	// the guard can see it: an offer with `issuer_state`, for a configuration
	// declaring no `scope`, from a client that has not adopted
	// `authorization_details` yet, is a working flow and must stay one.
	if grant, ok := offer.Grants["authorization_code"].(map[string]interface{}); ok {
		if issuerState, ok := grant["issuer_state"].(string); ok && issuerState != "" {
			params.Set("issuer_state", issuerState)
		}
	}
	if !authorizationRequestNamesACredential(params) {
		// Nothing names the credential, so the AS has nothing to act on.
		// Failing here names the cause; letting it through produces an opaque
		// rejection from the AS, or worse, an arbitrary credential.
		err := errors.New(
			"credential configuration declares no scope, the wallet sent no authorization_details " +
				"naming a configuration, and the offer carries no issuer_state",
		)
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, err.Error())
		return nil, err
	}
	if pkceEnabled {
		params.Set("code_challenge", codeChallenge)
		params.Set("code_challenge_method", "S256")
	}

	var authURL string

	if oauthMeta.PushedAuthorizationRequestEndpoint == "" && oauthMeta.RequirePushedAuthorizationRequests {
		// The AS metadata declares PAR mandatory (RFC 9126 "require_pushed_authorization_requests")
		// but advertises no pushed_authorization_request_endpoint to push to - there is no
		// non-PAR /authorize path that could succeed. Fail fast instead of building a
		// doomed authorization URL.
		err := errors.New("AS metadata requires PAR (require_pushed_authorization_requests) but does not advertise a pushed_authorization_request_endpoint")
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, err.Error())
		return nil, err
	}

	if oauthMeta.PushedAuthorizationRequestEndpoint != "" {
		// Use Pushed Authorization Request (RFC 9126). Retry once if the AS
		// demands a fresh attestation-PoP challenge (attestation-based client
		// auth).
		var requestURI string
		var parErr error
		for parAttempt := 0; parAttempt < 2; parAttempt++ {
			parParams := url.Values{}
			for k, v := range params {
				parParams[k] = v
			}
			// PAR carries client attestation (fresh PoP in client-held mode),
			// unless the AS metadata says it does not take it, but no DPoP
			// proof: DPoP binds tokens, and PAR issues none.
			var parAuth clientAuthHeaders
			parAuth, parErr = h.parClientAuth(ctx)
			if parErr != nil {
				_ = h.Error(StepAuthorizationReq, ErrCodeSignError, ErrCodeSignError.UserFacingMessage())
				return nil, parErr
			}
			if h.clientJWK != nil {
				if err := h.setClientAuth(parParams, parAuth.attested()); err != nil {
					h.Logger.Warn("failed to add client auth to PAR", zap.Error(err))
				}
			}
			requestURI, parErr = h.sendPushedAuthorizationRequest(ctx, oauthMeta.PushedAuthorizationRequestEndpoint, parParams, parAuth)
			if errors.Is(parErr, errAttestationChallenge) && parAttempt == 0 {
				h.Logger.Debug("PAR requires attestation challenge, retrying with challenge")
				continue
			}
			break
		}
		if parErr != nil {
			// An AS that requires PAR (RFC 9126 §5, "require_pushed_authorization_requests")
			// has no non-PAR /authorize path at all - falling back to a
			// "standard" authorization URL here is guaranteed to fail there too,
			// just later and with a far more confusing error (e.g. a generic
			// "request_uri is required" binding/validation error on /authorize,
			// or an invalid_client at the authorization step instead of the real
			// PAR failure). Surface the actual PAR error immediately instead.
			if oauthMeta.RequirePushedAuthorizationRequests {
				h.Logger.Warn("PAR request failed and this AS requires PAR - not falling back",
					zap.Error(parErr))
				_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail,
					fmt.Sprintf("Pushed authorization request failed: %v", parErr))
				return nil, fmt.Errorf("PAR request failed (AS requires PAR, no fallback available): %w", parErr)
			}
			// PAR is merely advertised, not required - fall back to a standard
			// authorization URL, matching what an AS without a PAR endpoint at
			// all would have received.
			h.Logger.Debug("PAR request failed, falling back to standard authorization", zap.Error(parErr))
			q := authEndpoint.Query()
			for key, values := range params {
				for _, value := range values {
					q.Set(key, value)
				}
			}
			authEndpoint.RawQuery = q.Encode()
			authURL = authEndpoint.String()
		} else {
			// Build authorization URL with only client_id and request_uri
			q := authEndpoint.Query()
			q.Set("client_id", h.clientID)
			q.Set("request_uri", requestURI)
			authEndpoint.RawQuery = q.Encode()
			authURL = authEndpoint.String()
		}
	} else {
		// Standard authorization URL with all parameters, preserving any fixed
		// query parameters already present on the authorization endpoint.
		q := authEndpoint.Query()
		for key, values := range params {
			for _, value := range values {
				q.Set(key, value)
			}
		}
		authEndpoint.RawQuery = q.Encode()
		authURL = authEndpoint.String()
	}

	// Use token endpoint from OAuth metadata if the issuer metadata doesn't have one
	if metadata.TokenEndpoint == "" && oauthMeta.TokenEndpoint != "" {
		metadata.TokenEndpoint = oauthMeta.TokenEndpoint
	}

	// Send authorization URL and PKCE code_verifier to the client.
	// The client stores code_verifier for flow resume after redirect (option A).
	// Include the parsed credential offer so client can resume with a stateless backend.
	progressData := map[string]interface{}{
		"authorization_url":     authURL,
		"expected_redirect_uri": redirectURI,
		"state":                 oauthState,
		"credential_offer":      offer,
		"authorization_context": authorizationContext,
		"expected_issuer":       transaction.AuthorizationAS,
		"require_iss":           transaction.IssuerRequired,
	}
	if pkceEnabled {
		progressData["code_verifier"] = codeVerifier
	}
	_ = h.Progress(StepAuthorizationReq, progressData)

	// Wait for authorization complete
	action, err := h.WaitForAction(ctx, ActionAuthorizationComplete)
	if err != nil {
		return nil, err
	}

	var authResult struct {
		Code         string  `json:"code"`
		State        string  `json:"state"`
		CodeVerifier string  `json:"code_verifier"`
		Issuer       *string `json:"iss"`
	}
	if err := validateAuthorizationIssuerJSON(action.Payload); err != nil {
		return nil, h.failAuthorizationResponse(err)
	}
	if err := json.Unmarshal(action.Payload, &authResult); err != nil {
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, "Invalid authorization response")
		return nil, err
	}

	// Validate state parameter (CSRF protection)
	if err := h.validateAuthorizationResponse(transaction, authResult.State, authResult.Issuer); err != nil {
		return nil, h.failAuthorizationResponse(err)
	}

	// Use client-provided code_verifier if present (flow resume scenario);
	// otherwise use the locally generated one.
	verifier := ""
	if pkceEnabled {
		if authResult.CodeVerifier != "" {
			if computeCodeChallenge(authResult.CodeVerifier) != transaction.CodeChallenge {
				return nil, h.failAuthorizationResponse(errors.New("code_verifier does not match authorization request"))
			}
			verifier = authResult.CodeVerifier
		} else {
			verifier = codeVerifier
		}
	}
	return h.exchangeAuthCode(ctx, metadata, authResult.Code, redirectURI, verifier)
}

// PARResponse represents the response from a Pushed Authorization Request endpoint (RFC 9126).
type PARResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in,omitempty"`
	Error      string `json:"error,omitempty"`
	ErrorDesc  string `json:"error_description,omitempty"`
}

// sendPushedAuthorizationRequest sends authorization parameters to the PAR endpoint
// and returns the request_uri to use in the authorization redirect (RFC 9126).
func (h *OID4VCIHandler) sendPushedAuthorizationRequest(ctx context.Context, parEndpoint string, params url.Values, auth clientAuthHeaders) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", parEndpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to create PAR request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	auth.apply(req)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("PAR request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		h.Logger.Debug("PAR endpoint error", zap.Int("status", resp.StatusCode), zap.String("body", string(body)))

		// Refresh the attestation-PoP challenge and signal a retry.
		// PAR-time challenge endpoint is already known from AS metadata, so no
		// lazy discovery is needed here.
		if isAttestationChallengeError(resp.StatusCode, body) && h.resolveAttestationChallenge(ctx, resp, nil) {
			return "", errAttestationChallenge
		}

		var errResp PARResponse
		if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
			return "", fmt.Errorf("PAR endpoint returned status %d: %s %s", resp.StatusCode, errResp.Error, errResp.ErrorDesc)
		}
		return "", fmt.Errorf("PAR endpoint returned status %d", resp.StatusCode)
	}
	h.spendAttestationChallenge() // the AS accepted it

	var parResp PARResponse
	if err := json.NewDecoder(resp.Body).Decode(&parResp); err != nil {
		return "", fmt.Errorf("failed to parse PAR response: %w", err)
	}

	if parResp.Error != "" {
		return "", fmt.Errorf("PAR error: %s %s", parResp.Error, parResp.ErrorDesc)
	}

	if parResp.RequestURI == "" {
		return "", errors.New("PAR response missing request_uri")
	}

	return parResp.RequestURI, nil
}

func (h *OID4VCIHandler) exchangeAuthCode(ctx context.Context, metadata *IssuerMetadata, code, redirectURI, codeVerifier string) (*TokenResponse, error) {
	_ = h.ProgressMessage(StepExchangingToken, "Exchanging authorization code for token")

	return h.doTokenExchange(ctx, metadata, "auth code token", func(data url.Values) {
		data.Set("grant_type", "authorization_code")
		data.Set("code", code)
		data.Set("redirect_uri", redirectURI)
		if codeVerifier != "" {
			data.Set("code_verifier", codeVerifier)
		}
	})
}

// resumeWithAuthCode handles flow resumption after same-tab redirect.
// The client has saved the credential offer and code_verifier, redirected to the AS,
// and returned with an authorization code. This function skips authorization URL
// generation and directly exchanges the auth code for a token.
func (h *OID4VCIHandler) resumeWithAuthCode(ctx context.Context, msg *FlowStartMessage, metadata *IssuerMetadata) (*TokenResponse, error) {
	h.Logger.Info("Resuming OID4VCI flow with authorization code")
	_ = h.ProgressMessage(StepAuthorizationReq, "Resuming flow with authorization code")

	transaction, err := h.parseAuthorizationContext(msg.AuthorizationContext, metadata)
	if err != nil {
		return nil, h.failAuthorizationResponse(err)
	}
	if err := h.validateAuthorizationResponse(transaction, msg.State, msg.AuthorizationResponseIssuer); err != nil {
		return nil, h.failAuthorizationResponse(err)
	}

	// Retain the endpoint and PKCE policy from the original authorization.
	// Rediscovery can supply challenge hints but cannot relax response validation.
	metadata.TokenEndpoint = transaction.TokenEndpoint
	_, err = h.discoverTokenEndpoint(ctx, metadata)
	if err != nil {
		return nil, h.failASDiscovery(StepAuthorizationReq, ErrCodeAuthorizationFail, err)
	}

	// Validate code_verifier: PKCE defaults to enabled (OID4VCI spec), so if the
	// AS requires it the token exchange will fail without a verifier. Catch this
	// early with a clear error rather than an opaque OAuth error from the AS.
	pkceRequired := transaction.PKCERequired
	codeVerifier := strings.TrimSpace(msg.CodeVerifier)
	if pkceRequired && codeVerifier == "" {
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, "code_verifier is required for flow resumption")
		return nil, errors.New("code_verifier is required for flow resumption")
	}
	if pkceRequired && computeCodeChallenge(codeVerifier) != transaction.CodeChallenge {
		return nil, h.failAuthorizationResponse(errors.New("code_verifier does not match authorization request"))
	}

	// Use redirect URI from message
	redirectURI := msg.RedirectURI
	if redirectURI == "" {
		_ = h.Error(StepAuthorizationReq, ErrCodeAuthorizationFail, "redirect_uri is required for flow resumption")
		return nil, errors.New("redirect_uri is required for flow resumption")
	}
	if redirectURI != transaction.RedirectURI {
		return nil, h.failAuthorizationResponse(errors.New("redirect_uri does not match authorization request"))
	}

	// Exchange authorization code using provided code_verifier
	return h.exchangeAuthCode(ctx, metadata, msg.AuthCode, redirectURI, codeVerifier)
}

// CNonceRequiredError is returned by requestCredential when the credential
// endpoint reports an invalid nonce: error "invalid_nonce" (OpenID4VCI 1.0
// section 8.3.1.2, whose error response carries no c_nonce) or, for older
// issuers, any error body that includes a refreshed c_nonce. The engine
// should re-request all proofs from the frontend using a fresh nonce and
// retry the credential request once.
type CNonceRequiredError struct {
	// NewNonce is the c_nonce from the error body; empty for a spec-conformant
	// invalid_nonce response (the fresh nonce then comes from the Nonce Endpoint).
	NewNonce string
	Err      error
}

func (e *CNonceRequiredError) Error() string { return e.Err.Error() }
func (e *CNonceRequiredError) Unwrap() error { return e.Err }

// freshNonceForRetry returns the nonce to use for the single retry after an
// invalid-nonce error. The Nonce Endpoint (section 7) is preferred; the
// c_nonce from the error body is used only when the endpoint is not
// advertised or fails (older/draft issuers). ok is false when neither
// yields a nonce, in which case the error is terminal.
func (h *OID4VCIHandler) freshNonceForRetry(ctx context.Context, metadata *IssuerMetadata, e *CNonceRequiredError) (string, bool) {
	if metadata.NonceEndpoint != "" {
		n, err := h.fetchNonce(ctx, metadata.NonceEndpoint)
		if err == nil {
			return n, true
		}
		h.Logger.Debug("nonce endpoint retry failed", zap.Error(err))
	}
	if e.NewNonce != "" {
		return e.NewNonce, true
	}
	return "", false
}

func (h *OID4VCIHandler) needsProof(config *CredentialConfig) bool {
	return len(config.ProofTypesSupported) > 0
}

// credentialBatchSize returns the number of proofs the engine should request
// for a credential. It is 1 when batch_credential_issuance is absent or has a
// batch_size ≤ 1. A batch_size of 0 is treated as absent (defaults to 1).
func credentialBatchSize(metadata *IssuerMetadata) int {
	if metadata.BatchCredentialIssuance == nil || metadata.BatchCredentialIssuance.BatchSize <= 1 {
		return 1
	}
	return metadata.BatchCredentialIssuance.BatchSize
}

// requestProofs asks the frontend to generate the required OID4VCI proofs and
// validates that each returned proof type is listed in proof_types_supported.
//
// reissuanceKid, when non-empty (a renewal request - credential re-issuance/
// renewal plan, Phase 1 Slice 2), asks the frontend to sign the proof with
// the EXISTING keypair identified by that kid instead of generating a fresh
// one, so the issuer can match it against the original credential's cnf.jwk
// as same-wallet-unit evidence (mirrors sirosfoundation/wallet-frontend#70's
// Tier 2 "same-key re-signing" design - see SignRequestParams.ReissuanceKid).
//
// offer, when non-nil, asks the client for a fresh response-encryption key in
// the same round trip; the returned *responseEncryption carries the client's
// validated public JWK, or is nil when the client declined an optional
// encryption. A configuration without proof types still makes this request
// when response encryption is wanted: it is then for the key alone, with no
// proof_types_supported, and no proofs are expected back.
func (h *OID4VCIHandler) requestProofs(ctx context.Context, metadata *IssuerMetadata, config *CredentialConfig, nonce string, reissuanceKid string, offer *responseEncryption) ([]ProofObject, *responseEncryption, error) {
	count := credentialBatchSize(metadata)
	if offer != nil && count > maxEncryptedCredentialCount {
		// An encrypted response is validated against this limit by the
		// relay: do not request more credentials than it can accept.
		count = maxEncryptedCredentialCount
	}

	params := SignRequestParams{
		Audience:            metadata.CredentialIssuer,
		Nonce:               nonce,
		Issuer:              h.clientID,
		ProofTypesSupported: config.ProofTypesSupported,
		Count:               count,
		ReissuanceKid:       reissuanceKid,
	}
	if offer != nil {
		params.CredentialResponseEncryption = offer.params()
		params.CredentialConfigurationID = offer.CredentialConfigurationID
	}
	wantPSC, err := holderCommitmentPSCAdvertised(config)
	if err != nil {
		return nil, nil, err
	}
	if wantPSC {
		credType := config.VCT
		if credType == "" {
			credType = config.Doctype
		}
		if credType == "" {
			return nil, nil, errors.New("issuer advertises a holder commitment but the credential configuration has no vct or doctype")
		}
		params.HolderCommitments = []string{HolderCommitmentPSC}
		params.CredentialType = credType
		params.CredentialIssuer = metadata.CredentialIssuer
	}

	resp, err := h.RequestSign(ctx, SignActionGenerateProof, params)
	if err != nil {
		return nil, nil, err
	}

	var respEnc *responseEncryption
	if offer != nil {
		respEnc, err = resolveClientEncryptionKey(offer, resp.CredentialResponseEncryptionJWK)
		if err != nil {
			return nil, nil, err
		}
	}
	if !h.needsProof(config) {
		return nil, respEnc, nil
	}

	if len(resp.Proofs) == 0 {
		return nil, nil, errors.New("frontend returned no proofs")
	}

	// Determine proof type from first proof
	proofType := resp.Proofs[0].ProofType

	// Validate proof count based on proof type:
	// - 'attestation': one proof can cover multiple credentials (batch attestation)
	// - 'jwt' or other: need one proof per credential in the batch
	if proofType != "attestation" && len(resp.Proofs) != count {
		return nil, nil, fmt.Errorf("frontend returned %d %s proofs (expected %d)", len(resp.Proofs), proofType, count)
	}

	// Validate that every returned proof type is listed in proof_types_supported
	// and that all proofs are the same type
	for _, proof := range resp.Proofs {
		if proof.ProofType != proofType {
			return nil, nil, fmt.Errorf("mixed proof types not allowed: got %q and %q", proofType, proof.ProofType)
		}
		if _, ok := config.ProofTypesSupported[proof.ProofType]; !ok {
			return nil, nil, fmt.Errorf("unsupported proof type %q: not listed in proof_types_supported", proof.ProofType)
		}
		if wantPSC {
			if err := verifyProofCarriesPSC(proof); err != nil {
				return nil, nil, err
			}
		}
	}

	return resp.Proofs, respEnc, nil
}

// authorizationRequestNamesACredential reports whether an Authorization
// Request says which credential it is for.
//
// Three parameters can say it, and any one is enough: `scope` (what a
// configuration declares), `authorization_details` (what the Wallet asked for,
// which DIIP requires be possible), and `issuer_state` (an issuer-initiated
// offer, where the issuance session identifies the credential server-side).
//
// Sending none of them asks the AS for nothing, which comes back as an opaque
// rejection - or, from an AS that picks something, an arbitrary credential.
func authorizationRequestNamesACredential(params url.Values) bool {
	return params.Get("scope") != "" ||
		params.Get("authorization_details") != "" ||
		params.Get("issuer_state") != ""
}

// requestAuthorizationDetails projects client-supplied details down to the
// fields that belong in an Authorization Request.
//
// AuthorizationDetail is one type for both directions, and
// credential_identifiers is response-only: the Authorization Server grants
// those in its token response (OID4VCI 1.0 §6). Marshaling the client's value
// straight through would let a client put them in flow_start and have the
// engine send them as a request parameter, which is not a thing a Wallet may
// ask for. The engine forwards intent, not whatever it was handed.
func requestAuthorizationDetails(details []AuthorizationDetail) []AuthorizationDetail {
	projected := make([]AuthorizationDetail, 0, len(details))
	for _, detail := range details {
		// An entry naming no configuration identifies nothing. Forwarding it
		// would ask the AS for nothing while still satisfying the guard in
		// startAuthorizationFlow, which only tests that the parameter is set.
		if detail.CredentialConfigurationID == "" {
			continue
		}
		// `type` is not a client choice. OID4VCI 1.0 §5.1.1 fixes it at
		// "openid_credential" for a credential authorization detail, and this
		// struct can express no other kind - it carries
		// credential_configuration_id and nothing else. So an absent value is
		// filled in and a different one is normalised rather than forwarded:
		// either way the alternative is an Authorization Request the AS must
		// reject, for a detail whose actual intent - which configuration is
		// wanted - is carried by credential_configuration_id and is preserved
		// exactly as given.
		projected = append(projected, AuthorizationDetail{
			Type:                      authorizationDetailTypeOpenIDCredential,
			CredentialConfigurationID: detail.CredentialConfigurationID,
		})
	}
	return projected
}

// grantedCredentialIdentifier returns the credential identifier the
// Authorization Server granted for configID, or "" when it granted none.
//
// Matching is by credential_configuration_id so a token response covering
// several configurations picks the right one; an entry that names no
// configuration is accepted only when it is the sole one, since then there is
// nothing to confuse it with.
func grantedCredentialIdentifier(token *TokenResponse, configID string) string {
	if token == nil || len(token.AuthorizationDetails) == 0 {
		return ""
	}

	// With no configuration to match on, only a sole entry is unambiguous.
	// Matching "" against the entries would pick whichever unlabelled one came
	// first, which is a guess dressed up as a match - the ambiguity this is
	// meant to refuse.
	if configID == "" {
		only := token.AuthorizationDetails[0]
		if len(token.AuthorizationDetails) == 1 &&
			only.CredentialConfigurationID == "" &&
			len(only.CredentialIdentifiers) > 0 {
			return only.CredentialIdentifiers[0]
		}
		return ""
	}

	for _, detail := range token.AuthorizationDetails {
		if len(detail.CredentialIdentifiers) == 0 {
			continue
		}
		if detail.CredentialConfigurationID == configID {
			// One credential per request: the remaining identifiers name
			// further credentials the AS granted for this configuration, which
			// would each need their own Credential Request.
			return detail.CredentialIdentifiers[0]
		}
	}

	// An entry naming no configuration is accepted only when it is the sole
	// one, since then there is nothing to confuse it with.
	if len(token.AuthorizationDetails) == 1 &&
		token.AuthorizationDetails[0].CredentialConfigurationID == "" &&
		len(token.AuthorizationDetails[0].CredentialIdentifiers) > 0 {
		return token.AuthorizationDetails[0].CredentialIdentifiers[0]
	}
	return ""
}

func (h *OID4VCIHandler) requestCredential(ctx context.Context, metadata *IssuerMetadata, token *TokenResponse, configID string, config *CredentialConfig, proofs []ProofObject, respEnc *responseEncryption) (*CredentialResponse, error) {
	_ = h.ProgressMessage(StepRequestingCredential, "Requesting credential from issuer")

	reqBody := map[string]interface{}{
		"credential_configuration_id": configID,
	}
	// OID4VCI 1.0 §6: when the AS granted credential identifiers in response
	// to our authorization_details, the Credential Request names one of those
	// INSTEAD of the configuration id - an issuer that honours
	// authorization_details rejects the pair. Our own vc issuer enforces
	// exactly that.
	if identifier := grantedCredentialIdentifier(token, configID); identifier != "" {
		delete(reqBody, "credential_configuration_id")
		reqBody["credential_identifier"] = identifier
	}
	// Always use the "proofs" object (OID4VCI §7.2), even for a single proof
	if len(proofs) > 0 {
		// Validate all proofs are the same type (OID4VCI spec requirement)
		proofType := proofs[0].ProofType
		for _, p := range proofs[1:] {
			if p.ProofType != proofType {
				return nil, fmt.Errorf("mixed proof types not allowed: got %q and %q", proofType, p.ProofType)
			}
		}

		// Transform to OID4VCI spec format: {"<proof_type>": ["...", "..."]}
		var proofValues []string
		for _, p := range proofs {
			switch p.ProofType {
			case "jwt":
				proofValues = append(proofValues, p.JWT)
			case "attestation":
				proofValues = append(proofValues, p.Attestation)
			}
		}
		reqBody["proofs"] = map[string][]string{proofType: proofValues}
	}

	// Seed delivery needs an encrypted response: the credential_metadata then
	// carries secret material that must not travel as plain JSON. The pair was
	// negotiated and the client's key obtained before this call (see
	// negotiateResponseEncryption); the engine holds no response key.
	seedAdvertised, seedErr := secretSeedAdvertised(config)
	if seedErr != nil {
		h.Logger.Warn("rejecting issuer metadata", zap.Error(seedErr))
		h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, "Issuer advertised malformed secret seed metadata")
		return nil, seedErr
	}
	refuseSeed := func(msg string) (*CredentialResponse, error) {
		err := errors.New(msg)
		h.Logger.Warn("rejecting credential request", zap.Error(err))
		h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, "Issuer cannot deliver the secret seed over an encrypted response")
		return nil, err
	}
	if seedAdvertised && (respEnc == nil || len(respEnc.JWK) == 0) {
		return refuseSeed("issuer advertises secret seed delivery but no response encryption key is available")
	}

	// Credential response encryption (OID4VCI §7.3): the client's public key.
	if respEnc != nil && len(respEnc.JWK) > 0 {
		reqBody["credential_response_encryption"] = respEnc.requestMember()
	}

	bodyBytes, _ := json.Marshal(reqBody)
	reqContentType := "application/json"

	// Credential request encryption (OID4VCI 1.0 §8.2, §10). An issuer may
	// refuse a request carrying credential_response_encryption unless the
	// request itself is encrypted, so encrypt whenever the issuer requires it,
	// we are asking for an encrypted response, or opportunistic encryption is
	// enabled and compatible issuer metadata is available. Seed delivery and
	// encryption_required fail closed: never downgrade to a plain request.
	if reqEnc := metadata.CredentialRequestEncryption; reqEnc != nil {
		if reqEnc.EncryptionRequired || respEnc != nil || h.opportunisticRequestEncryptionEnabled() {
			jwe, err := reqEnc.encryptRequest(bodyBytes)
			switch {
			case err == nil:
				bodyBytes = []byte(jwe)
				reqContentType = "application/jwt"
			case seedAdvertised || reqEnc.EncryptionRequired:
				h.Logger.Warn("cannot encrypt credential request", zap.Error(err))
				h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, "Cannot encrypt the credential request for this issuer")
				return nil, fmt.Errorf("cannot encrypt credential request: %w", err)
			default:
				// Not required and no seed: drop the response encryption
				// (the issuer would refuse it in a plain request) unless the
				// issuer demands it, then fail.
				if metadata.CredentialResponseEncryption != nil && metadata.CredentialResponseEncryption.EncryptionRequired {
					h.Logger.Warn("cannot encrypt credential request", zap.Error(err))
					h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, "Cannot encrypt the credential request for this issuer")
					return nil, fmt.Errorf("cannot encrypt credential request: %w", err)
				}
				h.Logger.Warn("sending credential request without encryption", zap.Error(err))
				delete(reqBody, "credential_response_encryption")
				respEnc = nil
				bodyBytes, _ = json.Marshal(reqBody)
			}
		}
	}

	// Credential request with DPoP nonce retry (RFC 9449 §8)
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, "POST", metadata.CredentialEndpoint, strings.NewReader(string(bodyBytes)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", reqContentType)
		h.setAuthorizationHeader(req, token)
		if strings.EqualFold(token.TokenType, "DPoP") {
			auth, err := h.resolveClientAuth(ctx, clientAuthNeeds{dpop: true, htm: "POST", htu: metadata.CredentialEndpoint, accessToken: token.AccessToken})
			if err != nil {
				return nil, err
			}
			auth.apply(req)
		}

		resp, err := h.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("credential request failed: %w", err)
		}

		// Check for DPoP nonce requirement — retry once with server-provided nonce
		if attempt == 0 && isDPoPNonceError(resp) {
			h.updateDPoPNonce(resp)
			// A psc conflict is terminal even when the response also carries a
			// DPoP-Nonce header: never retry it, never hide it.
			if conflictErr := h.relayPSCConflict(resp); conflictErr != nil {
				return nil, conflictErr
			}
			_ = resp.Body.Close()
			continue
		}
		h.updateDPoPNonce(resp)

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
			_ = resp.Body.Close()
			var errResp struct {
				Error  string `json:"error"`
				CNonce string `json:"c_nonce"`
			}
			parsedErr := json.Unmarshal(body, &errResp) == nil
			// Only the error code is logged, never the body or error_description:
			// they are issuer-controlled free text and legacy ones carry a nonce.
			h.Logger.Debug("credential endpoint error", zap.Int("status", resp.StatusCode), zap.String("error", safeErrorCode(errResp.Error)))

			// A holder commitment conflict is a final, user-actionable outcome:
			// relay it as its own flow error code (never retried).
			if conflictErr := h.pscConflictError(resp.StatusCode, body); conflictErr != nil {
				return nil, conflictErr
			}

			// An invalid_nonce error (no c_nonce in the body per OpenID4VCI 1.0
			// section 8.3.1.2) or any error carrying a refreshed c_nonce (older
			// issuers) lets the caller re-request proofs and retry once. Do NOT
			// send a flow error here: that is the caller's responsibility when
			// no retry is possible.
			if parsedErr && (errResp.Error == "invalid_nonce" || errResp.CNonce != "") {
				return nil, &CNonceRequiredError{
					NewNonce: errResp.CNonce,
					Err:      parseOAuthError(resp.StatusCode, body),
				}
			}

			h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, ErrCodeCredentialError.UserFacingMessage())
			return nil, parseOAuthError(resp.StatusCode, body)
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, MaxHTTPResponseBodyBytes))
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to read credential response: %w", err)
		}

		// Detect encrypted response (JWE compact serialization)
		contentType := resp.Header.Get("Content-Type")
		mediaType, _, _ := mime.ParseMediaType(contentType)
		if respEnc != nil && (mediaType == "application/jwt" || mediaType == "application/jose") {
			// The engine cannot decrypt this: relay it to the client, which
			// holds the key, and keep only what it reports back. The client may
			// reject what it decrypts (a seed that fails its checks) and then
			// owes the issuer a credential_failure notification, so the
			// notification context must exist before the client answers.
			h.registerNotificationContext(metadata, token, &CredentialResponse{Encrypted: true})
			answer, relayErr := h.relayEncryptedResponse(ctx, string(body), false, respEnc)
			if relayErr != nil {
				// A malformed JWE, a client that could not decrypt or
				// validate it, or invalid control fields all end the flow.
				// The caller only logs a returned error, so the client would
				// otherwise get neither completion nor a terminal message.
				// The text is generic: relayErr and any client text stay out.
				h.Logger.Debug("encrypted credential response relay failed", zap.Error(relayErr))
				h.issuanceFailure(StepRequestingCredential, ErrCodeCredentialError, ErrCodeCredentialError.UserFacingMessage())
				return nil, relayErr
			}
			return answer, nil
		}

		if seedAdvertised {
			// Plain response although seed delivery was advertised: refuse
			// without parsing, so no contents can reach errors or logs.
			return refuseSeed("issuer answered a secret seed credential request without encrypting the response")
		}

		var credResp CredentialResponse
		if err := json.Unmarshal(body, &credResp); err != nil {
			return nil, errors.New("failed to parse credential response")
		}
		credResp.ResponseEncryption = respEnc

		return &credResp, nil
	}

	return nil, errors.New("credential request failed after DPoP nonce retry")
}

// Deferred polling timing. The unit is a variable only so tests need not wait
// whole seconds.
var (
	deferredPollDefaultInterval = 5 * time.Second
	deferredPollIntervalUnit    = time.Second
)

// pollDeferredCredential polls the deferred credential endpoint until the credential is ready
// or the polling times out.
//
// interval is the polling interval in seconds the issuer (or, for an
// encrypted response, the client) reported, 0 for the default. respEnc, when
// non-nil, is the response encryption the credential request used: the
// deferred request asks for the same (OID4VCI 1.0 §9.1), and an encrypted
// answer goes to the client exactly like the first response, with
// deferred=true.
func (h *OID4VCIHandler) pollDeferredCredential(ctx context.Context, metadata *IssuerMetadata, token *TokenResponse, transactionID string, interval int, respEnc *responseEncryption) (*CredentialResponse, error) {
	// Determine deferred endpoint (OpenID4VCI spec: {credential_issuer}/deferred_credential or from metadata)
	deferredEndpoint := strings.TrimSuffix(metadata.CredentialIssuer, "/") + "/deferred_credential"

	// Default polling interval and max attempts
	wait := deferredPollDefaultInterval
	if interval > 0 {
		wait = time.Duration(interval) * deferredPollIntervalUnit
	}
	maxAttempts := 60 // 5 minutes at 5 second intervals

	for attempt := 0; attempt < maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}

		// Send progress update
		_ = h.Progress(StepDeferred, map[string]interface{}{
			"transaction_id": transactionID,
			"attempt":        attempt + 1,
			"max_attempts":   maxAttempts,
			"message":        fmt.Sprintf("Polling for credential (attempt %d/%d)", attempt+1, maxAttempts),
		})

		// Build request body
		reqBody := map[string]interface{}{
			"transaction_id": transactionID,
		}
		if respEnc != nil {
			// The client keeps its key for the whole flow; without this the
			// issuer answers the deferred request in clear (§9.1).
			reqBody["credential_response_encryption"] = respEnc.requestMember()
		}
		bodyBytes, _ := json.Marshal(reqBody)
		contentType := "application/json"
		// OID4VCI 1.0 §9.1: the deferred request is encrypted like the
		// credential request, including opportunistically when enabled.
		if reqEnc := metadata.CredentialRequestEncryption; reqEnc != nil && (reqEnc.EncryptionRequired || respEnc != nil || h.opportunisticRequestEncryptionEnabled()) {
			jwe, err := reqEnc.encryptRequest(bodyBytes)
			switch {
			case err == nil:
				bodyBytes = []byte(jwe)
				contentType = "application/jwt"
			case reqEnc.EncryptionRequired || respEnc != nil:
				return nil, fmt.Errorf("cannot encrypt deferred credential request: %w", err)
			default:
				h.Logger.Warn("sending deferred credential request without encryption", zap.Error(err))
			}
		}

		req, err := http.NewRequestWithContext(ctx, "POST", deferredEndpoint, strings.NewReader(string(bodyBytes)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		h.setAuthorizationHeader(req, token)
		if strings.EqualFold(token.TokenType, "DPoP") {
			auth, err := h.resolveClientAuth(ctx, clientAuthNeeds{dpop: true, htm: "POST", htu: deferredEndpoint, accessToken: token.AccessToken})
			if err != nil {
				return nil, err
			}
			auth.apply(req)
		}

		resp, err := h.httpClient.Do(req)
		if err != nil {
			h.Logger.Warn("Deferred polling request failed", zap.Error(err), zap.Int("attempt", attempt+1))
			continue // Retry on network errors
		}

		// Handle DPoP nonce on deferred responses
		h.updateDPoPNonce(resp)
		if isDPoPNonceError(resp) {
			_ = resp.Body.Close()
			continue // Retry immediately with new nonce (counts as one attempt)
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxHTTPResponseBodyBytes))
		_ = resp.Body.Close()

		// An issuer answers a request that asked for an encrypted response
		// with a JWE whatever the status: 200 carries the credentials, 202 a
		// still-pending answer (transaction_id, interval) that is just as
		// encrypted. Handle that before any status-specific JSON parsing,
		// which would silently drop it.
		if respEnc != nil && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted) {
			mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if mediaType == "application/jwt" || mediaType == "application/jose" {
				// Encrypted to the client's key: relay it unread. The initial
				// response may have been plain (no notification context yet),
				// and the client may reject what it decrypts and then owes the
				// issuer a credential_failure notification, so the context
				// must exist before the client answers.
				h.registerNotificationContext(metadata, token, &CredentialResponse{Encrypted: true})
				answer, err := h.relayEncryptedResponse(ctx, string(body), true, respEnc)
				if err != nil {
					return nil, err
				}
				if answer.TransactionID != "" {
					// Still not ready: keep polling with what the client reported.
					transactionID = answer.TransactionID
					if answer.Interval > 0 {
						wait = time.Duration(answer.Interval) * deferredPollIntervalUnit
					}
					continue
				}
				if resp.StatusCode == http.StatusAccepted {
					// 202 means "not ready": credentials in it are a protocol violation.
					return nil, errors.New("issuer answered a pending deferred request with credentials")
				}
				h.Logger.Info("Deferred credential received", zap.String("transaction_id", transactionID))
				return answer, nil
			}
			if respEnc.Seed {
				// A seed is never delivered in clear: refuse unread.
				return nil, errors.New("issuer answered a secret seed deferred request without encrypting the response")
			}
		}

		switch resp.StatusCode {
		case http.StatusOK:
			// Credential is ready
			var credResp CredentialResponse
			if err := json.Unmarshal(body, &credResp); err != nil {
				return nil, errors.New("failed to parse deferred credential response")
			}
			h.Logger.Info("Deferred credential received", zap.String("transaction_id", transactionID))
			return &credResp, nil

		case http.StatusAccepted:
			// Still pending, continue polling
			// Check for new interval if provided in response
			var pendingResp struct {
				Interval int `json:"interval,omitempty"`
			}
			if err := json.Unmarshal(body, &pendingResp); err == nil && pendingResp.Interval > 0 {
				wait = time.Duration(pendingResp.Interval) * deferredPollIntervalUnit
			}
			h.Logger.Debug("Deferred credential still pending",
				zap.String("transaction_id", transactionID),
				zap.Int("attempt", attempt+1))
			continue

		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
			// Non-retryable errors
			return nil, fmt.Errorf("deferred credential request failed with status %d: %s", resp.StatusCode, string(body))

		default:
			h.Logger.Warn("Unexpected deferred response status",
				zap.Int("status", resp.StatusCode),
				zap.String("body", string(body)))
			continue // Retry on unexpected responses
		}
	}

	return nil, fmt.Errorf("deferred credential polling timeout after %d attempts", maxAttempts)
}

func (h *OID4VCIHandler) buildCredentialResults(ctx context.Context, resp *CredentialResponse, configID string, config *CredentialConfig, trust *TrustInfo) []CredentialResult {
	var results []CredentialResult

	// Fetch VCTM for display metadata embedding
	var typeMetadata json.RawMessage
	if config.VCT != "" && h.Registry != nil {
		typeMetadata = h.Registry.FetchTypeMetadataJSON(ctx, config.VCT)
	}

	// The per-result members every configuration's results carry (#549): its
	// configuration id (the renewal pairing) and its own display metadata -
	// per-result, not per-flow, because a multi-configuration completion
	// carries each response's own. displayMetadata(resp) is nil for an
	// encrypted response (the engine holds nothing it could leak).
	displayMD := displayMetadata(resp)

	if resp.Encrypted {
		// The engine cannot read the response: one entry per credential the
		// client reported, carrying the configuration's public metadata only.
		// The client pairs entry i with the i-th decrypted credential.
		for i := 0; i < resp.CredentialCount; i++ {
			results = append(results, CredentialResult{
				Format:                      config.Format,
				VCT:                         config.VCT,
				TypeMetadata:                typeMetadata,
				CredentialConfigurationID:   configID,
				CredentialResponseEncrypted: true,
			})
		}
		return results
	}

	// appendResult normalizes one issuer-returned credential entry
	// (which may be a string or a wrapped object) and appends it. Per OID4VCI
	// §8.3/§11 there is a single notification_id per Credential Response, so the
	// same resp.NotificationID applies to every credential in the response.
	appendResult := func(cred interface{}) {
		results = append(results, CredentialResult{
			Format:                    config.Format,
			Credential:                credentialToString(cred),
			VCT:                       config.VCT,
			TypeMetadata:              typeMetadata,
			NotificationID:            resp.NotificationID,
			CredentialConfigurationID: configID,
			CredentialMetadata:        displayMD,
		})
	}

	if resp.Credential != nil {
		appendResult(resp.Credential)
	}
	for _, cred := range resp.Credentials {
		appendResult(cred)
	}

	return results
}

const (
	maxSeedNamespaces     = 8  // privatedata-spec 5A.1/5A.4: 1..8 namespaces
	maxSeedNamespaceBytes = 64 // privatedata-spec 5A.1: 1..64 UTF-8 bytes

	// secretSeedMember is the SIROS extension member of credential_metadata.
	// The engine only reads the issuer-metadata advertisement of it
	// ({"namespaces": [...]}); a delivered seed travels in the encrypted
	// response and is handled by the client alone.
	secretSeedMember = "org.siros.secret_seed"
)

// SecretSeedAdvertisement inspects the credential_metadata of one credential
// configuration of the issuer metadata for the org.siros.secret_seed member.
// present reports whether the member exists; ok is true only for the valid
// advertisement form {"namespaces": [1..8 distinct names of 1..64 bytes, none
// "namespaces"]} (privatedata-spec 5A.4). Anything else, in particular a member
// carrying hex or other values instead of a name list, is malformed
// (present && !ok). A credential_metadata that is not an object has no member.
func SecretSeedAdvertisement(credentialMetadata json.RawMessage) (present, ok bool) {
	if len(credentialMetadata) == 0 {
		return false, false
	}
	var md map[string]json.RawMessage
	if json.Unmarshal(credentialMetadata, &md) != nil {
		return false, false
	}
	raw, present := md[secretSeedMember]
	if !present {
		return false, false
	}
	var adv map[string]json.RawMessage
	if json.Unmarshal(raw, &adv) != nil || len(adv) != 1 {
		return true, false
	}
	var ns []string
	if json.Unmarshal(adv["namespaces"], &ns) != nil || len(ns) == 0 || len(ns) > maxSeedNamespaces {
		return true, false
	}
	seen := make(map[string]struct{}, len(ns))
	for _, n := range ns {
		if !validSeedNamespace(n) {
			return true, false
		}
		if _, dup := seen[n]; dup {
			return true, false
		}
		seen[n] = struct{}{}
	}
	return true, true
}

// secretSeedAdvertised reports whether a credential configuration advertises
// seed delivery. A malformed advertisement returns an error that never
// includes the offending content.
func secretSeedAdvertised(config *CredentialConfig) (bool, error) {
	if config == nil {
		return false, nil
	}
	present, ok := SecretSeedAdvertisement(config.CredentialMetadata)
	if present && !ok {
		return false, fmt.Errorf("issuer metadata %s advertisement is malformed", secretSeedMember)
	}
	return ok, nil
}

// validSeedNamespace: 1..64 bytes, and not the name "namespaces", which is
// reserved for the issuer-metadata advertisement (5A.1).
func validSeedNamespace(n string) bool {
	return n != "" && n != "namespaces" && len(n) <= maxSeedNamespaceBytes
}

// credentialToString normalizes an issuer-returned credential value into the
// string form carried to the client. The value may be a raw string, a wrapped
// object containing a "credential" string, or some other JSON value (which is
// re-serialized as a fallback).
func credentialToString(cred interface{}) string {
	switch v := cred.(type) {
	case string:
		return v
	case map[string]interface{}:
		if innerCred, ok := v["credential"].(string); ok {
			return innerCred
		}
		b, _ := json.Marshal(v)
		return string(b)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

// hasSecretSeedMember reports whether a response-level credential_metadata
// object has the org.siros.secret_seed member.
func hasSecretSeedMember(md json.RawMessage) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(md, &m) != nil {
		return false
	}
	_, ok := m[secretSeedMember]
	return ok
}

// Holder commitments (SIROS extension): the wallet derives a commitment from a
// per-issuer secret it never shares and puts it in the proof JWT, so the issuer
// can bind the credential subject to it. The engine only relays the request and
// verifies the claim is present and well-formed; it never computes or logs it.
const (
	holderCommitmentsMember = "org.siros.holder_commitments"
	// HolderCommitmentPSC is the commitment name SHA-256(private_seed).
	HolderCommitmentPSC = "psc"
	// PSCProofClaim is the proof JWT payload claim carrying the psc value.
	PSCProofClaim = "org.siros.psc"
	// PSCConflictPrefix starts the error_description of the issuer's 400
	// response when it already holds a different psc for the subject.
	PSCConflictPrefix = "org.siros.psc_conflict:"

	maxHolderCommitments       = 4
	maxHolderCommitmentNameLen = 32
	maxPSCConflictMessageBytes = 512
)

var holderCommitmentNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// validHolderCommitmentName: a short lowercase name that does not look like a
// hex value (16 or more hex characters), so a value can never pass as a name.
func validHolderCommitmentName(n string) bool {
	if n == "" || len(n) > maxHolderCommitmentNameLen || !holderCommitmentNameRE.MatchString(n) {
		return false
	}
	if len(n) >= 16 {
		allHex := true
		for _, c := range n {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				allHex = false
				break
			}
		}
		if allHex {
			return false
		}
	}
	return true
}

// HolderCommitmentsAdvertisement inspects the credential_metadata of one
// credential configuration for the org.siros.holder_commitments member. present
// reports whether the member exists; ok is true only for the valid form
// {"commitments": [1..4 distinct short names]}. Anything else (extra members,
// values instead of names, hex-looking strings, wrong counts) is malformed
// (present && !ok). Unknown but well-formed names are kept in names.
func HolderCommitmentsAdvertisement(credentialMetadata json.RawMessage) (present bool, names []string, ok bool) {
	if len(credentialMetadata) == 0 {
		return false, nil, false
	}
	var md map[string]json.RawMessage
	if json.Unmarshal(credentialMetadata, &md) != nil {
		return false, nil, false
	}
	raw, present := md[holderCommitmentsMember]
	if !present {
		return false, nil, false
	}
	var adv map[string]json.RawMessage
	if json.Unmarshal(raw, &adv) != nil || len(adv) != 1 {
		return true, nil, false
	}
	var ns []string
	if json.Unmarshal(adv["commitments"], &ns) != nil || len(ns) == 0 || len(ns) > maxHolderCommitments {
		return true, nil, false
	}
	seen := make(map[string]struct{}, len(ns))
	for _, n := range ns {
		if !validHolderCommitmentName(n) {
			return true, nil, false
		}
		if _, dup := seen[n]; dup {
			return true, nil, false
		}
		seen[n] = struct{}{}
	}
	return true, ns, true
}

// holderCommitmentPSCAdvertised reports whether the configuration advertises
// the psc commitment. A malformed advertisement returns an error that never
// includes the offending content.
func holderCommitmentPSCAdvertised(config *CredentialConfig) (bool, error) {
	if config == nil {
		return false, nil
	}
	present, names, ok := HolderCommitmentsAdvertisement(config.CredentialMetadata)
	if present && !ok {
		return false, fmt.Errorf("issuer metadata %s advertisement is malformed", holderCommitmentsMember)
	}
	for _, n := range names {
		if n == HolderCommitmentPSC {
			return true, nil
		}
	}
	return false, nil
}

// verifyProofCarriesPSC checks that a returned proof is a JWT whose payload has
// org.siros.psc as an unpadded base64url encoding of exactly 32 bytes. Errors
// never include the value.
func verifyProofCarriesPSC(proof ProofObject) error {
	if proof.ProofType != "jwt" || proof.JWT == "" {
		return errors.New("a holder commitment was requested but the proof is not a JWT")
	}
	parts := strings.Split(proof.JWT, ".")
	if len(parts) != 3 {
		return errors.New("a holder commitment was requested but the proof is not a compact JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("a holder commitment was requested but the proof payload is not base64url")
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		return errors.New("a holder commitment was requested but the proof payload is not a JSON object")
	}
	rawClaim, has := claims[PSCProofClaim]
	if !has {
		return fmt.Errorf("a holder commitment was requested but the proof lacks %s", PSCProofClaim)
	}
	var val string
	if json.Unmarshal(rawClaim, &val) != nil {
		return fmt.Errorf("%s in the proof is not a string", PSCProofClaim)
	}
	// Re-encoding must reproduce the input: the decoder ignores CR/LF and
	// accepts nonzero trailing bits, neither of which is canonical base64url.
	dec, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(dec) != 32 || base64.RawURLEncoding.EncodeToString(dec) != val {
		return fmt.Errorf("%s in the proof is not a 32-byte base64url value", PSCProofClaim)
	}
	return nil
}

// checkPSCNeedsProof fails the flow when the configuration advertises a psc
// commitment but declares no proof type, since the commitment can only travel
// in a proof: sending a credential request without it would bypass the binding.
func (h *OID4VCIHandler) checkPSCNeedsProof(config *CredentialConfig) error {
	adv, err := holderCommitmentPSCAdvertised(config)
	if err == nil && adv && !h.needsProof(config) {
		err = errors.New("issuer advertises a holder commitment but declares no proof type to carry it")
	}
	if err != nil {
		h.issuanceFailure(StepRequestingCredential, ErrCodeSignError, ErrCodeSignError.UserFacingMessage())
	}
	return err
}

// pscConflictError relays the issuer's psc conflict, if body is one, as a
// PSC_CONFLICT flow error and returns the error to fail the flow with; nil when
// the response is not a conflict.
func (h *OID4VCIHandler) pscConflictError(status int, body []byte) error {
	msg, ok := pscConflictMessage(status, body)
	if !ok {
		return nil
	}
	h.issuanceFailure(StepRequestingCredential, ErrCodePSCConflict, msg)
	return parseOAuthError(status, body)
}

// relayPSCConflict reads (and closes) the body of a 400 response and relays it
// as a psc conflict if it is one. Other responses are left for the caller.
func (h *OID4VCIHandler) relayPSCConflict(resp *http.Response) error {
	if resp.StatusCode != http.StatusBadRequest {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
	if err := h.pscConflictError(resp.StatusCode, body); err != nil {
		_ = resp.Body.Close()
		return err
	}
	return nil
}

// pscConflictMessage recognises the issuer's psc conflict response (HTTP 400,
// error_description starting with PSCConflictPrefix) and returns the issuer's
// message, control characters removed and length capped.
func pscConflictMessage(status int, body []byte) (string, bool) {
	if status != http.StatusBadRequest {
		return "", false
	}
	var e OAuthError
	if json.Unmarshal(body, &e) != nil || !strings.HasPrefix(e.ErrorDescription, PSCConflictPrefix) {
		return "", false
	}
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, e.ErrorDescription)
	if len(msg) > maxPSCConflictMessageBytes {
		msg = strings.ToValidUTF8(msg[:maxPSCConflictMessageBytes], "")
	}
	return msg, true
}
