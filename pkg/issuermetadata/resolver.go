// Package issuermetadata provides a cached resolver for OpenID4VCI issuer
// metadata (/.well-known/openid-credential-issuer).
//
// The resolver supports two metadata distribution formats per OpenID4VCI §12.2.2:
//   - Unsigned JSON (Content-Type: application/json) — returned as-is
//   - Signed JWT (Content-Type: application/jwt) — JWS is verified, claims
//     extracted, and the signing key is submitted for trust evaluation
//
// Additionally, the legacy signed_metadata field within a JSON response is
// supported for backward compatibility.
//
// When a TrustEvaluator is configured, the signing key or certificate chain
// extracted from the JWS header is submitted for trust evaluation using the
// same trust logic as any other credential issuer key validation. Signed data
// whose signer is not trusted results in an error.
//
// The caller is responsible for providing an HTTP client with appropriate SSRF
// protections and TLS configuration.
//
// Basic usage:
//
//	httpClient := cfg.HTTPClient.NewHTTPClient(30 * time.Second)
//	resolver, err := issuermetadata.New(issuermetadata.Config{HTTPClient: httpClient})
//	if err != nil { … }
//	meta, err := resolver.Resolve(ctx, "https://issuer.example.com")
package issuermetadata

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"golang.org/x/sync/singleflight"

	"github.com/sirosfoundation/go-wallet-backend/pkg/httplimit"
	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/oidc"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// rsaAlgorithms are the JWS algorithms of an RSA key. RSA keys are outside
// Config.Algorithms.
var rsaAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

// signedJWT is a compact JWS: the protected header members read here and the
// parts a signature is checked over. Signed metadata is parsed here and
// verified through pkg/sigalg, so every algorithm of the table applies.
type signedJWT struct {
	alg, kid, typ string
	x5c           []string
	signingInput  string
	signature     []byte
	payload       []byte
}

// parseSignedJWT splits a compact JWS and reads its protected header. The
// algorithm must be one that accepted or an RSA key could verify, so "none"
// and the HMAC algorithms end here.
func parseSignedJWT(s string, accepted sigalg.Set) (*signedJWT, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS: expected three parts")
	}
	b64 := base64.RawURLEncoding.Strict()
	headerBytes, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decoding protected header: %w", err)
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Typ  string          `json:"typ"`
		X5C  []string        `json:"x5c"`
		Crit json.RawMessage `json:"crit"`
		B64  *bool           `json:"b64"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("parsing protected header: %w", err)
	}
	if header.Crit != nil {
		return nil, errors.New("critical header parameters are not supported")
	}
	// RFC 7797 section 7: a JWT does not use the unencoded payload option.
	if header.B64 != nil && !*header.B64 {
		return nil, errors.New("the unencoded payload option (b64) is not supported")
	}
	if !slices.Contains(rsaAlgorithms, header.Alg) && !slices.Contains(accepted.JWSNames(), header.Alg) {
		return nil, fmt.Errorf("signature algorithm %q is not accepted", header.Alg)
	}
	j := &signedJWT{alg: header.Alg, kid: header.Kid, typ: header.Typ, x5c: header.X5C, signingInput: parts[0] + "." + parts[1]}
	if j.payload, err = b64.DecodeString(parts[1]); err != nil {
		return nil, fmt.Errorf("decoding payload: %w", err)
	}
	if j.signature, err = b64.DecodeString(parts[2]); err != nil {
		return nil, fmt.Errorf("decoding signature: %w", err)
	}
	return j, nil
}

// TrustEvaluator is the interface for delegating trust decisions about signing
// keys to the go-trust engine. After a JWT signature is cryptographically
// verified, the signing key or certificate chain is submitted here. If the
// evaluator returns decision=false or an error, the signed metadata is rejected.
//
// This is typically the RegistryManager, but is defined as an interface to
// avoid circular imports and enable testing.
type TrustEvaluator interface {
	Evaluate(ctx context.Context, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error)
}

// Config configures a Resolver.
type Config struct {
	// CacheTTL is how long resolved metadata is cached.
	// Default: 5 minutes.
	CacheTTL time.Duration

	// CacheDisabled turns off caching entirely: every Resolve fetches the
	// metadata from the issuer. CacheTTL is ignored.
	CacheDisabled bool

	// HTTPClient is the HTTP client used for outbound requests.
	// The caller is responsible for configuring timeouts, TLS settings,
	// and SSRF protections (e.g. blocking private IP ranges); production
	// callers build it with config.HTTPClientConfig.NewHTTPClient.
	// Required: issuer URLs are caller-controlled, so there is deliberately no
	// default client. New returns ErrHTTPClientRequired when it is nil rather
	// than fall back to http.DefaultClient, which reaches private, loopback and
	// cloud-metadata addresses. (This package cannot build the guarded client
	// itself: pkg/config imports it, so importing pkg/config here is a cycle.)
	HTTPClient *http.Client

	// AllowHTTP permits non-TLS issuer URLs.
	// For testing only; do not set in production.
	AllowHTTP bool

	// TrustEvaluator, when set, is used to evaluate whether the signer of
	// signed metadata is trusted as a credential issuer. If nil, only
	// cryptographic signature verification is performed (no trust decision).
	TrustEvaluator TrustEvaluator

	// Algorithms is the list of signature algorithms accepted on signed
	// metadata (trust.jwt_algorithms). Nil means sigalg.DefaultSet. The
	// header's alg must be the signing key's own algorithm. RSA keys are
	// outside the list.
	Algorithms *sigalg.Set

	// MetadataType selects which representation of the issuer metadata the
	// resolver asks for and accepts (OpenID4VCI §12.2.2). Empty means
	// MetadataTypePreferSigned. New rejects any value ParseMetadataType does
	// not know.
	MetadataType MetadataType

	// PreferSigned is the pre-MetadataType switch for the Accept header.
	//
	// Deprecated: use MetadataType. Kept so existing callers keep compiling.
	//
	// Precedence: a non-empty MetadataType always wins and PreferSigned is
	// ignored. Only when MetadataType is empty and PreferSigned is non-nil is
	// it mapped: true -> MetadataTypePreferSigned, false ->
	// MetadataTypePreferUnsigned. Both unset gives the default,
	// MetadataTypePreferSigned.
	//
	// Mapping note: the old flag only ordered the media types in a single
	// request (false sent "application/json, application/jwt;q=0.9") and never
	// retried. There is no exact equivalent: prefer-unsigned asks for
	// application/json alone first and, only after an HTTP 406,
	// retries once with application/jwt (where the old behaviour was a hard
	// error). It keeps the unsigned preference and is strictly more tolerant,
	// never less verified; a signed response is still verified.
	PreferSigned *bool
}

// MetadataType is the metadata-representation policy of a Resolver.
//
// Each request carries a single Accept value (no q-weights, which not every
// issuer honours); a policy with a preference issues the requests in order.
// A compliant issuer that cannot serve the requested media type answers 406.
type MetadataType string

const (
	// MetadataTypeAny sends one request accepting both media types
	// (Accept: application/jwt, application/json) and takes whichever the
	// issuer serves. No retry.
	//
	// This is the mode for issuers that answer a 4xx other than 406 to an
	// Accept header they cannot satisfy (for example 400 or 415 for
	// Accept: application/jwt): the prefer-* modes retry only after a 406, so
	// such an issuer must be configured with any.
	MetadataTypeAny MetadataType = "any"
	// MetadataTypePreferSigned requests application/jwt first and, if the
	// issuer answers 406 Not Acceptable (how a compliant issuer says it cannot
	// serve the requested media type), retries once with application/json.
	//
	// The retry is triggered by 406 alone; use MetadataTypeAny for issuers that
	// reject Accept: application/jwt with another 4xx. Every other status (400, 401, 403,
	// 404, 415, 429, 5xx, redirects) is terminal: an issuer that rejects an
	// Accept header with some other 4xx is not negotiating, and retrying would
	// mask real errors. A 200 of the other form is accepted as is.
	//
	// A signed response that is present but fails verification (bad signature, wrong typ/sub/iat,
	// untrusted signer, malformed JWS) is a hard error and is never answered
	// by falling back to the unsigned document: that would let anyone able to
	// corrupt the signed form downgrade the wallet to unauthenticated data.
	// A 200 carrying unsigned JSON (the issuer ignoring Accept) is accepted.
	MetadataTypePreferSigned MetadataType = "prefer-signed"
	// MetadataTypeRequireSigned requests only application/jwt and accepts only
	// signed metadata (an application/jwt body, or JSON whose signed_metadata
	// verifies). Any non-200, and any unsigned 200, is an error; never a
	// fallback.
	MetadataTypeRequireSigned MetadataType = "require-signed"
	// MetadataTypePreferUnsigned is the mirror of prefer-signed: application/json
	// first, one retry with application/jwt after a 406 only. A
	// signed response that fails verification is a hard error.
	MetadataTypePreferUnsigned MetadataType = "prefer-unsigned"
	// MetadataTypeRequireUnsigned requests only application/json and rejects an
	// application/jwt response. Any non-200 is an error; never a fallback.
	// A legacy signed_metadata field inside the JSON, if present, is still
	// verified and a failure is an error.
	MetadataTypeRequireUnsigned MetadataType = "require-unsigned"
)

// MetadataTypes lists every valid MetadataType value.
var MetadataTypes = []MetadataType{
	MetadataTypeAny, MetadataTypePreferSigned, MetadataTypeRequireSigned,
	MetadataTypePreferUnsigned, MetadataTypeRequireUnsigned,
}

// ParseMetadataType maps s (case-sensitive) to a MetadataType; the empty string
// is the default, MetadataTypePreferSigned. Unknown values are an error.
func ParseMetadataType(s string) (MetadataType, error) {
	if s == "" {
		return MetadataTypePreferSigned, nil
	}
	for _, t := range MetadataTypes {
		if string(t) == s {
			return t, nil
		}
	}
	names := make([]string, len(MetadataTypes))
	for i, t := range MetadataTypes {
		names[i] = string(t)
	}
	return "", fmt.Errorf("invalid metadata type %q: must be one of %s", s, strings.Join(names, ", "))
}

// accepts returns the Accept value of each request stage, in order.
func (t MetadataType) accepts() []string {
	const jwt, js = "application/jwt", "application/json"
	switch t {
	case MetadataTypeAny:
		return []string{jwt + ", " + js}
	case MetadataTypeRequireSigned:
		return []string{jwt}
	case MetadataTypePreferUnsigned:
		return []string{js, jwt}
	case MetadataTypeRequireUnsigned:
		return []string{js}
	default: // prefer-signed
		return []string{jwt, js}
	}
}

type cachedEntry struct {
	parsed            map[string]interface{}
	fetchedAt         time.Time
	validated         bool
	signed            bool
	signerKeyMaterial *SignerKeyMaterial
}

// maxResponseBodyBytes is the maximum HTTP response body size (10 MB).
const maxResponseBodyBytes = httplimit.MaxResponseBodyBytes

// readLimitedBody reads up to maxResponseBodyBytes from r.
func readLimitedBody(r io.Reader) ([]byte, error) {
	limited := io.LimitReader(r, int64(maxResponseBodyBytes)+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBodyBytes {
		return nil, fmt.Errorf("response body exceeds maximum size of %d bytes", maxResponseBodyBytes)
	}
	return data, nil
}

// maxCacheEntries is the maximum number of issuers held in the cache.
const maxCacheEntries = 1024

// Resolver fetches and caches OpenID4VCI issuer metadata.
// Safe for concurrent use. Concurrent requests for the same issuer
// are coalesced via singleflight to avoid duplicate outgoing HTTP requests.
type Resolver struct {
	cfg        Config
	httpClient *http.Client

	mu    sync.RWMutex
	cache map[string]*cachedEntry
	group singleflight.Group
}

// ErrHTTPClientRequired is returned by New when Config.HTTPClient is nil.
var ErrHTTPClientRequired = errors.New("issuermetadata: Config.HTTPClient is required (build one with config.HTTPClientConfig.NewHTTPClient)")

// New creates a Resolver with the given configuration.
// Sensible defaults are applied for zero-value fields, except HTTPClient, which
// is required.
func New(cfg Config) (*Resolver, error) {
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.MetadataType == "" && cfg.PreferSigned != nil {
		// Deprecated flag; see Config.PreferSigned for the precedence rule.
		if *cfg.PreferSigned {
			cfg.MetadataType = MetadataTypePreferSigned
		} else {
			cfg.MetadataType = MetadataTypePreferUnsigned
		}
	}
	mt, err := ParseMetadataType(string(cfg.MetadataType))
	if err != nil {
		return nil, err
	}
	cfg.MetadataType = mt

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		return nil, ErrHTTPClientRequired
	}

	return &Resolver{
		cfg:        cfg,
		httpClient: httpClient,
		cache:      make(map[string]*cachedEntry),
	}, nil
}

// SignerKeyMaterial carries the cryptographic key material extracted from a
// signed metadata JWT (application/jwt response or signed_metadata field).
// Callers such as the AuthZEN proxy can use this to build key-based trust
// evaluation requests without re-parsing the JWT.
type SignerKeyMaterial struct {
	Type string      // "x5c" or "jwk"
	X5C  []string    // base64-encoded DER certificates when Type=="x5c"
	JWK  interface{} // JWK map when Type=="jwk"
}

// ResolveResult contains the resolved metadata and cache-hit information.
type ResolveResult struct {
	Metadata          map[string]interface{}
	Cached            bool
	Validated         bool
	Signed            bool               // true when response was application/jwt or contained signed_metadata
	SignerKeyMaterial *SignerKeyMaterial // non-nil for application/jwt responses with x5c header
}

// Resolve returns the authoritative issuer metadata for the given issuer URL,
// using a TTL-cached result when available.
//
// The issuerURL must use HTTPS (unless AllowHTTP is set in Config).
// The identifier is used exactly as given (no normalisation) for the identity
// check and the cache key.
// The endpoints queried are formed per OpenID4VCI 1.0 section 12.2.2 (literal
// path insertion) and, on HTTP 404 only, the 1.1 draft form with a terminating
// slash removed; see oidc.CredentialIssuerMetadataURLs. RFC 8615 defines only
// the /.well-known/ namespace.
//
// When the fetched document contains a signed_metadata field, its JWT
// signature is verified against the issuer's JWKS (inline jwks or jwks_uri).
// On success the JWT payload claims are returned as the authoritative metadata
// and signed_metadata is preserved as a raw string. If verification fails an
// error is returned so the caller never receives unverified metadata claims.
func (r *Resolver) Resolve(ctx context.Context, issuerURL string) (map[string]interface{}, error) {
	result, err := r.ResolveWithInfo(ctx, issuerURL)
	if err != nil {
		return nil, err
	}
	return result.Metadata, nil
}

// fetchResult is the internal result of a fetch operation.
type fetchResult struct {
	metadata          map[string]interface{}
	validated         bool
	signed            bool
	signerKeyMaterial *SignerKeyMaterial
}

// ResolveWithInfo is like Resolve but additionally reports whether the result
// was served from cache and whether the metadata was validated (signed by a
// trusted issuer).
func (r *Resolver) ResolveWithInfo(ctx context.Context, issuerURL string) (*ResolveResult, error) {

	if err := r.validateURL(issuerURL); err != nil {
		return nil, err
	}

	// issuerURL is used exactly as received, including as the cache and
	// singleflight key: "https://i.example" and "https://i.example/" are
	// different identifiers (OpenID4VCI 1.0 section 12.2.4, simple string
	// comparison, no normalisation), so they never share an entry.

	if entry := r.getCachedEntry(issuerURL); entry != nil {
		return &ResolveResult{Metadata: deepCopyMap(entry.parsed), Cached: true, Validated: entry.validated, Signed: entry.signed, SignerKeyMaterial: entry.signerKeyMaterial}, nil
	}

	// Use singleflight to coalesce concurrent requests for the same issuer.
	// This prevents duplicate outgoing HTTP requests when multiple goroutines
	// resolve the same issuer before the cache is populated.
	// We detach from the caller's context to avoid cancelling the shared fetch
	// when a single caller disconnects (a well-known singleflight pitfall).
	val, err, _ := r.group.Do(issuerURL, func() (interface{}, error) {
		// Re-check cache inside singleflight — another caller may have populated it.
		if entry := r.getCachedEntry(issuerURL); entry != nil {
			return &ResolveResult{Metadata: deepCopyMap(entry.parsed), Cached: true, Validated: entry.validated, Signed: entry.signed, SignerKeyMaterial: entry.signerKeyMaterial}, nil
		}

		// Candidate metadata URLs, derived from the identifier as received
		// (see oidc.CredentialIssuerMetadataURLs): the OpenID4VCI 1.0 literal
		// form first, then the 1.1 draft form (terminating slash removed).
		// The second is tried ONLY when the first answers HTTP 404; 5xx,
		// timeouts, network errors and every other status are returned as they
		// are, so a failing issuer is not hit twice and real failures are not
		// masked. Both use the same guarded client and the same size, timeout
		// and content-type rules. Whichever URL serves the document, its
		// credential_issuer / sub is compared exactly with issuerURL; a
		// mismatch is never retried against the other form.
		candidates, _ := oidc.CredentialIssuerMetadataURLs(issuerURL) // already validated above
		fetchCtx, fetchCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer fetchCancel()
		var result *fetchResult
		var err error
		for i, metadataURL := range candidates {
			result, err = r.fetch(fetchCtx, issuerURL, metadataURL)
			var se *statusError
			if err != nil && errors.As(err, &se) && se.status == http.StatusNotFound && i < len(candidates)-1 {
				continue
			}
			break
		}
		if err != nil {
			return nil, err
		}

		r.setCache(issuerURL, result)
		return &ResolveResult{Metadata: deepCopyMap(result.metadata), Cached: false, Validated: result.validated, Signed: result.signed, SignerKeyMaterial: result.signerKeyMaterial}, nil
	})
	if err != nil {
		return nil, err
	}
	result, ok := val.(*ResolveResult)
	if !ok {
		return nil, fmt.Errorf("issuer metadata resolver: unexpected singleflight result type %T", val)
	}
	return result, nil
}

func (r *Resolver) validateURL(issuerURL string) error {
	u, err := url.Parse(issuerURL)
	if err != nil {
		return fmt.Errorf("malformed issuer URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("issuer URL must have scheme and host")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("issuer URL must use HTTP or HTTPS scheme")
	}
	if !r.cfg.AllowHTTP && u.Scheme != "https" {
		return fmt.Errorf("issuer URL must use HTTPS")
	}
	return nil
}

func (r *Resolver) fetch(ctx context.Context, issuerURL, metadataURL string) (*fetchResult, error) {
	// Content negotiation per OpenID4VCI §12.2.2, driven by the configured
	// MetadataType: one Accept value per request, in preference order. Only an
	// HTTP status moves on to the next stage; an error while processing a 200
	// (including a failed signature verification) is returned as is.
	accepts := r.cfg.MetadataType.accepts()
	var lastStatus int
	for i, accept := range accepts {
		result, status, err := r.fetchOnce(ctx, issuerURL, metadataURL, accept)
		if err != nil {
			return nil, err
		}
		if status == http.StatusOK {
			if r.cfg.MetadataType == MetadataTypeRequireSigned && !result.signed {
				return nil, errors.New("metadata type require-signed: issuer returned unsigned metadata")
			}
			return result, nil
		}
		lastStatus = status
		// 406 is how a compliant issuer says it lacks the requested form.
		// Every other status (other 4xx, 429, 3xx, 5xx) is terminal.
		retryable := status == http.StatusNotAcceptable
		if !retryable || i == len(accepts)-1 {
			break
		}
	}
	return nil, &statusError{status: lastStatus}
}

// statusError reports a non-200 metadata response. The resolver falls back to
// the next candidate URL only for 404.
type statusError struct{ status int }

func (e *statusError) Error() string { return fmt.Sprintf("issuer returned HTTP %d", e.status) }

// fetchOnce performs a single metadata GET with the given Accept header. It
// returns the parsed result only on HTTP 200; on any other status it returns
// the status code (and a nil result) so the caller can decide whether to retry
// with a different Accept.
func (r *Resolver) fetchOnce(ctx context.Context, issuerURL, metadataURL, accept string) (*fetchResult, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", accept)

	// The issuerURL is validated by validateURL() (HTTPS required) before
	// fetch() is called, and r.httpClient enforces SSRF protection via its
	// DialContext (blocking private/loopback IPs). Fetching arbitrary public
	// HTTPS endpoints is inherent to OpenID4VCI issuer metadata discovery —
	// the issuer URL comes from a user-presented credential and can be any
	// public HTTPS endpoint; there is no known-good allowlist.
	resp, err := r.httpClient.Do(req) // codeql[go/request-forgery]
	if err != nil {
		return nil, 0, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}

	// Determine format from Content-Type header.
	contentType := resp.Header.Get("Content-Type")
	mediaType, _, parseErr := mime.ParseMediaType(contentType)
	if contentType != "" && parseErr != nil {
		return nil, resp.StatusCode, fmt.Errorf("malformed Content-Type %q: %w", contentType, parseErr)
	}

	switch mediaType {
	case "application/jwt":
		if r.cfg.MetadataType == MetadataTypeRequireUnsigned {
			return nil, resp.StatusCode, errors.New("metadata type require-unsigned: issuer returned application/jwt")
		}
		// Entire response body is a JWS per OpenID4VCI §12.2.3
		res, err := r.handleJWTResponse(ctx, issuerURL, strings.TrimSpace(string(body)))
		return res, resp.StatusCode, err

	case "application/json", "":
		// Standard JSON response, possibly with legacy signed_metadata field
		res, err := r.handleJSONResponse(ctx, issuerURL, body)
		return res, resp.StatusCode, err

	default:
		return nil, resp.StatusCode, fmt.Errorf("unsupported Content-Type: %s", contentType)
	}
}

// handleJWTResponse processes an application/jwt response (entire body is a JWS).
// Per OpenID4VCI §12.2.3:
//   - JOSE header: typ=openidvci-issuer-metadata+jwt, alg must be asymmetric
//   - Payload: sub must match issuer URL, iat required
//   - Key resolved from JOSE header (currently only x5c is supported; kid and
//     trust_chain resolution are not yet implemented)
func (r *Resolver) handleJWTResponse(ctx context.Context, issuerURL, jwtString string) (*fetchResult, error) {
	jws, err := parseSignedJWT(jwtString, r.algorithms())
	if err != nil {
		return nil, fmt.Errorf("parsing JWT response: %w", err)
	}

	// Validate typ header per §12.2.3
	if jws.typ != "openidvci-issuer-metadata+jwt" {
		return nil, fmt.Errorf("JWT typ header must be 'openidvci-issuer-metadata+jwt', got %q", jws.typ)
	}

	// Resolve signing key from JOSE header and verify signature
	claims, err := r.verifyJWSFromHeader(ctx, issuerURL, jws)
	if err != nil {
		return nil, err
	}

	// Validate required payload claims per §12.2.3
	if err := validateJWTClaims(claims, issuerURL); err != nil {
		return nil, err
	}

	// Extract signer key material so callers (e.g. AuthZEN proxy) can build
	// key-based trust evaluation requests. For application/jwt responses the
	// JWT payload claims don't contain signed_metadata/jwks fields, so the
	// signer key is only available here.
	var km *SignerKeyMaterial
	if certs, certsErr := r.extractX5CCerts(jws); certsErr == nil && len(certs) > 0 {
		x5c := make([]string, len(certs))
		for i, c := range certs {
			x5c[i] = base64.StdEncoding.EncodeToString(c.Raw)
		}
		km = &SignerKeyMaterial{Type: "x5c", X5C: x5c}
	}

	// Validated is true only when a TrustEvaluator is configured and approved
	// the signer. Without a TrustEvaluator, the signature is verified but no
	// trust decision is made.
	return &fetchResult{metadata: claims, validated: r.cfg.TrustEvaluator != nil, signed: true, signerKeyMaterial: km}, nil
}

// handleJSONResponse processes an application/json response.
// If signed_metadata is present, validates its JWT and returns the JWT payload.
func (r *Resolver) handleJSONResponse(ctx context.Context, issuerURL string, body []byte) (*fetchResult, error) {
	if !json.Valid(body) {
		return nil, fmt.Errorf("response is not valid JSON")
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}

	// If signed_metadata is present, validate its JWT signature and use the
	// JWT payload claims as the authoritative metadata.
	if smVal, ok := raw["signed_metadata"]; ok {
		if smStr, ok := smVal.(string); ok && smStr != "" {
			claims, err := r.validateSignedMetadata(ctx, issuerURL, raw, smStr)
			if err != nil {
				return nil, err
			}
			// The verified claims must bind to the identifier exactly, whichever
			// candidate URL served the document (sub and/or credential_issuer;
			// at least one must be present, any present one must match).
			if err := validateSignedMetadataIdentity(claims, issuerURL); err != nil {
				return nil, err
			}
			// Validated only when a TrustEvaluator is configured and approved.
			return &fetchResult{metadata: claims, validated: r.cfg.TrustEvaluator != nil, signed: true}, nil
		}
	}

	// Bind the plain-JSON metadata document to the URL it was requested from.
	// Per OpenID4VCI 1.0 section 12.2.4 (the same rule is in the 1.1 draft's
	// Credential Issuer Metadata section), credential_issuer MUST be identical
	// to the Credential Issuer Identifier that was used to fetch this metadata. Without this
	// check a metadata document served from (or injected at) an unrelated
	// path/host could impersonate a different issuer identifier.
	if err := validateCredentialIssuerClaim(raw, issuerURL); err != nil {
		return nil, err
	}

	return &fetchResult{metadata: raw, validated: false, signed: false}, nil
}

// validateCredentialIssuerClaim checks that the metadata's credential_issuer
// claim matches the issuer URL the document was requested/offered for. This
// mirrors the 'sub' claim check performed for signed (application/jwt)
// metadata responses in validateJWTClaims.
func validateCredentialIssuerClaim(claims map[string]interface{}, issuerURL string) error {
	credentialIssuer, _ := claims["credential_issuer"].(string)
	if credentialIssuer == "" {
		return fmt.Errorf("metadata missing required 'credential_issuer' claim")
	}
	if credentialIssuer != issuerURL {
		return fmt.Errorf("metadata 'credential_issuer' claim %q does not match issuer URL %q", credentialIssuer, issuerURL)
	}
	return nil
}

// validateSignedMetadataIdentity checks the identity claims of the verified
// signed_metadata payload against the identifier exactly (no normalisation).
func validateSignedMetadataIdentity(claims map[string]interface{}, issuerURL string) error {
	subV, hasSub := claims["sub"]
	ciV, hasCI := claims["credential_issuer"]
	if !hasSub && !hasCI {
		return fmt.Errorf("signed_metadata payload has neither 'sub' nor 'credential_issuer' to bind it to the issuer")
	}
	// Presence, not type: a non-string value is a mismatch, never a skip.
	if hasSub {
		if sub, _ := subV.(string); sub != issuerURL {
			return fmt.Errorf("signed_metadata 'sub' claim %v does not match issuer URL %q", subV, issuerURL)
		}
	}
	if hasCI {
		if ci, _ := ciV.(string); ci != issuerURL {
			return fmt.Errorf("signed_metadata 'credential_issuer' claim %v does not match issuer URL %q", ciV, issuerURL)
		}
	}
	return nil
}

// validateSignedMetadata verifies the signed_metadata JWT against the issuer's
// JWKS and returns the JWT payload claims as the authoritative metadata.
// The signed_metadata string is preserved in the returned map.
//
// Key resolution order:
//  1. Inline jwks or jwks_uri from the metadata body
//  2. x5c certificate chain from the JWT header (only when metadata has
//     no jwks or jwks_uri at all; transient fetch errors are not bypassed)
//
// When using JWKS, if the JWT header contains a kid, keys matching that kid
// are tried first. If none match the kid or no kid is present, all JWKS keys
// are tried in order.
func (r *Resolver) validateSignedMetadata(ctx context.Context, issuerURL string, raw map[string]interface{}, signedMetadata string) (map[string]interface{}, error) {
	jws, err := parseSignedJWT(signedMetadata, r.algorithms())
	if err != nil {
		return nil, fmt.Errorf("parsing signed_metadata JWT: %w", err)
	}

	jwks, jwksErr := r.resolveJWKS(ctx, raw)
	if jwksErr != nil {
		// Only fall back to header key when metadata truly has no JWKS.
		// Transient fetch/parse errors from jwks_uri must not be silently bypassed.
		if !errors.Is(jwksErr, errNoJWKS) {
			return nil, fmt.Errorf("resolving JWKS for signed_metadata verification: %w", jwksErr)
		}
		// No JWKS in metadata body — fall back to x5c from JWT header.
		claims, headerErr := r.verifyJWSFromHeader(ctx, issuerURL, jws)
		if headerErr != nil {
			return nil, fmt.Errorf("signed_metadata verification failed: no JWKS in metadata and header key extraction failed: %w", headerErr)
		}
		claims["signed_metadata"] = signedMetadata
		return claims, nil
	}

	// Determine the candidate keys to try for verification.
	candidates := jwks
	if jws.kid != "" {
		var matching []map[string]interface{}
		for _, k := range jwks {
			if kid, _ := k["kid"].(string); kid == jws.kid {
				matching = append(matching, k)
			}
		}
		if len(matching) > 0 {
			candidates = matching
		}
	}

	// Each entry stands alone: one that is not a public key this package
	// reads is passed over.
	var verifiedKey map[string]interface{}
	for _, candidate := range candidates {
		pubKey, publicJWK, keyErr := publishedPublicKey(candidate)
		if keyErr != nil {
			continue
		}
		if r.verify(jws, pubKey) == nil {
			verifiedKey = publicJWK
			break
		}
	}
	if verifiedKey == nil {
		return nil, fmt.Errorf("signed_metadata signature verification failed against all JWKS keys")
	}
	payload := jws.payload

	// Trust evaluation: submit the verified signing key to the trust engine.
	if err := r.evaluateSignerTrust(ctx, issuerURL, jws, verifiedKey); err != nil {
		return nil, fmt.Errorf("signer trust evaluation failed: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parsing JWT payload claims: %w", err)
	}

	claims["signed_metadata"] = signedMetadata
	return claims, nil
}

// algorithms is the list of signature algorithms accepted on signed metadata.
func (r *Resolver) algorithms() sigalg.Set {
	if r.cfg.Algorithms != nil {
		return *r.cfg.Algorithms
	}
	return sigalg.DefaultSet()
}

// verify checks the signature of jws with key. The key decides the
// algorithm: the header's alg must name the key's own algorithm, and that
// algorithm must be on Config.Algorithms. RSA keys are outside the list, as
// in pkg/trust, and verify under the RSA algorithms only.
func (r *Resolver) verify(jws *signedJWT, key crypto.PublicKey) error {
	if _, isRSA := key.(*rsa.PublicKey); isRSA {
		if !slices.Contains(rsaAlgorithms, jws.alg) {
			return fmt.Errorf("signature algorithm %q does not match an RSA key", jws.alg)
		}
		return jwt.GetSigningMethod(jws.alg).Verify(jws.signingInput, jws.signature, key)
	}
	if err := r.algorithms().Verify(jws.alg, key, []byte(jws.signingInput), jws.signature); err != nil {
		return fmt.Errorf("signature algorithm: %w", err)
	}
	return nil
}

// publishedPublicKey reads one JWK Set entry: its public key, and the public
// JWK submitted for trust evaluation when the key verifies. An RSA key is
// read and written by go-jose, every other key type by pkg/jwk, so the JWK
// carries the key in its canonical encoding whatever the entry's own was. An
// "x5c" member is kept only when its leaf certificate carries the same key
// (RFC 7517 section 4.7); an entry where it does not is refused, so a chain
// never vouches for a key that is not its leaf's.
func publishedPublicKey(entry map[string]interface{}) (crypto.PublicKey, map[string]interface{}, error) {
	if kty, _ := entry["kty"].(string); kty == "RSA" {
		return publishedRSAKey(entry)
	}
	pub, err := jwk.ParsePublishedPublicKey(entry)
	if err != nil {
		return nil, nil, err
	}
	if err := x5cLeafMatches(entry["x5c"], pub); err != nil {
		return nil, nil, err
	}
	canonical, err := jwk.FromPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	out := make(map[string]interface{}, len(entry))
	for k, v := range entry {
		if !slices.Contains(privateJWKMembers, k) {
			out[k] = v
		}
	}
	for k, v := range canonical {
		out[k] = v
	}
	return pub, out, nil
}

// publishedRSAKey is publishedPublicKey for an RSA entry. go-jose checks the
// x5c leaf against the key.
func publishedRSAKey(entry map[string]interface{}) (crypto.PublicKey, map[string]interface{}, error) {
	b, err := json.Marshal(entry)
	if err != nil {
		return nil, nil, err
	}
	var key jose.JSONWebKey
	if err := json.Unmarshal(b, &key); err != nil {
		return nil, nil, err
	}
	public := key.Public()
	pub, ok := public.Key.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("not an RSA public key")
	}
	if b, err = json.Marshal(public); err != nil {
		return nil, nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, nil, err
	}
	return pub, out, nil
}

// x5cLeafMatches checks a JWK's "x5c" member, when it has one: a list of
// certificates whose first carries the key pub.
func x5cLeafMatches(x5c interface{}, pub crypto.PublicKey) error {
	if x5c == nil {
		return nil
	}
	chain, ok := x5c.([]interface{})
	if !ok || len(chain) == 0 {
		return errors.New("x5c is not a list of certificates")
	}
	b64, ok := chain[0].(string)
	if !ok {
		return errors.New("x5c is not a list of certificates")
	}
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("decoding x5c leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parsing x5c leaf: %w", err)
	}
	leafKey, err := sigalg.CertificatePublicKey(leaf)
	if err != nil {
		return fmt.Errorf("x5c leaf: %w", err)
	}
	if eq, ok := leafKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(pub) {
		return errors.New("the x5c leaf certificate carries another key")
	}
	return nil
}

// privateJWKMembers are the members of a JWK that hold private key material
// (RFC 7518 section 6, and "priv" of an AKP key).
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// verifyJWSFromHeader resolves the signing key from the JWS JOSE header
// (x5c or embedded key) and verifies the signature.
// Returns the verified payload claims.
func (r *Resolver) verifyJWSFromHeader(ctx context.Context, issuerURL string, jws *signedJWT) (map[string]interface{}, error) {
	// Try x5c header: extract certs from the raw JWS header.
	certs, x5cErr := r.extractX5CCerts(jws)
	if x5cErr == nil && len(certs) > 0 {
		leafKey, err := sigalg.CertificatePublicKey(certs[0])
		if err != nil {
			return nil, fmt.Errorf("x5c leaf: %w", err)
		}
		if err := r.verify(jws, leafKey); err != nil {
			return nil, fmt.Errorf("JWT signature verification failed with x5c leaf: %w", err)
		}
		payload := jws.payload

		// Submit the certificate chain for trust evaluation.
		if err := r.evaluateX5CTrust(ctx, issuerURL, certs); err != nil {
			return nil, fmt.Errorf("x5c signer trust evaluation failed: %w", err)
		}

		var claims map[string]interface{}
		if err := json.Unmarshal(payload, &claims); err != nil {
			return nil, fmt.Errorf("parsing JWT payload claims: %w", err)
		}
		return claims, nil
	}

	// If x5c was present but malformed, surface the real error.
	if x5cErr != nil && !errors.Is(x5cErr, errNoX5C) {
		return nil, fmt.Errorf("parsing x5c certificate chain: %w", x5cErr)
	}

	// Try kid — look up from issuer's JWKS (fetch metadata as JSON to get JWKS)
	if jws.kid != "" {
		return nil, fmt.Errorf("kid header present but no x5c: key resolution via kid requires JWKS endpoint (not yet supported)")
	}

	return nil, fmt.Errorf("no x5c or kid in JOSE header; cannot resolve signing key")
}

// extractX5CCerts parses the x5c certificate chain of the protected header.
// It returns errNoX5C when the header has none.
func (r *Resolver) extractX5CCerts(jws *signedJWT) ([]*x509.Certificate, error) {
	if len(jws.x5c) == 0 {
		return nil, errNoX5C
	}

	certs := make([]*x509.Certificate, len(jws.x5c))
	for i, b64 := range jws.x5c {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decoding x5c[%d]: %w", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing x5c[%d] certificate: %w", i, err)
		}
		certs[i] = cert
	}
	return certs, nil
}

// validateJWTClaims validates required JWT payload claims per OpenID4VCI §12.2.3.
func validateJWTClaims(claims map[string]interface{}, issuerURL string) error {
	// sub MUST match the Credential Issuer Identifier
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return fmt.Errorf("JWT payload missing required 'sub' claim")
	}
	if sub != issuerURL {
		return fmt.Errorf("JWT 'sub' claim %q does not match issuer URL %q", sub, issuerURL)
	}
	// The payload carries the metadata itself: when credential_issuer is
	// present (any type) it must be the identifier too, since callers use it
	// as the proof audience.
	if v, present := claims["credential_issuer"]; present {
		if ci, _ := v.(string); ci != issuerURL {
			return fmt.Errorf("JWT 'credential_issuer' claim %v does not match issuer URL %q", v, issuerURL)
		}
	}

	// iat MUST be present
	if _, ok := claims["iat"]; !ok {
		return fmt.Errorf("JWT payload missing required 'iat' claim")
	}

	return nil
}

// evaluateSignerTrust submits the signing key for trust evaluation.
// If no TrustEvaluator is configured, this is a no-op (signature-only verification).
func (r *Resolver) evaluateSignerTrust(ctx context.Context, issuerURL string, jws *signedJWT, verifiedKey map[string]interface{}) error {
	if r.cfg.TrustEvaluator == nil {
		return nil
	}

	// If x5c is present in the header, use certificate chain trust evaluation.
	certs, x5cErr := r.extractX5CCerts(jws)
	if x5cErr == nil && len(certs) > 0 {
		return r.evaluateX5CTrust(ctx, issuerURL, certs)
	}
	// Surface malformed x5c errors (but not errNoX5C — absence of x5c is expected).
	if x5cErr != nil && !errors.Is(x5cErr, errNoX5C) {
		return fmt.Errorf("parsing x5c certificate chain: %w", x5cErr)
	}

	// Otherwise evaluate the bare public key as a JWK.
	return r.evaluateJWKTrust(ctx, issuerURL, verifiedKey)
}

// evaluateX5CTrust submits an x5c certificate chain for trust evaluation.
func (r *Resolver) evaluateX5CTrust(ctx context.Context, issuerURL string, certs []*x509.Certificate) error {
	if r.cfg.TrustEvaluator == nil {
		return nil
	}

	// Convert certs to base64 DER strings for the AuthZEN resource.key format.
	key := make([]interface{}, len(certs))
	for i, cert := range certs {
		key[i] = base64.StdEncoding.EncodeToString(cert.Raw)
	}

	req := &authzen.EvaluationRequest{
		Subject: authzen.Subject{
			Type: "key",
			ID:   issuerURL,
		},
		Resource: authzen.Resource{
			Type: "x5c",
			ID:   issuerURL,
			Key:  key,
		},
		Action: &authzen.Action{
			Name: "credential-issuer",
		},
	}

	resp, err := r.cfg.TrustEvaluator.Evaluate(ctx, req)
	if err != nil {
		return fmt.Errorf("trust evaluation error: %w", err)
	}
	if !resp.Decision {
		reason := ""
		if resp.Context != nil && resp.Context.Reason != nil {
			if r, ok := resp.Context.Reason["error"].(string); ok {
				reason = ": " + r
			}
		}
		return fmt.Errorf("signing certificate chain not trusted as credential issuer%s", reason)
	}
	return nil
}

// evaluateJWKTrust submits a bare JWK for trust evaluation.
func (r *Resolver) evaluateJWKTrust(ctx context.Context, issuerURL string, jwkMap map[string]interface{}) error {
	if r.cfg.TrustEvaluator == nil {
		return nil
	}

	// JWK is submitted as a single-element key array.
	req := &authzen.EvaluationRequest{
		Subject: authzen.Subject{
			Type: "key",
			ID:   issuerURL,
		},
		Resource: authzen.Resource{
			Type: "jwk",
			ID:   issuerURL,
			Key:  []interface{}{jwkMap},
		},
		Action: &authzen.Action{
			Name: "credential-issuer",
		},
	}

	resp, err := r.cfg.TrustEvaluator.Evaluate(ctx, req)
	if err != nil {
		return fmt.Errorf("trust evaluation error: %w", err)
	}
	if !resp.Decision {
		return fmt.Errorf("signing key not trusted as credential issuer")
	}
	return nil
}

// errNoJWKS is returned by resolveJWKS when metadata contains neither jwks nor jwks_uri.
var errNoJWKS = errors.New("no JWKS found in metadata (jwks or jwks_uri required)")

// errNoX5C is returned by extractX5CCerts when the JWS protected header does
// not contain an x5c certificate chain.
var errNoX5C = errors.New("no x5c header")

// resolveJWKS returns the entries of the JWK Set for validating the
// signed_metadata JWT. Inline jwks is preferred over jwks_uri.
// Returns errNoJWKS when neither jwks nor jwks_uri is present.
func (r *Resolver) resolveJWKS(ctx context.Context, meta map[string]interface{}) ([]map[string]interface{}, error) {
	// Prefer inline JWKS.
	if set, ok := meta["jwks"].(map[string]interface{}); ok {
		if keys := jwkSetEntries(set["keys"]); len(keys) > 0 {
			return keys, nil
		}
	}

	// Fall back to jwks_uri.
	if uri, ok := meta["jwks_uri"].(string); ok && uri != "" {
		return r.fetchJWKSFromURI(ctx, uri)
	}

	return nil, errNoJWKS
}

// jwkSetEntries returns the JSON objects of a JWK Set's "keys" member. The
// entries are not read here: a key of a type this package does not know
// stays in the list and is passed over at verification, so it does not make
// the other keys of the set unusable.
func jwkSetEntries(keys interface{}) []map[string]interface{} {
	list, _ := keys.([]interface{})
	var out []map[string]interface{}
	for _, k := range list {
		if entry, ok := k.(map[string]interface{}); ok {
			out = append(out, entry)
		}
	}
	return out
}

// fetchJWKSFromURI fetches a JWK Set from the given URI and returns its entries.
func (r *Resolver) fetchJWKSFromURI(ctx context.Context, uri string) ([]map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("creating JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading JWKS response: %w", err)
	}

	var set struct {
		Keys []interface{} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}
	keys := jwkSetEntries(set.Keys)
	if len(keys) == 0 {
		return nil, fmt.Errorf("JWKS contains no keys")
	}
	return keys, nil
}

func (r *Resolver) getCachedEntry(issuerURL string) *cachedEntry {
	if r.cfg.CacheDisabled {
		return nil
	}
	r.mu.RLock()
	entry, ok := r.cache[issuerURL]
	if !ok {
		r.mu.RUnlock()
		return nil
	}
	if time.Since(entry.fetchedAt) > r.cfg.CacheTTL {
		r.mu.RUnlock()
		// Evict expired entry under write lock to prevent unbounded growth.
		r.mu.Lock()
		// Re-check: another goroutine may have refreshed between locks.
		if e, ok := r.cache[issuerURL]; ok && time.Since(e.fetchedAt) > r.cfg.CacheTTL {
			delete(r.cache, issuerURL)
		}
		r.mu.Unlock()
		return nil
	}
	r.mu.RUnlock()
	return entry
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var result map[string]interface{}
	if err := json.Unmarshal(b, &result); err != nil {
		return nil
	}
	return result
}

func (r *Resolver) setCache(issuerURL string, result *fetchResult) {
	if r.cfg.CacheDisabled {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if _, ok := r.cache[issuerURL]; !ok && len(r.cache) >= maxCacheEntries {
		r.evictLocked(now)
	}
	r.cache[issuerURL] = &cachedEntry{
		parsed:            result.metadata,
		fetchedAt:         now,
		validated:         result.validated,
		signed:            result.signed,
		signerKeyMaterial: result.signerKeyMaterial,
	}
}

// evictLocked makes room for one entry: it drops every expired entry and, when
// the cache is still full, the entries closest to expiry. The caller holds r.mu.
func (r *Resolver) evictLocked(now time.Time) {
	for key, entry := range r.cache {
		if now.Sub(entry.fetchedAt) > r.cfg.CacheTTL {
			delete(r.cache, key)
		}
	}
	for len(r.cache) >= maxCacheEntries {
		var oldestKey string
		var oldest time.Time
		for key, entry := range r.cache {
			if oldestKey == "" || entry.fetchedAt.Before(oldest) {
				oldestKey, oldest = key, entry.fetchedAt
			}
		}
		delete(r.cache, oldestKey)
	}
}

// ClearCache removes all cached metadata entries, forcing subsequent
// Resolve calls to re-fetch from the issuer. This is useful in test
// environments where the issuer's metadata changes between flows (e.g.
// the OpenID conformance suite serves different metadata per test module
// at the same URL).
func (r *Resolver) ClearCache() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache = make(map[string]*cachedEntry)
}
