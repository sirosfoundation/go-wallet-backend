// Package metadata provides entity metadata discovery services for OpenID4VC protocols.
// These services fetch and parse metadata from credential issuers and verifiers,
// to be used internally by WebSocket flow handlers.
package metadata

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sirosfoundation/go-wallet-backend/pkg/httplimit"
	"github.com/sirosfoundation/go-wallet-backend/pkg/oidc"
)

// IssuerMetadata represents the credential issuer metadata from
// .well-known/openid-credential-issuer (OpenID4VCI)
type IssuerMetadata struct {
	CredentialIssuer                  string          `json:"credential_issuer"`
	AuthorizationServers              []string        `json:"authorization_servers,omitempty"`
	CredentialEndpoint                string          `json:"credential_endpoint"`
	DeferredCredentialEndpoint        string          `json:"deferred_credential_endpoint,omitempty"`
	NotificationEndpoint              string          `json:"notification_endpoint,omitempty"`
	CredentialResponseEncryption      json.RawMessage `json:"credential_response_encryption,omitempty"`
	BatchCredentialIssuance           json.RawMessage `json:"batch_credential_issuance,omitempty"`
	SignedMetadata                    string          `json:"signed_metadata,omitempty"`
	Display                           json.RawMessage `json:"display,omitempty"`
	CredentialConfigurationsSupported json.RawMessage `json:"credential_configurations_supported,omitempty"`
	// IACA certificates URL for mDOC
	MdocIacasURI string `json:"mdoc_iacas_uri,omitempty"`
}

// IACACertificate represents an IACA certificate from mdoc_iacas_uri
type IACACertificate struct {
	Certificate string `json:"certificate"` // Base64-encoded DER
}

// IACAsResponse represents the response from mdoc_iacas_uri
type IACAsResponse struct {
	Iacas []IACACertificate `json:"iacas"`
}

// IssuerDiscoveryResult contains the result of issuer metadata discovery
type IssuerDiscoveryResult struct {
	Metadata     *IssuerMetadata
	Certificates []string // PEM-encoded certificates from IACA
	Error        error
	Partial      bool // true if some discovery failed (e.g., IACA fetch)
}

// DiscoverIssuer fetches OpenID4VCI issuer metadata and optional IACA certificates.
// This is used internally by WebSocket flow handlers during credential issuance.
// httpClient should be a centralized HTTP client with proxy/TLS settings applied.
// If nil, a default client is used (suitable for testing only - production code
// should pass a configured client).
func DiscoverIssuer(ctx context.Context, issuerURL string, httpClient *http.Client) *IssuerDiscoveryResult {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	result := &IssuerDiscoveryResult{}

	// Fetch issuer metadata from well-known endpoint
	metadata, err := fetchIssuerMetadata(ctx, issuerURL, httpClient)
	if err != nil {
		result.Error = fmt.Errorf("fetching issuer metadata: %w", err)
		return result
	}
	result.Metadata = metadata

	// Fetch IACA certificates if available (mDOC)
	if metadata.MdocIacasURI != "" {
		certs, err := fetchIACACertificates(ctx, metadata.MdocIacasURI, httpClient)
		if err != nil {
			// Partial success - metadata OK but IACA failed
			result.Partial = true
			result.Error = fmt.Errorf("fetching IACA certificates: %w", err)
		} else {
			result.Certificates = certs
		}
	}

	return result
}

// fetchIssuerMetadata fetches OpenID4VCI issuer metadata from well-known endpoint.
// Candidate URLs come from oidc.CredentialIssuerMetadataURLs (1.0 literal form
// first, 1.1 draft form on HTTP 404 only; RFC 8615 defines only the
// /.well-known/ namespace).
func fetchIssuerMetadata(ctx context.Context, issuerURL string, client *http.Client) (*IssuerMetadata, error) {
	candidates, err := oidc.CredentialIssuerMetadataURLs(issuerURL)
	if err != nil {
		return nil, err
	}
	for i, u := range candidates {
		md, status, err := fetchIssuerMetadataFrom(ctx, u, client)
		if status == http.StatusNotFound && i < len(candidates)-1 {
			continue
		}
		if err != nil {
			return nil, err
		}
		// OpenID4VCI 12.2.4: credential_issuer MUST be identical to the
		// identifier (simple string comparison, no normalisation); whichever
		// candidate URL served the document, a mismatch is refused.
		if md.CredentialIssuer != issuerURL {
			return nil, fmt.Errorf("metadata 'credential_issuer' claim %q does not match issuer URL %q", md.CredentialIssuer, issuerURL)
		}
		return md, nil
	}
	return nil, fmt.Errorf("no metadata URL candidates")
}

// maxResponseBodyBytes is the maximum metadata response body size (10 MiB).
const maxResponseBodyBytes = httplimit.MaxResponseBodyBytes

// maxErrorBodyBytes is how much of a non-200 response body is quoted in the error.
const maxErrorBodyBytes = 4 << 10

// decodeJSONBody decodes a JSON response body of at most maxResponseBodyBytes
// into v.
func decodeJSONBody(r io.Reader, v interface{}) error {
	lr := &io.LimitedReader{R: r, N: maxResponseBodyBytes + 1}
	err := json.NewDecoder(lr).Decode(v)
	if err == nil {
		// The decoder stops after the first value; count what follows it too.
		_, err = io.Copy(io.Discard, lr)
	}
	if lr.N <= 0 {
		return fmt.Errorf("response body exceeds maximum size of %d bytes", maxResponseBodyBytes)
	}
	return err
}

func fetchIssuerMetadataFrom(ctx context.Context, wellKnownURL string, client *http.Client) (*IssuerMetadata, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnownURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SIROS-Wallet/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var metadata IssuerMetadata
	if err := decodeJSONBody(resp.Body, &metadata); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decoding response: %w", err)
	}

	return &metadata, resp.StatusCode, nil
}

// fetchIACACertificates fetches IACA certificates from mdoc_iacas_uri
func fetchIACACertificates(ctx context.Context, iacasURL string, client *http.Client) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iacasURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SIROS-Wallet/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var iacasResp IACAsResponse
	if err := decodeJSONBody(resp.Body, &iacasResp); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	// Convert to PEM format
	var pemCerts []string
	for _, iaca := range iacasResp.Iacas {
		pem := fmt.Sprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----", iaca.Certificate)
		pemCerts = append(pemCerts, pem)
	}

	return pemCerts, nil
}
