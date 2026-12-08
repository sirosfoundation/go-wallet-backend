package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/tokengate"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/httplimit"
)

// ProxyService handles HTTP proxy requests for the wallet
type ProxyService struct {
	client *http.Client
	cfg    *config.Config
	logger *zap.Logger
	// users is read for the SID-AUTH-06 cut-off before the outbound request; nil disables the recheck.
	users tokengate.UserLookup
}

// SetUsers wires the user store used to recheck the request's token cut-off.
func (s *ProxyService) SetUsers(users tokengate.UserLookup) { s.users = users }

// ProxyRequest represents an incoming proxy request
type ProxyRequest struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Data    interface{}       `json:"data,omitempty"`
}

// ProxyResponse represents the response from a proxied request
type ProxyResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Data    interface{}       `json:"data,omitempty"`
}

// NewProxyService creates a new ProxyService
func NewProxyService(cfg *config.Config, logger *zap.Logger) *ProxyService {
	// Use configured timeout, falling back to a reasonable default
	timeout := time.Duration(cfg.HTTPClient.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client := cfg.HTTPClient.NewHTTPClient(timeout)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Don't follow redirects - return them to the client
		return http.ErrUseLastResponse
	}
	return &ProxyService{
		client: client,
		cfg:    cfg,
		logger: logger.Named("proxy-service"),
	}
}

// maxProxyResponseBytes is the maximum upstream response body size (10 MiB).
const maxProxyResponseBytes = httplimit.MaxResponseBodyBytes

// binaryExtensionRegex matches common binary file extensions
var binaryExtensionRegex = regexp.MustCompile(`\.(png|jpe?g|gif|webp|bmp|tiff?|ico)(\?.*)?$`)

// IsBinaryRequest checks if the URL points to a binary resource
func IsBinaryRequest(url string) bool {
	return binaryExtensionRegex.MatchString(strings.ToLower(url))
}

// Execute performs the proxy request and returns the response
func (s *ProxyService) Execute(ctx context.Context, req *ProxyRequest) (*ProxyResponse, []byte, error) {
	if req.URL == "" {
		return nil, nil, fmt.Errorf("URL is required")
	}
	// Mutation-boundary gate: the proxy acts on third parties as the wallet,
	// so a cut-off landing after admission must stop the outbound request.
	if err := tokengate.RefuseNow(ctx, s.users); err != nil {
		return nil, nil, err
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}

	s.logger.Debug("Proxying request",
		zap.String("method", method),
	)

	// Build the request body if data is provided
	var bodyReader io.Reader
	if req.Data != nil {
		// Convert data to JSON bytes if it's not already bytes
		switch d := req.Data.(type) {
		case string:
			bodyReader = strings.NewReader(d)
		case []byte:
			bodyReader = bytes.NewReader(d)
		default:
			// For other types, marshal to JSON
			jsonData, err := json.Marshal(d)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to marshal request data: %w", err)
			}
			bodyReader = bytes.NewReader(jsonData)
		}
	}

	// Create the HTTP request
	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, bodyReader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Copy headers but strip fingerprinting headers (privacy)
	fingerprintHeaders := map[string]bool{
		"user-agent":                 true, // Browser/OS fingerprinting
		"accept-language":            true, // Locale fingerprinting
		"accept-encoding":            true, // Compression support fingerprinting
		"sec-ch-ua":                  true, // User-Agent Client Hints
		"sec-ch-ua-mobile":           true,
		"sec-ch-ua-platform":         true,
		"sec-ch-ua-arch":             true,
		"sec-ch-ua-bitness":          true,
		"sec-ch-ua-full-version":     true,
		"sec-ch-ua-platform-version": true,
		"x-forwarded-for":            true, // IP forwarding
		"x-real-ip":                  true,
		"forwarded":                  true,
	}
	for key, value := range req.Headers {
		if !fingerprintHeaders[strings.ToLower(key)] {
			httpReq.Header.Set(key, value)
		}
	}
	// Set a generic user-agent to avoid fingerprinting
	httpReq.Header.Set("User-Agent", "SIROS-Wallet/1.0")

	// Final recheck just before dispatch: a cut-off landing during marshaling
	// must still stop a request that acts on a third party as the wallet.
	if err := tokengate.RefuseNow(ctx, s.users); err != nil {
		return nil, nil, err
	}

	// Execute the request
	resp, err := s.client.Do(httpReq)
	if err != nil {
		s.logger.Error("Proxy request failed", zap.Error(err))
		return &ProxyResponse{
			Status: 504,
			Headers: map[string]string{
				"X-Proxy-Error": err.Error(),
			},
		}, nil, nil
	}
	defer func() { _ = resp.Body.Close() }()

	// Read the response body, one byte past the limit to detect an oversized one
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyResponseBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read response body: %w", err)
	}
	if len(body) > maxProxyResponseBytes {
		s.logger.Warn("Proxy response exceeds size limit", zap.Int("limit", maxProxyResponseBytes))
		return &ProxyResponse{
			Status: 502,
			Headers: map[string]string{
				"X-Proxy-Error": fmt.Sprintf("upstream response exceeds maximum size of %d bytes", maxProxyResponseBytes),
			},
		}, nil, nil
	}

	// Convert response headers to map
	headers := make(map[string]string)
	for key, values := range resp.Header {
		if len(values) > 0 {
			headers[key] = values[0]
		}
	}

	isBinary := IsBinaryRequest(req.URL)

	response := &ProxyResponse{
		Status:  resp.StatusCode,
		Headers: headers,
	}

	// For binary responses, return raw bytes
	if isBinary {
		return response, body, nil
	}

	// For text/JSON responses, try to parse as JSON
	if len(body) > 0 {
		var jsonData interface{}
		if err := json.Unmarshal(body, &jsonData); err != nil {
			// Not JSON, return as string
			response.Data = string(body)
		} else {
			response.Data = jsonData
		}
	}

	return response, nil, nil
}
