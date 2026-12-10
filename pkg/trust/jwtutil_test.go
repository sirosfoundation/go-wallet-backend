package trust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/cloudflare/circl/sign/ed448"
	jwkutil "github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

func TestExtractKeyMaterialFromJWT(t *testing.T) {
	tests := []struct {
		name     string
		jwtStr   string
		wantType string
		wantNil  bool
	}{
		{
			name:    "invalid JWT format - no parts",
			jwtStr:  "notajwt",
			wantNil: true,
		},
		{
			name:    "invalid JWT format - only one part",
			jwtStr:  "header",
			wantNil: true,
		},
		{
			name:    "invalid header base64",
			jwtStr:  "!!!invalid!!!.payload.signature",
			wantNil: true,
		},
		{
			name:    "invalid header JSON",
			jwtStr:  base64.RawURLEncoding.EncodeToString([]byte("not json")) + ".payload.signature",
			wantNil: true,
		},
		{
			name:    "no key material in header",
			jwtStr:  base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`)) + ".payload.signature",
			wantNil: true,
		},
		{
			name:     "with x5c header",
			jwtStr:   base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","x5c":["MIIBIjANBg"]}`)) + ".payload.signature",
			wantType: "x5c",
		},
		{
			name:     "with jwk header",
			jwtStr:   base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"test","y":"test"}}`)) + ".payload.signature",
			wantType: "jwk",
		},
		{
			name:     "x5c takes precedence over jwk",
			jwtStr:   base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","x5c":["cert"],"jwk":{"kty":"EC"}}`)) + ".payload.signature",
			wantType: "x5c",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ExtractKeyMaterialFromJWT(tt.jwtStr)
			if tt.wantNil {
				if result != nil {
					t.Errorf("ExtractKeyMaterialFromJWT() = %v, want nil", result)
				}
				return
			}
			if result == nil {
				t.Fatal("ExtractKeyMaterialFromJWT() = nil, want non-nil")
			}
			if result.Type != tt.wantType {
				t.Errorf("ExtractKeyMaterialFromJWT().Type = %q, want %q", result.Type, tt.wantType)
			}
		})
	}
}

func TestVerifyJWTWithEmbeddedKey(t *testing.T) {
	// Generate a test key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	// Create a valid JWT with embedded JWK
	jwk := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.X.Bytes()),
		"y":   base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.Y.Bytes()),
	}

	t.Run("invalid JWT format", func(t *testing.T) {
		_, err := VerifyJWTWithEmbeddedKey("not.a.valid.jwt")
		if err == nil {
			t.Error("Expected error for invalid JWT format")
		}
	})

	t.Run("missing key material", func(t *testing.T) {
		// Create a JWT without embedded key
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		tokenStr, _ := token.SignedString(privateKey)
		_, err := VerifyJWTWithEmbeddedKey(tokenStr)
		if err == nil {
			t.Error("Expected error for JWT without embedded key")
		}
	})

	t.Run("JWT with embedded JWK", func(t *testing.T) {
		// Create a JWT with embedded JWK in header
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		token.Header["jwk"] = jwk

		tokenStr, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("Failed to sign token: %v", err)
		}

		result, err := VerifyJWTWithEmbeddedKey(tokenStr)
		if err != nil {
			t.Fatalf("VerifyJWTWithEmbeddedKey() error = %v", err)
		}
		if result.Type != "jwk" {
			t.Errorf("VerifyJWTWithEmbeddedKey().Type = %q, want %q", result.Type, "jwk")
		}
	})

	t.Run("jwk that is also a key set is refused", func(t *testing.T) {
		trusted, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		mixed := map[string]any{
			"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"],
			"keys": []any{map[string]any{
				"kty": "EC", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(trusted.PublicKey.X.Bytes()),
				"y": base64.RawURLEncoding.EncodeToString(trusted.PublicKey.Y.Bytes()),
			}},
		}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		token.Header["jwk"] = mixed
		tokenStr, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatal(err)
		}
		if km, err := VerifyJWTWithEmbeddedKey(tokenStr); err == nil {
			t.Fatalf("accepted a jwk carrying a keys array: %+v", km)
		}
	})

	t.Run("signature verification failure", func(t *testing.T) {
		// Create a JWT signed with one key but with a different key in header
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		otherJWK := map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(otherKey.PublicKey.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(otherKey.PublicKey.Y.Bytes()),
		}

		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		token.Header["jwk"] = otherJWK // Different key in header

		// Sign with original key (mismatch)
		tokenStr, _ := token.SignedString(privateKey)

		_, err := VerifyJWTWithEmbeddedKey(tokenStr)
		if err == nil {
			t.Error("Expected signature verification failure")
		}
	})
}

func TestEcJWKToPublicKey(t *testing.T) {
	// Generate a test key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	// FillBytes (not X.Bytes()/Y.Bytes()) matches the real RFC 7518
	// §6.2.1.2 fixed-length JWK encoding - a coordinate whose big-endian
	// value happens to have a leading zero byte would otherwise serialize
	// shorter than 32 bytes and (now that ecJWKToPublicKey enforces exact
	// coordinate length) intermittently fail this test.
	xBytes := make([]byte, 32)
	privateKey.PublicKey.X.FillBytes(xBytes)
	yBytes := make([]byte, 32)
	privateKey.PublicKey.Y.FillBytes(yBytes)

	t.Run("valid P-256 key", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(xBytes),
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}

		key, err := ecJWKToPublicKey(jwk)
		if err != nil {
			t.Fatalf("ecJWKToPublicKey() error = %v", err)
		}
		if key == nil {
			t.Error("ecJWKToPublicKey() returned nil key")
		}
	})

	t.Run("missing curve", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "EC",
			"x":   base64.RawURLEncoding.EncodeToString(xBytes),
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}

		_, err := ecJWKToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for missing curve")
		}
	})

	t.Run("oversized x/y coordinate is rejected", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(append([]byte{0}, xBytes...)), // 33 bytes, not 32
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}

		_, err := ecJWKToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for oversized x/y coordinate")
		}
	})

	t.Run("shorter x/y coordinate (leading zero omitted) is left-padded and accepted", func(t *testing.T) {
		// Real-world producers sometimes omit a coordinate's leading zero
		// byte rather than following RFC 7518 §6.2.1.2's fixed-length
		// encoding - find a key whose X has one (~1/256 of keys) and
		// confirm the shortened form still parses to the same point.
		var shortKey *ecdsa.PrivateKey
		var shortXBytes []byte
		for i := 0; i < 4096; i++ {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("Failed to generate key: %v", err)
			}
			full := make([]byte, 32)
			k.PublicKey.X.FillBytes(full)
			if full[0] == 0 {
				shortKey = k
				shortXBytes = full[1:]
				break
			}
		}
		if shortKey == nil {
			t.Fatal("failed to find a P-256 key with a leading-zero X coordinate after 4096 attempts")
		}
		fullYBytes := make([]byte, 32)
		shortKey.PublicKey.Y.FillBytes(fullYBytes)

		jwk := map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(shortXBytes), // 31 bytes
			"y":   base64.RawURLEncoding.EncodeToString(fullYBytes),
		}

		key, err := ecJWKToPublicKey(jwk)
		if err != nil {
			t.Fatalf("ecJWKToPublicKey() error = %v", err)
		}
		if key.X.Cmp(shortKey.PublicKey.X) != 0 || key.Y.Cmp(shortKey.PublicKey.Y) != 0 {
			t.Error("left-padded coordinate did not reconstruct the original point")
		}
	})

	t.Run("unsupported curve", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "EC",
			"crv": "P-192", // Unsupported curve
			"x":   "test",
			"y":   "test",
		}

		_, err := ecJWKToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for unsupported curve")
		}
	})

	t.Run("invalid x coordinate", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   "!!!invalid!!!",
			"y":   base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.Y.Bytes()),
		}

		_, err := ecJWKToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for invalid x coordinate")
		}
	})
}

func TestJwkToPublicKey(t *testing.T) {
	t.Run("unsupported key type", func(t *testing.T) {
		jwk := map[string]any{
			"kty": "unknown",
		}

		_, err := jwkToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for unsupported key type")
		}
	})

	t.Run("missing key type", func(t *testing.T) {
		jwk := map[string]any{}

		_, err := jwkToPublicKey(jwk)
		if err == nil {
			t.Error("Expected error for missing key type")
		}
	})
}

func makeTestJWTHeader(claims map[string]any) string {
	headerBytes, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(headerBytes)
}

func TestExtractTrustChainFromJWT(t *testing.T) {
	makeJWT := func(header map[string]any) string {
		headerStr := makeTestJWTHeader(header)
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
		return headerStr + "." + payload + ".fakesig"
	}

	t.Run("JWT with trust_chain", func(t *testing.T) {
		jwt := makeJWT(map[string]any{
			"alg":         "ES256",
			"trust_chain": []string{"eyJleaf...", "eyJintermediate...", "eyJanchor..."},
		})
		chain := ExtractTrustChainFromJWT(jwt)
		if len(chain) != 3 {
			t.Fatalf("expected 3 elements, got %d", len(chain))
		}
		if chain[0] != "eyJleaf..." {
			t.Errorf("expected first element eyJleaf..., got %s", chain[0])
		}
	})

	t.Run("JWT without trust_chain", func(t *testing.T) {
		jwt := makeJWT(map[string]any{"alg": "ES256"})
		chain := ExtractTrustChainFromJWT(jwt)
		if chain != nil {
			t.Errorf("expected nil, got %v", chain)
		}
	})

	t.Run("JWT with empty trust_chain", func(t *testing.T) {
		jwt := makeJWT(map[string]any{"alg": "ES256", "trust_chain": []string{}})
		chain := ExtractTrustChainFromJWT(jwt)
		if chain != nil {
			t.Errorf("expected nil for empty chain, got %v", chain)
		}
	})

	t.Run("invalid JWT", func(t *testing.T) {
		chain := ExtractTrustChainFromJWT("not-a-jwt")
		if chain != nil {
			t.Errorf("expected nil, got %v", chain)
		}
	})
}

func TestVerifyJWTWithResolvedKeys(t *testing.T) {
	// Generate test keys
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key1: %v", err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key2: %v", err)
	}

	makeJWK := func(k *ecdsa.PublicKey, kid string) map[string]interface{} {
		jwk := map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(k.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(k.Y.Bytes()),
		}
		if kid != "" {
			jwk["kid"] = kid
		}
		return jwk
	}

	signJWT := func(key *ecdsa.PrivateKey, kid string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		if kid != "" {
			token.Header["kid"] = kid
		}
		tokenStr, _ := token.SignedString(key)
		return tokenStr
	}

	t.Run("matching key without kid", func(t *testing.T) {
		tokenStr := signJWT(key1, "")
		keys := []interface{}{makeJWK(&key1.PublicKey, "")}

		matched, err := VerifyJWTWithResolvedKeys(tokenStr, keys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if matched == nil {
			t.Fatal("expected matched key, got nil")
		}
	})

	t.Run("matching key with kid", func(t *testing.T) {
		tokenStr := signJWT(key1, "key-1")
		keys := []interface{}{
			makeJWK(&key2.PublicKey, "key-2"),
			makeJWK(&key1.PublicKey, "key-1"),
		}

		matched, err := VerifyJWTWithResolvedKeys(tokenStr, keys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if kid, _ := matched["kid"].(string); kid != "key-1" {
			t.Errorf("expected kid=key-1, got %s", kid)
		}
	})

	t.Run("second key matches (no kid)", func(t *testing.T) {
		tokenStr := signJWT(key2, "")
		keys := []interface{}{
			makeJWK(&key1.PublicKey, ""),
			makeJWK(&key2.PublicKey, ""),
		}

		_, err := VerifyJWTWithResolvedKeys(tokenStr, keys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("no matching key", func(t *testing.T) {
		tokenStr := signJWT(key1, "")
		keys := []interface{}{makeJWK(&key2.PublicKey, "")}

		_, err := VerifyJWTWithResolvedKeys(tokenStr, keys)
		if err == nil {
			t.Error("expected error for non-matching key")
		}
	})

	t.Run("empty keys", func(t *testing.T) {
		tokenStr := signJWT(key1, "")
		_, err := VerifyJWTWithResolvedKeys(tokenStr, nil)
		if err == nil {
			t.Error("expected error for empty keys")
		}
	})

	t.Run("invalid JWT", func(t *testing.T) {
		_, err := VerifyJWTWithResolvedKeys("not.a.jwt", []interface{}{makeJWK(&key1.PublicKey, "")})
		if err == nil {
			t.Error("expected error for invalid JWT")
		}
	})
}

func TestExtractKeysFromTrustMetadata(t *testing.T) {
	t.Run("nil metadata", func(t *testing.T) {
		keys := extractKeysFromTrustMetadata(nil)
		if keys != nil {
			t.Errorf("expected nil, got %v", keys)
		}
	})

	t.Run("DID document with verification methods", func(t *testing.T) {
		metadata := map[string]interface{}{
			"id": "did:web:example.com",
			"verificationMethod": []interface{}{
				map[string]interface{}{
					"id":         "did:web:example.com#key-1",
					"type":       "JsonWebKey2020",
					"controller": "did:web:example.com",
					"publicKeyJwk": map[string]interface{}{
						"kty": "EC",
						"crv": "P-256",
						"x":   "test-x",
						"y":   "test-y",
					},
				},
			},
		}

		keys := extractKeysFromTrustMetadata(metadata)
		if len(keys) != 1 {
			t.Fatalf("expected 1 key, got %d", len(keys))
		}

		jwk, ok := keys[0].(map[string]interface{})
		if !ok {
			t.Fatal("expected map[string]interface{}")
		}
		if jwk["kid"] != "did:web:example.com#key-1" {
			t.Errorf("expected kid from verification method id, got %v", jwk["kid"])
		}
	})

	t.Run("DID document without verification methods", func(t *testing.T) {
		metadata := map[string]interface{}{
			"id": "did:web:example.com",
		}
		keys := extractKeysFromTrustMetadata(metadata)
		if keys != nil {
			t.Errorf("expected nil, got %v", keys)
		}
	})

	t.Run("preserves existing kid on JWK", func(t *testing.T) {
		metadata := map[string]interface{}{
			"verificationMethod": []interface{}{
				map[string]interface{}{
					"id": "did:web:example.com#key-1",
					"publicKeyJwk": map[string]interface{}{
						"kty": "EC",
						"kid": "existing-kid",
					},
				},
			},
		}

		keys := extractKeysFromTrustMetadata(metadata)
		if len(keys) != 1 {
			t.Fatalf("expected 1 key, got %d", len(keys))
		}
		jwk := keys[0].(map[string]interface{})
		if jwk["kid"] != "existing-kid" {
			t.Errorf("expected existing-kid preserved, got %v", jwk["kid"])
		}
	})
}

func TestExtractVerifierAttestation(t *testing.T) {
	// Generate keys: one for the verifier, one for the attestation issuer
	verifierKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate verifier key: %v", err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	verifierJWK := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(verifierKey.PublicKey.X.Bytes()),
		"y":   base64.RawURLEncoding.EncodeToString(verifierKey.PublicKey.Y.Bytes()),
	}

	// Create attestation JWT signed by issuer
	makeAttestationJWT := func(iss, sub string, cnfJWK map[string]interface{}) string {
		issuerJWK := map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(issuerKey.PublicKey.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(issuerKey.PublicKey.Y.Bytes()),
		}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": iss,
			"sub": sub,
			"exp": float64(9999999999),
			"cnf": map[string]interface{}{"jwk": cnfJWK},
		})
		token.Header["typ"] = "verifier-attestation+jwt"
		token.Header["jwk"] = issuerJWK
		tokenStr, _ := token.SignedString(issuerKey)
		return tokenStr
	}

	// Create request JWT signed by verifier, with attestation in "jwt" header
	makeRequestJWT := func(attestationJWT string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"client_id":     "verifier_attestation:verifier.example",
			"response_type": "vp_token",
		})
		token.Header["jwt"] = attestationJWT
		tokenStr, _ := token.SignedString(verifierKey)
		return tokenStr
	}

	t.Run("valid attestation", func(t *testing.T) {
		attestJWT := makeAttestationJWT("https://trust-framework.example", "verifier.example", verifierJWK)
		reqJWT := makeRequestJWT(attestJWT)

		att, err := ExtractVerifierAttestation(reqJWT)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if att == nil {
			t.Fatal("expected attestation, got nil")
		}
		if att.Issuer != "https://trust-framework.example" {
			t.Errorf("expected issuer https://trust-framework.example, got %s", att.Issuer)
		}
		if att.Subject != "verifier.example" {
			t.Errorf("expected subject verifier.example, got %s", att.Subject)
		}
		if att.AttestationKeyMaterial == nil || att.AttestationKeyMaterial.Type != "jwk" {
			t.Error("expected attestation key material with type jwk")
		}
		if att.RawJWT == "" {
			t.Error("expected RawJWT to be non-empty")
		}
	})

	t.Run("no jwt header", func(t *testing.T) {
		// Request JWT without "jwt" header
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		tokenStr, _ := token.SignedString(verifierKey)

		att, err := ExtractVerifierAttestation(tokenStr)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if att != nil {
			t.Error("expected nil attestation when no jwt header")
		}
	})

	t.Run("signature mismatch", func(t *testing.T) {
		// Attestation cnf points to a different key than what signed the request
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		otherJWK := map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(otherKey.PublicKey.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(otherKey.PublicKey.Y.Bytes()),
		}
		attestJWT := makeAttestationJWT("https://issuer.example", "verifier.example", otherJWK)
		reqJWT := makeRequestJWT(attestJWT)

		_, err := ExtractVerifierAttestation(reqJWT)
		if err == nil {
			t.Error("expected error for signature mismatch")
		}
	})

	t.Run("missing cnf claim", func(t *testing.T) {
		// Create attestation without cnf
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": "https://issuer.example",
			"sub": "verifier.example",
		})
		token.Header["typ"] = "verifier-attestation+jwt"
		attestStr, _ := token.SignedString(issuerKey)

		reqToken := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		reqToken.Header["jwt"] = attestStr
		reqStr, _ := reqToken.SignedString(verifierKey)

		_, err := ExtractVerifierAttestation(reqStr)
		if err == nil {
			t.Error("expected error for missing cnf")
		}
	})

	t.Run("missing iss claim", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"sub": "verifier.example",
			"cnf": map[string]interface{}{"jwk": verifierJWK},
		})
		token.Header["typ"] = "verifier-attestation+jwt"
		attestStr, _ := token.SignedString(issuerKey)

		reqToken := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		reqToken.Header["jwt"] = attestStr
		reqStr, _ := reqToken.SignedString(verifierKey)

		_, err := ExtractVerifierAttestation(reqStr)
		if err == nil {
			t.Error("expected error for missing iss")
		}
	})

	t.Run("missing sub claim", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": "https://issuer.example",
			"cnf": map[string]interface{}{"jwk": verifierJWK},
		})
		token.Header["typ"] = "verifier-attestation+jwt"
		attestStr, _ := token.SignedString(issuerKey)

		reqToken := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		reqToken.Header["jwt"] = attestStr
		reqStr, _ := reqToken.SignedString(verifierKey)

		_, err := ExtractVerifierAttestation(reqStr)
		if err == nil {
			t.Error("expected error for missing sub")
		}
	})

	t.Run("malformed attestation JWT (2 parts only)", func(t *testing.T) {
		reqToken := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "test"})
		reqToken.Header["jwt"] = "header.payload" // only 2 parts, no signature
		reqStr, _ := reqToken.SignedString(verifierKey)

		_, err := ExtractVerifierAttestation(reqStr)
		if err == nil {
			t.Error("expected error for 2-part attestation JWT")
		}
	})

	t.Run("invalid request JWT format", func(t *testing.T) {
		_, err := ExtractVerifierAttestation("not-a-jwt")
		if err == nil {
			t.Error("expected error for invalid request JWT")
		}
	})
}

// A JWK carrying a "keys" member is a key set in disguise: the top-level key
// would verify the signature while downstream normalisation prefers "keys".
func TestVerifyJWTWithEmbeddedKey_RejectsKeysMember(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	victim, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := func(k *ecdsa.PrivateKey) map[string]any {
		return map[string]any{
			"kty": "EC", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(k.PublicKey.X.FillBytes(make([]byte, 32))),
			"y": base64.RawURLEncoding.EncodeToString(k.PublicKey.Y.FillBytes(make([]byte, 32))),
		}
	}
	sign := func(jwk map[string]any) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "t"})
		token.Header["jwk"] = jwk
		s, err := token.SignedString(signer)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	mixed := pub(signer)
	mixed["keys"] = []any{pub(victim)}
	if _, err := VerifyJWTWithEmbeddedKey(sign(mixed)); err == nil {
		t.Error("a JWK with a keys member must be rejected")
	}
	if _, err := VerifyJWTWithEmbeddedKey(sign(pub(signer))); err != nil {
		t.Errorf("a plain single JWK must still verify: %v", err)
	}
}

func TestDecodeX5CCert(t *testing.T) {
	raw := []byte{0xfb, 0xff, 0xfe, 0x01} // std: +//+AQ==, url: -__-AQ
	std := base64.StdEncoding.EncodeToString(raw)
	url := base64.RawURLEncoding.EncodeToString(raw)
	if std == url {
		t.Fatal("fixture must differ between alphabets")
	}
	for name, in := range map[string]string{"standard": std, "unpadded base64url": url} {
		got, err := DecodeX5CCert(in)
		if err != nil || string(got) != string(raw) {
			t.Fatalf("%s: got %x, %v", name, got, err)
		}
	}

	// "AB-+" is invalid in both alphabets, at different offsets (2 and 3).
	const bad = "AB-+"
	_, err := DecodeX5CCert(bad)
	if err == nil {
		t.Fatal("expected an error")
	}
	_, stdErr := base64.StdEncoding.DecodeString(bad)
	_, urlErr := base64.RawURLEncoding.DecodeString(bad)
	if stdErr == urlErr {
		t.Fatal("fixture must fail differently in the two alphabets")
	}
	if !errors.Is(err, stdErr) || !errors.Is(err, urlErr) {
		t.Fatalf("error %q must carry both decode failures", err)
	}
}

// crossCurveJWT returns a JWT whose header claims ES384 while the signature is
// by a P-256 key: r and s are padded to ES384's 96 bytes and cover the SHA-384
// digest, so a verifier that takes only the hash from alg accepts it.
func crossCurveJWT(t *testing.T, key *ecdsa.PrivateKey, header map[string]any) string {
	t.Helper()
	header["alg"] = "ES384"
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
	digest := sha512.Sum384([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	// Without the curve check this is a valid ES384 signature to golang-jwt.
	if err := jwt.SigningMethodES384.Verify(input, sig, &key.PublicKey); err != nil {
		t.Fatalf("fixture is not accepted by the bare signing method: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func ecTestJWK(k *ecdsa.PublicKey, crv string) map[string]any {
	size := (k.Curve.Params().BitSize + 7) / 8
	return map[string]any{
		"kty": "EC",
		"crv": crv,
		"x":   base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, size))),
		"y":   base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, size))),
	}
}

// The algorithm in the header must be the one bound to the key's curve.
func TestVerifyJWT_AlgMustMatchKeyCurve(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwkMap := ecTestJWK(&p256.PublicKey, "P-256")

	t.Run("embedded key", func(t *testing.T) {
		tok := crossCurveJWT(t, p256, map[string]any{"jwk": jwkMap})
		if _, err := VerifyJWTWithEmbeddedKey(tok); err == nil {
			t.Fatal("ES384 over a P-256 key was accepted")
		}
	})
	t.Run("resolved keys", func(t *testing.T) {
		tok := crossCurveJWT(t, p256, map[string]any{})
		if _, err := VerifyJWTWithResolvedKeys(tok, []interface{}{map[string]interface{}(jwkMap)}); err == nil {
			t.Fatal("ES384 over a P-256 key was accepted")
		}
	})
	t.Run("resolved keys by kid", func(t *testing.T) {
		withKid := ecTestJWK(&p256.PublicKey, "P-256")
		withKid["kid"] = "k1"
		tok := crossCurveJWT(t, p256, map[string]any{"kid": "k1"})
		if _, err := VerifyJWTWithResolvedKeys(tok, []interface{}{map[string]interface{}(withKid)}); err == nil {
			t.Fatal("ES384 over a P-256 key was accepted")
		}
	})
}

// ES384 with a P-384 key verifies on both paths.
func TestVerifyJWT_ES384(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwkMap := ecTestJWK(&p384.PublicKey, "P-384")
	token := jwt.NewWithClaims(jwt.SigningMethodES384, jwt.MapClaims{"sub": "test"})
	token.Header["jwk"] = jwkMap
	tok, err := token.SignedString(p384)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWTWithEmbeddedKey(tok); err != nil {
		t.Fatalf("embedded key: %v", err)
	}
	if _, err := VerifyJWTWithResolvedKeys(tok, []interface{}{map[string]interface{}(jwkMap)}); err != nil {
		t.Fatalf("resolved keys: %v", err)
	}
}

// ecJWKToPublicKey parses an EC JWK the way jwkToPublicKey does.
func ecJWKToPublicKey(jwk map[string]any) (*ecdsa.PublicKey, error) {
	if _, ok := jwk["kty"]; !ok {
		jwk["kty"] = "EC"
	}
	key, err := jwkToPublicKey(jwk)
	if err != nil {
		return nil, err
	}
	return key.(*ecdsa.PublicKey), nil
}

// Every algorithm in the accepted Set verifies on both paths with its own
// kind of key; Brainpool is refused until trust.jwt_algorithms names it.
func TestVerifyJWT_EveryAlgorithm(t *testing.T) {
	t.Cleanup(func() { SetJWTAlgorithms(sigalg.DefaultSet()) })
	verify := func(t *testing.T, name string) error {
		t.Helper()
		key := sigalgtest.GenerateKey(t, name)
		jwkMap, err := jwkutil.FromPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		tok := sigalgtest.SignJWT(t, key, map[string]any{"jwk": jwkMap}, []byte(`{"sub":"test"}`))
		_, embeddedErr := VerifyJWTWithEmbeddedKey(tok)
		_, resolvedErr := VerifyJWTWithResolvedKeys(tok, []interface{}{jwkMap})
		if (embeddedErr == nil) != (resolvedErr == nil) {
			t.Fatalf("%s: paths disagree: embedded %v, resolved %v", name, embeddedErr, resolvedErr)
		}
		return embeddedErr
	}

	SetJWTAlgorithms(sigalg.DefaultSet())
	for _, a := range sigalg.All() {
		if err := verify(t, a.Name); (err == nil) != a.Registered {
			t.Errorf("default set, %s: err = %v", a.Name, err)
		}
	}

	SetJWTAlgorithms(sigalg.MustSet("ML-DSA-65", "BP384R1"))
	for _, a := range sigalg.All() {
		want := a.Name == "ML-DSA-65" || a.Name == "BP384R1"
		if err := verify(t, a.Name); (err == nil) != want {
			t.Errorf("explicit set, %s: err = %v", a.Name, err)
		}
	}
}

// A header that names another algorithm than the key's own is refused,
// whatever the kind of key.
func TestVerifyJWT_AlgMustBeTheKeysOwn(t *testing.T) {
	for _, tc := range []struct{ key, alg string }{
		{"Ed448", "EdDSA"}, {"Ed25519", "Ed448"}, {"ML-DSA-44", "ML-DSA-65"},
		{"ML-DSA-87", "ES256"}, {"ES256", "ML-DSA-44"}, {"ES384", "none"}, {"ES256", "HS256"},
	} {
		key := sigalgtest.GenerateKey(t, tc.key)
		jwkMap, err := jwkutil.FromPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		tok := sigalgtest.SignJWT(t, key, map[string]any{"alg": tc.alg, "jwk": jwkMap}, []byte(`{}`))
		if _, err := VerifyJWTWithEmbeddedKey(tok); err == nil {
			t.Errorf("%s key under alg %s was accepted", tc.key, tc.alg)
		}
	}
}

// RSA keys keep verifying under the RSA algorithms and nothing else.
func TestVerifyJWT_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwkMap := map[string]interface{}{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   "AQAB",
	}
	for _, method := range []jwt.SigningMethod{jwt.SigningMethodRS256, jwt.SigningMethodPS256} {
		tok, err := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "test"}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyJWTWithResolvedKeys(tok, []interface{}{jwkMap}); err != nil {
			t.Errorf("%s: %v", method.Alg(), err)
		}
	}
	// An HMAC "signature" keyed with the public modulus is not accepted.
	hs, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "test"}).SignedString(key.N.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWTWithResolvedKeys(hs, []interface{}{jwkMap}); err == nil {
		t.Error("HS256 was accepted for an RSA key")
	}
}

// A JWT whose x5c leaf carries an Ed448 key verifies: crypto/x509 leaves
// that key nil, and the leaf's key is read from the certificate itself.
func TestVerifyJWTWithEmbeddedKey_Ed448Leaf(t *testing.T) {
	t.Cleanup(func() { SetJWTAlgorithms(sigalg.DefaultSet()) })
	SetJWTAlgorithms(sigalg.MustSet("Ed448"))
	key := sigalgtest.GenerateKey(t, "Ed448")
	leaf := func(k crypto.Signer) []string {
		edKey, _ := k.(ed448.PrivateKey)
		return []string{base64.StdEncoding.EncodeToString(sigalgtest.Ed448Certificate(t, edKey))}
	}
	tok := sigalgtest.SignJWT(t, key, map[string]any{"x5c": leaf(key)}, []byte(`{"sub":"test"}`))
	km, err := VerifyJWTWithEmbeddedKey(tok)
	if err != nil || km.Type != "x5c" {
		t.Fatalf("Ed448 leaf: %+v, %v", km, err)
	}
	// Signed by another key than the leaf's.
	other := sigalgtest.SignJWT(t, key, map[string]any{"x5c": leaf(sigalgtest.GenerateKey(t, "Ed448"))}, []byte(`{"sub":"test"}`))
	if _, err := VerifyJWTWithEmbeddedKey(other); err == nil {
		t.Error("verified with a leaf of another key")
	}
	// Ed448 off the list.
	SetJWTAlgorithms(sigalg.MustSet("ES256"))
	if _, err := VerifyJWTWithEmbeddedKey(tok); err == nil {
		t.Error("verified with Ed448 off the list")
	}
}

// unknownKeyCertificate returns a certificate crypto/x509 parses with no
// public key and that is not an Ed448 one: an Ed448 certificate whose
// SubjectPublicKeyInfo names X448 instead.
func unknownKeyCertificate(t *testing.T) []byte {
	t.Helper()
	key, _ := sigalgtest.GenerateKey(t, "Ed448").(ed448.PrivateKey)
	der := sigalgtest.Ed448Certificate(t, key)
	oid := []byte{0x06, 0x03, 0x2b, 0x65, 0x71}
	first := bytes.Index(der, oid)
	second := first + len(oid) + bytes.Index(der[first+len(oid):], oid)
	if first < 0 || second <= first {
		t.Fatal("Ed448 OID not found twice")
	}
	der[second+4] = 0x6f
	if cert, err := x509.ParseCertificate(der); err != nil || cert.PublicKey != nil {
		t.Fatalf("certificate: key %T, %v", cert.PublicKey, err)
	}
	return der
}

// An x5c leaf whose key is of a kind that cannot be read is refused.
func TestVerifyJWTWithEmbeddedKey_UnreadableLeafKey(t *testing.T) {
	key := sigalgtest.GenerateKey(t, "ES256")
	x5c := []string{base64.StdEncoding.EncodeToString(unknownKeyCertificate(t))}
	tok := sigalgtest.SignJWT(t, key, map[string]any{"x5c": x5c}, []byte(`{"sub":"test"}`))
	if _, err := VerifyJWTWithEmbeddedKey(tok); err == nil || !strings.Contains(err.Error(), "x5c leaf certificate") {
		t.Errorf("err = %v", err)
	}
}
