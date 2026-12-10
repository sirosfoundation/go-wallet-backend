package as

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

// KeyManager manages asymmetric signing keys for the AS.
// It supports multiple active keys identified by kid for rotation.
type KeyManager struct {
	mu      sync.RWMutex
	keys    map[string]*SigningKey // kid → key
	active  string                 // kid of the current signing key
	jwksSet jose.JSONWebKeySet     // cached JWKS for the endpoint
}

// SigningKey pairs a crypto.Signer with its kid and algorithm.
type SigningKey struct {
	Kid       string
	Signer    crypto.Signer
	Algorithm jose.SignatureAlgorithm
	PublicKey crypto.PublicKey
}

// NewKeyManager creates a KeyManager and loads the initial signing key.
func NewKeyManager(keyPath string) (*KeyManager, error) {
	km := &KeyManager{
		keys: make(map[string]*SigningKey),
	}

	sk, err := loadSigningKeyFromFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("as: failed to load signing key: %w", err)
	}

	km.keys[sk.Kid] = sk
	km.active = sk.Kid
	km.rebuildJWKS()

	return km, nil
}

// ActiveKey returns the current active signing key.
func (km *KeyManager) ActiveKey() *SigningKey {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.keys[km.active]
}

// JWKS returns the cached JSON Web Key Set containing all public keys.
// Returns a defensive copy to prevent callers from mutating internal state.
func (km *KeyManager) JWKS() jose.JSONWebKeySet {
	km.mu.RLock()
	defer km.mu.RUnlock()
	copy := jose.JSONWebKeySet{
		Keys: make([]jose.JSONWebKey, len(km.jwksSet.Keys)),
	}
	for i, k := range km.jwksSet.Keys {
		copy.Keys[i] = k
	}
	return copy
}

// AddKey adds a signing key. If activate is true, it becomes the active key.
func (km *KeyManager) AddKey(sk *SigningKey, activate bool) {
	km.mu.Lock()
	defer km.mu.Unlock()
	km.keys[sk.Kid] = sk
	if activate {
		km.active = sk.Kid
	}
	km.rebuildJWKS()
}

// RemoveKey removes a key by kid. Cannot remove the active key.
func (km *KeyManager) RemoveKey(kid string) error {
	km.mu.Lock()
	defer km.mu.Unlock()
	if kid == km.active {
		return fmt.Errorf("as: cannot remove active key %q", kid)
	}
	delete(km.keys, kid)
	km.rebuildJWKS()
	return nil
}

// rebuildJWKS rebuilds the cached JWKS.
// Must be called with mu held (write lock), or during construction before sharing.
func (km *KeyManager) rebuildJWKS() {
	var keys []jose.JSONWebKey
	for _, sk := range km.keys {
		jwk := jose.JSONWebKey{
			Key:       sk.PublicKey,
			KeyID:     sk.Kid,
			Algorithm: string(sk.Algorithm),
			Use:       "sig",
		}
		keys = append(keys, jwk)
	}
	km.jwksSet = jose.JSONWebKeySet{Keys: keys}
}

// loadSigningKeyFromFile reads a PEM-encoded private key and returns a SigningKey.
// Supported key types: ECDSA P-256, P-384 and P-521, Ed25519, ML-DSA.
func loadSigningKeyFromFile(path string) (*SigningKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}

	key, err := parsePrivateKey(block)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key from %s: %w", path, err)
	}

	return newSigningKey(key)
}

// parsePrivateKey parses a PEM block into a crypto.Signer.
func parsePrivateKey(block *pem.Block) (crypto.Signer, error) {
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key does not implement crypto.Signer")
		}
		return signer, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

// ErrUnsupportedSigningKey says which keys the authorization server signs
// with. The wallet provider's key may use more algorithms
// (wallet_provider.signing_algorithms); when it does, the authorization server
// needs a key of its own instead of inheriting that one.
var ErrUnsupportedSigningKey = errors.New("the authorization server signs with a P-256, P-384, P-521, Ed25519 or ML-DSA key " +
	"(ES256, ES384, ES512, EdDSA, ML-DSA-44, ML-DSA-65, ML-DSA-87); " +
	"set as.signing_key_path to such a key when the wallet provider key uses another algorithm")

// TokenAlgorithms are the signature algorithms of access tokens: what the
// authorization server signs with, by the kind of its key, and what
// ParseAndVerify and go-tokenauth (v0.7.0 and later) accept.
var TokenAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
	jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
}

// newSigningKey creates a SigningKey from a crypto.Signer, detecting the
// algorithm from its public key. The kid is the RFC 7638 thumbprint.
func newSigningKey(signer crypto.Signer) (*SigningKey, error) {
	if signer == nil {
		return nil, fmt.Errorf("nil signer")
	}
	pub := signer.Public()
	var alg jose.SignatureAlgorithm

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("signer has a nil public key")
		}
		switch k.Curve {
		case elliptic.P256():
			alg = jose.ES256
		case elliptic.P384():
			alg = jose.ES384
		case elliptic.P521():
			alg = jose.ES512
		default:
			return nil, fmt.Errorf("unsupported ECDSA curve %v: %w", k.Curve.Params().Name, ErrUnsupportedSigningKey)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(k))
		}
		alg = jose.EdDSA
	case *mldsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("signer has a nil public key")
		}
		// The parameter set is the algorithm (RFC 9964).
		alg = jose.SignatureAlgorithm(k.Parameters().String())
		if !slices.Contains(TokenAlgorithms, alg) {
			return nil, fmt.Errorf("unsupported ML-DSA parameter set %s: %w", alg, ErrUnsupportedSigningKey)
		}
	default:
		return nil, fmt.Errorf("unsupported key type %T: %w", pub, ErrUnsupportedSigningKey)
	}

	jwk := jose.JSONWebKey{Key: pub}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to compute key thumbprint: %w", err)
	}

	return &SigningKey{
		Kid:       base64.RawURLEncoding.EncodeToString(tp),
		Signer:    signer,
		Algorithm: alg,
		PublicKey: pub,
	}, nil
}

// NewKeyManagerFromSigner creates a KeyManager whose active key is an
// arbitrary crypto.Signer (for example a PKCS#11 HSM key).
func NewKeyManagerFromSigner(signer crypto.Signer) (*KeyManager, error) {
	sk, err := newSigningKey(signer)
	if err != nil {
		return nil, fmt.Errorf("as: unsupported signing key: %w", err)
	}
	km := &KeyManager{keys: map[string]*SigningKey{sk.Kid: sk}, active: sk.Kid}
	km.rebuildJWKS()
	return km, nil
}

// Close releases resources held by signers (e.g. PKCS#11 sessions).
func (km *KeyManager) Close() error {
	km.mu.RLock()
	defer km.mu.RUnlock()
	var first error
	for _, sk := range km.keys {
		if c, ok := sk.Signer.(interface{ Close() error }); ok {
			if err := c.Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// joseKey adapts the signer for jose.NewSigner; cryptosigner converts the DER
// ECDSA signatures HSMs return into JWS r||s.
func (sk *SigningKey) joseKey() interface{} {
	return cryptosigner.Opaque(sk.Signer)
}
