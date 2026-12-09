package signing

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// CryptoSigner implements jwt.SigningMethod for a crypto.Signer, taking the
// JWS algorithm from the signer's public key (see package sigalg for the
// table). This lets PKCS#11, HSM and other hardware-backed signers be used
// with golang-jwt, whatever kind of key they hold.
type CryptoSigner struct {
	signer crypto.Signer
	alg    *sigalg.Algorithm
}

// NewCryptoSigner wraps a crypto.Signer whose key has a registered algorithm
// (sigalg.DefaultSet).
func NewCryptoSigner(s crypto.Signer) (*CryptoSigner, error) {
	return NewCryptoSignerFor(s, sigalg.DefaultSet())
}

// NewCryptoSignerFor wraps a crypto.Signer whose key's algorithm is in
// allowed: the list of this use of the key. A key of an algorithm the service
// only verifies (Brainpool) is refused.
func NewCryptoSignerFor(s crypto.Signer, allowed sigalg.Set) (*CryptoSigner, error) {
	if s == nil {
		return nil, errors.New("signer is nil")
	}
	alg, err := allowed.AcceptKey(s.Public())
	if err != nil {
		return nil, err
	}
	if !alg.Signs {
		return nil, fmt.Errorf("%s is verified only: it is not a signing algorithm", alg.Name)
	}
	return &CryptoSigner{signer: s, alg: alg}, nil
}

func (m *CryptoSigner) Verify(signingString string, sig []byte, key interface{}) error {
	return m.alg.Verify(key, []byte(signingString), sig)
}

// Sign implements jwt.SigningMethod. The key parameter is intentionally ignored:
// the real private key is held inside the crypto.Signer (which may be PKCS#11
// or HSM-backed and non-exportable). Callers MUST pass nil as the key via
// SignToken(); passing a non-nil key is rejected to prevent silent misuse.
func (m *CryptoSigner) Sign(signingString string, key interface{}) ([]byte, error) {
	if key != nil {
		return nil, fmt.Errorf("CryptoSigner.Sign: key must be nil (signing key is held by the internal crypto.Signer); got %T", key)
	}
	return m.alg.Sign(m.signer, []byte(signingString))
}

// Alg is the JWS "alg" value of the wrapped key's algorithm.
func (m *CryptoSigner) Alg() string {
	return m.alg.JWS
}

// Algorithm is the wrapped key's algorithm.
func (m *CryptoSigner) Algorithm() *sigalg.Algorithm {
	return m.alg
}

// NewToken returns an unsigned token for claims whose alg header is the
// wrapped key's algorithm.
func (m *CryptoSigner) NewToken(claims jwt.Claims) *jwt.Token {
	return jwt.NewWithClaims(m, claims)
}

// SignToken signs a jwt.Token using the wrapped crypto.Signer. The token's
// method and alg header are set to the wrapped key's algorithm, whatever the
// token was created with.
// Use this instead of token.SignedString() when the key is HSM-backed.
func (m *CryptoSigner) SignToken(token *jwt.Token) (string, error) {
	token.Method = m
	token.Header["alg"] = m.Alg()
	// Pass nil as the key — our Sign() ignores it and uses the internal signer
	return token.SignedString(nil)
}
