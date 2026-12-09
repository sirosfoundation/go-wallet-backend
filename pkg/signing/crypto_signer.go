package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/golang-jwt/jwt/v5"
)

// keyAlg is what one kind of signing key needs to produce a JWS signature:
// the stock golang-jwt method (its name and its verification), the hash to
// apply to the signing input (0 when the signer takes the message itself), and
// the conversion from the crypto.Signer's output to the JWS signature bytes.
type keyAlg struct {
	method jwt.SigningMethod
	hash   crypto.Hash
	toJWS  func(sig []byte) ([]byte, error)
}

// algForKey is the one place that maps a public key to its JWS algorithm.
// Supporting another kind of key is one more case here.
func algForKey(pub crypto.PublicKey) (keyAlg, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var m *jwt.SigningMethodECDSA
		switch k.Curve {
		case elliptic.P256():
			m = jwt.SigningMethodES256
		case elliptic.P384():
			m = jwt.SigningMethodES384
		case elliptic.P521():
			m = jwt.SigningMethodES512
		default:
			return keyAlg{}, fmt.Errorf("unsupported ECDSA curve %s", k.Curve.Params().Name)
		}
		size := m.KeySize
		return keyAlg{method: m, hash: m.Hash, toJWS: func(der []byte) ([]byte, error) {
			return ecdsaDERToRaw(der, size)
		}}, nil
	case ed25519.PublicKey:
		return keyAlg{method: jwt.SigningMethodEdDSA, toJWS: func(sig []byte) ([]byte, error) {
			if len(sig) != ed25519.SignatureSize {
				return nil, fmt.Errorf("Ed25519 signature is %d bytes", len(sig))
			}
			return sig, nil
		}}, nil
	default:
		return keyAlg{}, fmt.Errorf("unsupported signing key type %T", pub)
	}
}

// ecdsaDERToRaw converts an ASN.1 DER ECDSA signature, as crypto.Signer
// returns it, to the fixed-width r||s form of RFC 7518 §3.4.
func ecdsaDERToRaw(der []byte, size int) ([]byte, error) {
	r, s, err := parseASN1Signature(der)
	if err != nil {
		return nil, fmt.Errorf("parse ASN.1 signature: %w", err)
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || len(r.Bytes()) > size || len(s.Bytes()) > size {
		return nil, fmt.Errorf("ECDSA signature does not fit %d-byte coordinates", size)
	}
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])
	return out, nil
}

// CryptoSigner implements jwt.SigningMethod for a crypto.Signer, taking the
// JWS algorithm from the signer's public key: ES256, ES384 or ES512 for an
// ECDSA key after its curve, EdDSA for an Ed25519 key. This lets PKCS#11, HSM
// and other hardware-backed signers be used with golang-jwt.
type CryptoSigner struct {
	signer crypto.Signer
	alg    keyAlg
}

// NewCryptoSigner wraps a crypto.Signer whose key algForKey supports.
func NewCryptoSigner(s crypto.Signer) (*CryptoSigner, error) {
	if s == nil {
		return nil, errors.New("signer is nil")
	}
	alg, err := algForKey(s.Public())
	if err != nil {
		return nil, err
	}
	return &CryptoSigner{signer: s, alg: alg}, nil
}

func (m *CryptoSigner) Verify(signingString string, sig []byte, key interface{}) error {
	return m.alg.method.Verify(signingString, sig, key)
}

// Sign implements jwt.SigningMethod. The key parameter is intentionally ignored:
// the real private key is held inside the crypto.Signer (which may be PKCS#11
// or HSM-backed and non-exportable). Callers MUST pass nil as the key via
// SignToken(); passing a non-nil key is rejected to prevent silent misuse.
func (m *CryptoSigner) Sign(signingString string, key interface{}) ([]byte, error) {
	if key != nil {
		return nil, fmt.Errorf("CryptoSigner.Sign: key must be nil (signing key is held by the internal crypto.Signer); got %T", key)
	}

	// With a hash, the signer gets the digest; without one (Ed25519) it gets
	// the message and crypto.Hash(0).
	input := []byte(signingString)
	if m.alg.hash != 0 {
		hasher := m.alg.hash.New()
		hasher.Write(input)
		input = hasher.Sum(nil)
	}

	sigBytes, err := m.signer.Sign(rand.Reader, input, m.alg.hash)
	if err != nil {
		return nil, fmt.Errorf("crypto.Signer.Sign: %w", err)
	}
	return m.alg.toJWS(sigBytes)
}

// Alg is the JWS algorithm of the wrapped key.
func (m *CryptoSigner) Alg() string {
	return m.alg.method.Alg()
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

// parseASN1Signature parses a DER-encoded ECDSA signature into (r, s).
func parseASN1Signature(sig []byte) (*big.Int, *big.Int, error) {
	var seq struct {
		R *big.Int
		S *big.Int
	}
	rest, err := asn1.Unmarshal(sig, &seq)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal ASN.1 signature: %w", err)
	}
	if len(rest) > 0 {
		return nil, nil, fmt.Errorf("trailing data after ASN.1 signature")
	}
	if seq.R == nil || seq.S == nil {
		return nil, nil, fmt.Errorf("nil r or s in ASN.1 signature")
	}
	return seq.R, seq.S, nil
}
