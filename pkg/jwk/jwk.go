// Package jwk provides generic JSON Web Key helpers (RFC 7517/7638): parsing
// a public key out of a JWK map, writing one, and its thumbprint. Three key
// types are covered: EC (RFC 7518), OKP (RFC 8037) and AKP (RFC 9964).
package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/gematik/zero-lab/go/brainpool"
)

// canonicalBase64 decodes base64url without padding and accepts only the one
// spelling that encoding the result gives back: unused trailing bits set, or
// line breaks (which the decoder skips), make a second spelling of the same
// bytes. A key then has one encoding, and so one thumbprint: the thumbprint
// is computed over the encoded members.
type canonicalBase64 struct{}

var b64Strict canonicalBase64

func (canonicalBase64) DecodeString(s string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return nil, errors.New("not canonical base64url")
	}
	return raw, nil
}

// Thumbprint computes the JWK Thumbprint (RFC 7638) of a public JWK. The
// members hashed are the required ones of the key type, in lexicographic
// order: crv, kty, x, y for EC; crv, kty, x for OKP (RFC 8037 §2); alg, kty,
// pub for AKP (RFC 9964 §6).
func Thumbprint(jwk map[string]interface{}) (string, error) {
	kty, _ := jwk["kty"].(string)
	var members []string
	switch kty {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	case "AKP":
		members = []string{"alg", "kty", "pub"}
	default:
		return "", fmt.Errorf("unsupported key type for JKT: %s", kty)
	}

	// The members are written in order by hand: their values are strings, and
	// json.Marshal of a string gives the escaping RFC 7638 §3.3 asks for.
	buf := []byte{'{'}
	for i, m := range members {
		v, _ := jwk[m].(string)
		if v == "" {
			return "", fmt.Errorf("incomplete %s JWK (missing %s)", kty, m)
		}
		// Key material must be in its one accepted spelling (see b64Strict),
		// so that a key has one thumbprint.
		if m == "x" || m == "y" || m == "pub" {
			if _, err := b64Strict.DecodeString(v); err != nil {
				return "", fmt.Errorf("%s JWK member %s is not canonical base64url", kty, m)
			}
		}
		val, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("marshal JKT input: %w", err)
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, '"')
		buf = append(buf, m...)
		buf = append(buf, '"', ':')
		buf = append(buf, val...)
	}
	buf = append(buf, '}')

	hash := sha256.Sum256(buf)
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}

// ParsePublicKey parses the public key of a JWK map: an *ecdsa.PublicKey for
// EC, an ed25519.PublicKey or ed448.PublicKey for OKP, an *mldsa.PublicKey for
// AKP. Which of them a given use accepts is that use's decision (see package
// sigalg); parsing accepts every key this package can represent.
func ParsePublicKey(jwk map[string]interface{}) (crypto.PublicKey, error) {
	return parsePublicKey(jwk, true)
}

// ParsePublishedPublicKey is ParsePublicKey for a key another party
// publishes (an issuer's or verifier's JWKS), where the key is looked up and
// its thumbprint is not an identity. It also takes an EC coordinate whose
// leading zero byte the producer left out, which some producers do. A key
// that identifies its holder goes through ParsePublicKey.
func ParsePublishedPublicKey(jwk map[string]interface{}) (crypto.PublicKey, error) {
	return parsePublicKey(jwk, false)
}

func parsePublicKey(jwk map[string]interface{}, fullWidth bool) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		return parseEC(jwk, fullWidth)
	case "OKP":
		return parseOKP(jwk)
	case "AKP":
		return parseAKP(jwk)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", kty)
	}
}

func parseOKP(jwk map[string]interface{}) (crypto.PublicKey, error) {
	crv, _ := jwk["crv"].(string)
	xB64, _ := jwk["x"].(string)
	if crv == "" || xB64 == "" {
		return nil, errors.New("incomplete OKP JWK")
	}
	x, err := b64Strict.DecodeString(xB64)
	if err != nil {
		return nil, fmt.Errorf("decode x: %w", err)
	}
	switch crv {
	case "Ed25519":
		if len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 key size: %d", len(x))
		}
		return ed25519.PublicKey(x), nil
	case "Ed448":
		if len(x) != ed448.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed448 key size: %d", len(x))
		}
		return ed448.PublicKey(x), nil
	default:
		return nil, fmt.Errorf("unsupported OKP curve %q", crv)
	}
}

// akpParams are the AKP algorithms this package knows (RFC 9964).
var akpParams = []struct {
	alg    string
	params mldsa.Parameters
}{
	{"ML-DSA-44", mldsa.MLDSA44()},
	{"ML-DSA-65", mldsa.MLDSA65()},
	{"ML-DSA-87", mldsa.MLDSA87()},
}

func parseAKP(jwk map[string]interface{}) (crypto.PublicKey, error) {
	alg, _ := jwk["alg"].(string)
	pubB64, _ := jwk["pub"].(string)
	if alg == "" || pubB64 == "" {
		return nil, errors.New("incomplete AKP JWK (alg and pub are required)")
	}
	for _, p := range akpParams {
		if p.alg != alg {
			continue
		}
		raw, err := b64Strict.DecodeString(pubB64)
		if err != nil {
			return nil, fmt.Errorf("decode pub: %w", err)
		}
		if len(raw) != p.params.PublicKeySize() {
			return nil, fmt.Errorf("invalid %s key size: %d", alg, len(raw))
		}
		pub, err := mldsa.NewPublicKey(p.params, raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s key: %w", alg, err)
		}
		return pub, nil
	}
	return nil, fmt.Errorf("unsupported AKP algorithm %q", alg)
}

// FromPublicKey returns the public JWK of pub, with the members a thumbprint
// needs and nothing else. It is the inverse of ParsePublicKey.
func FromPublicKey(pub crypto.PublicKey) (map[string]interface{}, error) {
	b64 := base64.RawURLEncoding.EncodeToString
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		crv := NameForCurve(k.Curve)
		if crv == "" {
			return nil, errors.New("unsupported EC curve")
		}
		x, y, err := ecCoordinates(k)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"kty": "EC", "crv": crv, "x": b64(x), "y": b64(y)}, nil
	case ed25519.PublicKey:
		return map[string]interface{}{"kty": "OKP", "crv": "Ed25519", "x": b64(k)}, nil
	case ed448.PublicKey:
		return map[string]interface{}{"kty": "OKP", "crv": "Ed448", "x": b64(k)}, nil
	case *mldsa.PublicKey:
		for _, p := range akpParams {
			if k.Parameters() == p.params {
				return map[string]interface{}{"kty": "AKP", "alg": p.alg, "pub": b64(k.Bytes())}, nil
			}
		}
	}
	return nil, fmt.Errorf("unsupported public key type %T", pub)
}

// ecCoordinates returns the fixed-width x and y coordinates of an EC key.
func ecCoordinates(k *ecdsa.PublicKey) (x, y []byte, err error) {
	size := (k.Curve.Params().BitSize + 7) / 8
	if k.X == nil || k.Y == nil { //nolint:staticcheck // SA1019: an incomplete key must not reach Bytes
		return nil, nil, errors.New("incomplete EC key")
	}
	if isBrainpool(k.Curve) {
		// As in BuildECPublicKeyFromCoordinates: Brainpool keys exist only
		// as coordinates.
		return k.X.FillBytes(make([]byte, size)), k.Y.FillBytes(make([]byte, size)), nil //nolint:staticcheck // SA1019: see above
	}
	point, err := k.Bytes() // 0x04 || X || Y
	if err != nil {
		return nil, nil, err
	}
	if len(point) != 1+2*size {
		return nil, nil, errors.New("unexpected EC point encoding")
	}
	return point[1 : 1+size], point[1+size:], nil
}

// ParseECPublicKey parses an EC public key from a JWK map. The curves
// accepted are those CurveForName knows, and the coordinates must be the
// curve's full width.
func ParseECPublicKey(jwk map[string]interface{}) (*ecdsa.PublicKey, error) {
	return parseEC(jwk, true)
}

func parseEC(jwk map[string]interface{}, fullWidth bool) (*ecdsa.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	if kty != "EC" {
		return nil, fmt.Errorf("unsupported key type: %s", kty)
	}

	crv, _ := jwk["crv"].(string)
	xB64, _ := jwk["x"].(string)
	yB64, _ := jwk["y"].(string)

	if crv == "" || xB64 == "" || yB64 == "" {
		return nil, errors.New("incomplete EC JWK")
	}

	curve := CurveForName(crv)
	if curve == nil {
		return nil, fmt.Errorf("unsupported curve %q", crv)
	}

	xBytes, err := b64Strict.DecodeString(xB64)
	if err != nil {
		return nil, fmt.Errorf("decode x: %w", err)
	}
	yBytes, err := b64Strict.DecodeString(yB64)
	if err != nil {
		return nil, fmt.Errorf("decode y: %w", err)
	}

	// A JWK coordinate is the full width of the curve (RFC 7518 §6.2.1.2).
	// One with a leading zero byte dropped is the same point under another
	// spelling, and so under another thumbprint: it is refused here unless
	// the caller asked for a published key (ParsePublishedPublicKey).
	size := (curve.Params().BitSize + 7) / 8
	if fullWidth && (len(xBytes) != size || len(yBytes) != size) {
		return nil, fmt.Errorf("EC JWK coordinates must be %d bytes for %s", size, crv)
	}

	pubKey, err := BuildECPublicKeyFromCoordinates(curve, xBytes, yBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid EC point: %w", err)
	}
	return pubKey, nil
}

// BuildECPublicKeyFromCoordinates builds an *ecdsa.PublicKey from decoded
// x/y coordinate bytes for the given curve, matching RFC 7518 §6.2.1.2's
// fixed-length encoding: shorter values (a leading zero byte omitted by
// some real-world producers) are left-padded to the curve's coordinate
// size, and anything longer is rejected outright - both to reject a
// malformed/adversarial JWK claiming an oversized coordinate and to bound
// the uncompressed-point allocation below to small curve-fixed constants.
// Works for every curve in this package's table; a Brainpool point is
// validated by the Brainpool library, which the standard library cannot do.
func BuildECPublicKeyFromCoordinates(curve elliptic.Curve, xBytes, yBytes []byte) (*ecdsa.PublicKey, error) {
	byteLen := (curve.Params().BitSize + 7) / 8
	if len(xBytes) > byteLen || len(yBytes) > byteLen {
		return nil, fmt.Errorf("coordinate too large: x=%d y=%d (expected <= %d)", len(xBytes), len(yBytes), byteLen)
	}

	for len(xBytes) < byteLen {
		xBytes = append([]byte{0}, xBytes...)
	}
	for len(yBytes) < byteLen {
		yBytes = append([]byte{0}, yBytes...)
	}

	if isBrainpool(curve) {
		// The standard library has no encoding for a Brainpool key, so it is
		// built from its coordinates and validated by the Brainpool library.
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)} //nolint:staticcheck // SA1019: no stdlib constructor for Brainpool keys
		if err := brainpool.ValidatePublicKey(pub); err != nil {
			return nil, err
		}
		return pub, nil
	}

	// SEC1 uncompressed point format (0x04 || X || Y) - RFC 7518 §6.2.1.2.
	uncompressed := make([]byte, 1+2*byteLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+byteLen], xBytes)
	copy(uncompressed[1+byteLen:], yBytes)

	return ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
}

// ecCurves is the one table of EC curves this package knows: the JWK crv
// name and the curve. Brainpool has no registered crv names; the ones here
// are those the gematik stack uses.
var ecCurves = []struct {
	name      string
	curve     elliptic.Curve
	brainpool bool
}{
	{"P-256", elliptic.P256(), false},
	{"P-384", elliptic.P384(), false},
	{"P-521", elliptic.P521(), false},
	{"BP-384", brainpool.P384r1(), true},
	{"BP-512", brainpool.P512r1(), true},
}

func isBrainpool(curve elliptic.Curve) bool {
	for _, c := range ecCurves {
		if c.curve == curve {
			return c.brainpool
		}
	}
	return false
}

// CurveForName returns the elliptic curve for the given JWK crv name, or nil
// for a curve this package does not know.
func CurveForName(name string) elliptic.Curve {
	for _, c := range ecCurves {
		if c.name == name {
			return c.curve
		}
	}
	return nil
}

// NameForCurve returns the JWK crv name of curve, or "" for a curve this
// package does not know.
func NameForCurve(curve elliptic.Curve) string {
	for _, c := range ecCurves {
		if c.curve == curve {
			return c.name
		}
	}
	return ""
}
