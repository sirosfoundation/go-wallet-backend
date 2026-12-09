package service

import (
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
)

// COSE key types (RFC 9052 §7, RFC 9964 §8.1.2).
const (
	coseKtyOKP = 1
	coseKtyEC2 = 2
	coseKtyAKP = 7
)

// coseCurves maps COSE elliptic curve identifiers to JWK crv names, for both
// EC2 and OKP keys. A further curve is one more entry.
var coseCurves = map[int64]struct {
	kty int64
	crv string
}{
	1:   {coseKtyEC2, "P-256"},
	2:   {coseKtyEC2, "P-384"},
	3:   {coseKtyEC2, "P-521"},
	6:   {coseKtyOKP, "Ed25519"},
	7:   {coseKtyOKP, "Ed448"},
	258: {coseKtyEC2, "BP-384"},
	259: {coseKtyEC2, "BP-512"},
}

// coseFullySpecified are the RFC 9864 identifiers that name one algorithm of
// the table each, accepted next to the identifier the table carries.
var coseFullySpecified = map[int64]string{
	-9:  "ES256",   // ESP256
	-51: "ES384",   // ESP384
	-52: "ES512",   // ESP512
	-19: "Ed25519", // Ed25519
}

// coseImpliedCurve is the COSE curve each fully specified identifier names.
var coseImpliedCurve = map[int64]int64{
	-9:  1, // ESP256: P-256
	-51: 2, // ESP384: P-384
	-52: 3, // ESP512: P-521
	-19: 6, // Ed25519
	-53: 7, // Ed448
}

// coseEdDSA is the generic EdDSA identifier.
const coseEdDSA = -8

// coseCredentialKey is a COSE_Key read as a public JWK, with the key it holds
// and the algorithm that key signs with.
type coseCredentialKey struct {
	JWK map[string]interface{}
	Key crypto.PublicKey
	Alg *sigalg.Algorithm
}

// parseCOSECredentialKey reads a COSE_Key of any kind in the sigalg table. The
// key is validated the way a JWK of the same key is, so the thumbprint of the
// result is the one that key has as a JWK. The algorithm the COSE key names
// must be its key's own: one of a different curve, parameter set or kind is
// refused.
func parseCOSECredentialKey(raw []byte) (*coseCredentialKey, error) {
	var head struct {
		Kty int64 `cbor:"1,keyasint"`
		Alg int64 `cbor:"3,keyasint"`
	}
	if err := webauthncbor.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("decode COSE key: %w", err)
	}
	var m map[string]interface{}
	var err error
	switch head.Kty {
	case coseKtyEC2, coseKtyOKP:
		m, err = coseCurveKeyJWK(raw, head.Kty, head.Alg)
	case coseKtyAKP:
		m, err = coseAKPKeyJWK(raw, head.Alg)
	default:
		err = fmt.Errorf("unsupported COSE key type %d", head.Kty)
	}
	if err != nil {
		return nil, err
	}

	pub, err := jwk.ParsePublicKey(m)
	if err != nil {
		return nil, err
	}
	alg, ok := sigalg.ForKey(pub)
	if !ok {
		return nil, errors.New("no signature algorithm for the COSE key")
	}
	// An Edwards key may name the generic EdDSA algorithm (RFC 9053 §2.2),
	// which its curve then specifies, or its own fully-specified one.
	named := head.Alg == alg.COSE ||
		(head.Kty == coseKtyOKP && head.Alg == coseEdDSA) ||
		coseFullySpecified[head.Alg] == alg.Name
	if !named {
		return nil, fmt.Errorf("COSE key algorithm %d does not match its key (%s)", head.Alg, alg.Name)
	}
	return &coseCredentialKey{JWK: m, Key: pub, Alg: alg}, nil
}

// coseCurveKeyJWK reads an EC2 or OKP COSE_Key as a JWK.
//
// The crv parameter may be left out when alg is a fully specified identifier,
// which names the curve itself (RFC 9864); the generic identifiers (ES256,
// EdDSA, ...) do not, and need it.
func coseCurveKeyJWK(raw []byte, kty, alg int64) (map[string]interface{}, error) {
	var k struct {
		Crv int64  `cbor:"-1,keyasint"`
		X   []byte `cbor:"-2,keyasint"`
		Y   []byte `cbor:"-3,keyasint,omitempty"`
	}
	if err := webauthncbor.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("decode COSE key: %w", err)
	}
	if k.Crv == 0 {
		implied, ok := coseImpliedCurve[alg]
		if !ok {
			return nil, fmt.Errorf("COSE key names no curve and algorithm %d does not imply one", alg)
		}
		k.Crv = implied
	}
	curve, ok := coseCurves[k.Crv]
	if !ok || curve.kty != kty {
		return nil, fmt.Errorf("unsupported COSE curve %d for key type %d", k.Crv, kty)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	if kty == coseKtyOKP {
		return map[string]interface{}{"kty": "OKP", "crv": curve.crv, "x": b64(k.X)}, nil
	}
	// A JWK coordinate has the curve's full width (RFC 7518 §6.2.1.2); a
	// shorter one would give another thumbprint.
	size := (jwk.CurveForName(curve.crv).Params().BitSize + 7) / 8
	if len(k.X) != size || len(k.Y) != size {
		return nil, fmt.Errorf("COSE key coordinates are not %d bytes for %s", size, curve.crv)
	}
	return map[string]interface{}{"kty": "EC", "crv": curve.crv, "x": b64(k.X), "y": b64(k.Y)}, nil
}

// coseAKPKeyJWK reads an AKP COSE_Key naming algorithm alg as a JWK.
func coseAKPKeyJWK(raw []byte, alg int64) (map[string]interface{}, error) {
	var k struct {
		Pub []byte `cbor:"-1,keyasint"`
	}
	if err := webauthncbor.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("decode COSE key: %w", err)
	}
	a, ok := sigalg.ByCOSE(alg)
	if !ok {
		return nil, fmt.Errorf("unsupported AKP algorithm %d", alg)
	}
	return map[string]interface{}{"kty": "AKP", "alg": a.Name, "pub": base64.RawURLEncoding.EncodeToString(k.Pub)}, nil
}
