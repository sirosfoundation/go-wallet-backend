// Package sigalg is the one table of signature algorithms this backend knows.
//
// Every use of a key (the WIA proof of possession, the wallet provider's own
// signatures, attested keys, passkeys, JWTs checked for trust) takes a Set of
// the algorithms it accepts, so that uses are configured independently: a
// hardware instance key on P-256 can sit next to a WIA signed with ML-DSA.
//
// An algorithm is data: its names, the kind of key it needs, and how to sign
// and verify with it. Nothing outside this package assumes a curve, a hash or
// a signature length. Supporting another algorithm is one more entry in all.
package sigalg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/gematik/zero-lab/go/brainpool"
)

// Algorithm is one signature algorithm.
type Algorithm struct {
	// Name identifies the algorithm in configuration. It is the JWS "alg"
	// value this backend writes when it signs with the algorithm, except
	// where JWS says otherwise.
	Name string
	// JWS is the "alg" header value written when signing.
	JWS string
	// Accept lists the "alg" header values under which a signature by this
	// algorithm is accepted.
	Accept []string
	// COSE is the COSE algorithm identifier, 0 when there is none.
	COSE int64
	// Registered reports whether the JWS name is in the IANA JOSE registry.
	// Algorithms that are not registered are never in the default Set.
	Registered bool
	// SoftwareSigning reports whether an in-memory private key may sign. It
	// is false where the only implementation is not constant time; such an
	// algorithm signs through a hardware-backed crypto.Signer only.
	SoftwareSigning bool

	hash   crypto.Hash // 0: the message itself is signed
	keyOK  func(pub crypto.PublicKey) bool
	verify func(pub crypto.PublicKey, input, sig []byte) bool
	// toJWS converts what crypto.Signer.Sign returns to the JWS signature.
	toJWS func(sig []byte) ([]byte, error)
	// opts is passed to crypto.Signer.Sign.
	opts crypto.SignerOpts
}

func (a *Algorithm) String() string { return a.Name }

// KeyOK reports whether pub is a key this algorithm signs with.
func (a *Algorithm) KeyOK(pub crypto.PublicKey) bool { return a.keyOK(pub) }

// Verify checks a JWS-form signature over input.
func (a *Algorithm) Verify(pub crypto.PublicKey, input, sig []byte) error {
	if !a.keyOK(pub) {
		return fmt.Errorf("key of type %T does not match %s", pub, a.Name)
	}
	if !a.verify(pub, a.digest(input), sig) {
		return fmt.Errorf("%s signature is invalid", a.Name)
	}
	return nil
}

// Sign signs input with signer and returns the JWS-form signature. The
// signer's key must be one the algorithm signs with.
func (a *Algorithm) Sign(signer crypto.Signer, input []byte) ([]byte, error) {
	if signer == nil || !a.keyOK(signer.Public()) {
		return nil, fmt.Errorf("signer key does not match %s", a.Name)
	}
	if !a.SoftwareSigning && isSoftwareKey(signer) {
		return nil, fmt.Errorf("%s signs with a hardware-backed key only", a.Name)
	}
	sig, err := signer.Sign(rand.Reader, a.digest(input), a.opts)
	if err != nil {
		return nil, fmt.Errorf("crypto.Signer.Sign: %w", err)
	}
	return a.toJWS(sig)
}

func (a *Algorithm) digest(input []byte) []byte {
	if a.hash == 0 {
		return input
	}
	h := a.hash.New()
	h.Write(input)
	return h.Sum(nil)
}

// isSoftwareKey reports whether signer holds its private key in memory.
func isSoftwareKey(signer crypto.Signer) bool {
	switch signer.(type) {
	case *ecdsa.PrivateKey, ed25519.PrivateKey, ed448.PrivateKey, *mldsa.PrivateKey:
		return true
	}
	return false
}

// all is the table. Order is the order of the default Set.
var all = []*Algorithm{
	ecdsaAlg("ES256", -7, elliptic.P256(), crypto.SHA256, true),
	ecdsaAlg("ES384", -35, elliptic.P384(), crypto.SHA384, true),
	ecdsaAlg("ES512", -36, elliptic.P521(), crypto.SHA512, true),
	{
		// RFC 8037 "EdDSA" is what deployed verifiers expect for Ed25519;
		// the fully-specified RFC 9864 name is accepted as well.
		Name: "Ed25519", JWS: "EdDSA", Accept: []string{"EdDSA", "Ed25519"}, COSE: -8,
		Registered: true, SoftwareSigning: true, opts: crypto.Hash(0),
		keyOK: func(pub crypto.PublicKey) bool {
			k, ok := pub.(ed25519.PublicKey)
			return ok && len(k) == ed25519.PublicKeySize
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			k, ok := pub.(ed25519.PublicKey)
			return ok && ed25519.Verify(k, input, sig)
		},
		toJWS: fixedSize(ed25519.SignatureSize),
	},
	{
		// Ed448 is accepted under its fully-specified name only: "EdDSA"
		// does not say which curve signed.
		Name: "Ed448", JWS: "Ed448", Accept: []string{"Ed448"}, COSE: -53,
		Registered: true, SoftwareSigning: true, opts: crypto.Hash(0),
		keyOK: func(pub crypto.PublicKey) bool {
			k, ok := pub.(ed448.PublicKey)
			return ok && len(k) == ed448.PublicKeySize
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			k, ok := pub.(ed448.PublicKey)
			return ok && ed448.Verify(k, input, sig, "")
		},
		toJWS: fixedSize(ed448.SignatureSize),
	},
	mldsaAlg("ML-DSA-44", -48, mldsa.MLDSA44()),
	mldsaAlg("ML-DSA-65", -49, mldsa.MLDSA65()),
	mldsaAlg("ML-DSA-87", -50, mldsa.MLDSA87()),
	// Brainpool has COSE identifiers (RFC 9864) and no registered JWS names;
	// the names here are the ones the gematik stack uses.
	brainpoolAlg("BP384R1", -267, brainpool.P384r1(), crypto.SHA384),
	brainpoolAlg("BP512R1", -268, brainpool.P512r1(), crypto.SHA512),
}

func ecdsaAlg(name string, cose int64, curve elliptic.Curve, hash crypto.Hash, registered bool) *Algorithm {
	size := (curve.Params().BitSize + 7) / 8
	return &Algorithm{
		Name: name, JWS: name, Accept: []string{name}, COSE: cose,
		Registered: registered, SoftwareSigning: registered, hash: hash, opts: hash,
		keyOK: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*ecdsa.PublicKey)
			return ok && k.Curve == curve
		},
		verify: func(pub crypto.PublicKey, digest, sig []byte) bool {
			if len(sig) != 2*size {
				return false
			}
			r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
			k, ok := pub.(*ecdsa.PublicKey)
			return ok && ecdsa.Verify(k, digest, r, s)
		},
		toJWS: func(der []byte) ([]byte, error) { return ECDSADERToRaw(der, size) },
	}
}

func brainpoolAlg(name string, cose int64, curve elliptic.Curve, hash crypto.Hash) *Algorithm {
	return ecdsaAlg(name, cose, curve, hash, false)
}

func mldsaAlg(name string, cose int64, params mldsa.Parameters) *Algorithm {
	return &Algorithm{
		Name: name, JWS: name, Accept: []string{name}, COSE: cose,
		Registered: true, SoftwareSigning: true, opts: &mldsa.Options{},
		keyOK: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*mldsa.PublicKey)
			return ok && k != nil && k.Parameters() == params
		},
		verify: func(pub crypto.PublicKey, input, sig []byte) bool {
			k, ok := pub.(*mldsa.PublicKey)
			return ok && mldsa.Verify(k, input, sig, nil) == nil
		},
		toJWS: fixedSize(params.SignatureSize()),
	}
}

func fixedSize(size int) func([]byte) ([]byte, error) {
	return func(sig []byte) ([]byte, error) {
		if len(sig) != size {
			return nil, fmt.Errorf("signature is %d bytes, expected %d", len(sig), size)
		}
		return sig, nil
	}
}

// ECDSADERToRaw converts an ASN.1 DER ECDSA signature, as crypto.Signer
// returns it, to the fixed-width r||s form of RFC 7518 §3.4.
func ECDSADERToRaw(der []byte, size int) ([]byte, error) {
	var seq struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return nil, fmt.Errorf("parse ASN.1 signature: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after ASN.1 signature")
	}
	r, s := seq.R, seq.S
	if r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 || len(r.Bytes()) > size || len(s.Bytes()) > size {
		return nil, fmt.Errorf("ECDSA signature does not fit %d-byte coordinates", size)
	}
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])
	return out, nil
}

// All returns every algorithm, in table order.
func All() []*Algorithm { return append([]*Algorithm(nil), all...) }

// ByName returns the algorithm with the given configuration name.
func ByName(name string) (*Algorithm, bool) {
	for _, a := range all {
		if a.Name == name {
			return a, true
		}
	}
	return nil, false
}

// ByCOSE returns the algorithm with the given COSE identifier.
func ByCOSE(id int64) (*Algorithm, bool) {
	for _, a := range all {
		if a.COSE == id && id != 0 {
			return a, true
		}
	}
	return nil, false
}

// ForKey returns the algorithm that signs with pub: each kind of key has
// exactly one.
func ForKey(pub crypto.PublicKey) (*Algorithm, bool) {
	for _, a := range all {
		if a.keyOK(pub) {
			return a, true
		}
	}
	return nil, false
}

// ForJWS returns the algorithm a JWS with header value alg and key pub was
// signed with. The key decides: alg must be a name that algorithm is accepted
// under, so an algorithm is never applied to a key of another kind or curve.
func ForJWS(alg string, pub crypto.PublicKey) (*Algorithm, error) {
	a, ok := ForKey(pub)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", pub)
	}
	for _, name := range a.Accept {
		if name == alg {
			return a, nil
		}
	}
	return nil, fmt.Errorf("alg %q does not match the key (expected %s)", alg, strings.Join(a.Accept, " or "))
}

// Set is an ordered list of algorithms one use of keys accepts. The zero Set
// accepts nothing.
type Set struct{ algs []*Algorithm }

// DefaultSet is every algorithm with an IANA-registered JWS name.
func DefaultSet() Set {
	var s Set
	for _, a := range all {
		if a.Registered {
			s.algs = append(s.algs, a)
		}
	}
	return s
}

// NewSet returns the Set of the named algorithms, in the given order. It
// refuses a name that is not in the table, and a name given twice.
func NewSet(names ...string) (Set, error) {
	var s Set
	for _, name := range names {
		a, ok := ByName(name)
		if !ok {
			return Set{}, fmt.Errorf("unknown signature algorithm %q (known: %s)", name, strings.Join(Names(all), ", "))
		}
		if s.Has(a) {
			return Set{}, fmt.Errorf("signature algorithm %q listed twice", name)
		}
		s.algs = append(s.algs, a)
	}
	return s, nil
}

// SetOrDefault is NewSet, with DefaultSet for an empty list: what a
// configuration key that was left unset means.
func SetOrDefault(names []string) (Set, error) {
	if len(names) == 0 {
		return DefaultSet(), nil
	}
	return NewSet(names...)
}

// MustSet is NewSet for names known at compile time.
func MustSet(names ...string) Set {
	s, err := NewSet(names...)
	if err != nil {
		panic(err)
	}
	return s
}

// Has reports whether a is in the Set.
func (s Set) Has(a *Algorithm) bool {
	for _, x := range s.algs {
		if x == a {
			return true
		}
	}
	return false
}

// Algorithms returns the Set's algorithms in order.
func (s Set) Algorithms() []*Algorithm { return append([]*Algorithm(nil), s.algs...) }

// JWSNames returns every "alg" header value the Set accepts.
func (s Set) JWSNames() []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range s.algs {
		for _, n := range a.Accept {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// Names returns the configuration names of algs.
func Names(algs []*Algorithm) []string {
	out := make([]string, len(algs))
	for i, a := range algs {
		out[i] = a.Name
	}
	return out
}

// AcceptKey returns the algorithm of pub when the Set accepts it.
func (s Set) AcceptKey(pub crypto.PublicKey) (*Algorithm, error) {
	a, ok := ForKey(pub)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", pub)
	}
	if !s.Has(a) {
		return nil, fmt.Errorf("%s keys are not accepted here", a.Name)
	}
	return a, nil
}

// Verify checks a JWS signature: alg must be a name of the key's own
// algorithm, that algorithm must be in the Set, and the signature must verify.
func (s Set) Verify(alg string, pub crypto.PublicKey, input, sig []byte) error {
	a, err := ForJWS(alg, pub)
	if err != nil {
		return err
	}
	if !s.Has(a) {
		return fmt.Errorf("%s is not accepted here", a.Name)
	}
	return a.Verify(pub, input, sig)
}
