package sigalg

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/cloudflare/circl/sign/ed448"
)

// oidEd448 is id-Ed448 (RFC 8410).
var oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

// CertificatePublicKey returns the subject public key of cert. crypto/x509
// leaves PublicKey nil for a key type it does not know; of those, an Ed448
// key is read here from the certificate's SubjectPublicKeyInfo. A
// certificate on a Brainpool curve does not parse in crypto/x509 at all.
func CertificatePublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert.PublicKey != nil {
		return cert.PublicKey, nil
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("certificate public key: malformed SubjectPublicKeyInfo")
	}
	if spki.Algorithm.Algorithm.Equal(oidEd448) {
		// RFC 8410 section 3: the parameters are absent, the key is the
		// 57-byte public key with no unused bits.
		if len(spki.Algorithm.Parameters.FullBytes) != 0 || spki.Key.BitLength != 8*ed448.PublicKeySize {
			return nil, errors.New("certificate public key: malformed Ed448 key")
		}
		return ed448.PublicKey(append([]byte(nil), spki.Key.Bytes...)), nil
	}
	return nil, errors.New("certificate public key: unsupported key type " + spki.Algorithm.Algorithm.String())
}
