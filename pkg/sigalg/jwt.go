package sigalg

import (
	"crypto"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// jwtMethod makes an "alg" value golang-jwt does not implement usable with
// it. The key decides which algorithm runs, so the method cannot be applied
// to a key of another kind.
type jwtMethod struct{ alg string }

func (m jwtMethod) Alg() string { return m.alg }

func (m jwtMethod) Verify(signingString string, sig []byte, key any) error {
	a, err := ForJWS(m.alg, key)
	if err != nil {
		return err
	}
	return a.Verify(key, []byte(signingString), sig)
}

func (m jwtMethod) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key is not a crypto.Signer")
	}
	a, err := ForJWS(m.alg, signer.Public())
	if err != nil {
		return nil, err
	}
	return a.Sign(signer, []byte(signingString))
}

// Every "alg" value in the table that golang-jwt does not implement itself is
// registered with it, so jwt.Parse resolves it. Values it does implement
// (ES256, ES384, ES512, EdDSA) keep its own methods.
func init() {
	for _, a := range all {
		for _, name := range a.Accept {
			if jwt.GetSigningMethod(name) != nil {
				continue
			}
			m := jwtMethod{alg: name}
			jwt.RegisterSigningMethod(name, func() jwt.SigningMethod { return m })
		}
	}
}
