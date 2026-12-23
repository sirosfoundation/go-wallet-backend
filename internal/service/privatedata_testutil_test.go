package service

import (
	"encoding/base64"
	"encoding/json"
)

// testCredID returns a stored-format (base64url, no padding) credential ID
// derived from a label.
func testCredID(label string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("cred-" + label))
}

func testPrivateDataContainer(userID string) []byte {
	b, err := json.Marshal(map[string]any{
		"userId":     userID,
		"ciphertext": map[string]string{"$b64u": "Y2lwaGVydGV4dA"},
	})
	if err != nil {
		panic(err)
	}
	return b
}

// testBrokenEnvelopes returns, per case, a builder for a container that names
// the right user but is otherwise malformed.
func testBrokenEnvelopes() map[string]func(string) []byte {
	return map[string]func(string) []byte{
		"not JSON":           func(string) []byte { return []byte("opaque") },
		"JSON null":          func(string) []byte { return []byte("null") },
		"userId missing":     func(string) []byte { return []byte(`{"ciphertext":{"$b64u":"Y2lwaGVydGV4dA"}}`) },
		"ciphertext missing": func(id string) []byte { return []byte(`{"userId":"` + id + `"}`) },
		"ciphertext empty":   func(id string) []byte { return []byte(`{"userId":"` + id + `","ciphertext":{"$b64u":""}}`) },
		"ciphertext untagged": func(id string) []byte {
			return []byte(`{"userId":"` + id + `","ciphertext":"Y2lwaGVydGV4dA"}`)
		},
	}
}
