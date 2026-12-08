// Package taggedbinary provides utilities for handling tagged binary encoding.
// This encoding is used by the wallet-frontend to represent binary data in JSON.
// Binary data (Uint8Array/ArrayBuffer) is encoded as {"$b64u": "base64url-string"}.
package taggedbinary

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
)

const tagKey = "$b64u"

// DecodeJSON transforms a JSON object with tagged binary values into plain base64url strings.
// Input:  {"rawId": {"$b64u": "SGVsbG8"}, "name": "test"}
// Output: {"rawId": "SGVsbG8", "name": "test"}
func DecodeJSON(data []byte) ([]byte, error) {
	var obj interface{}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON: %w", err)
	}

	decoded := decodeValue(obj)

	result, err := json.Marshal(decoded)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal decoded JSON: %w", err)
	}

	return result, nil
}

// decodeValue recursively processes a JSON value, converting tagged binary to plain strings.
func decodeValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		// Check if this is a tagged binary object
		if b64u, ok := val[tagKey]; ok && len(val) == 1 {
			// This is a tagged binary value, return just the base64url string
			if str, ok := b64u.(string); ok {
				return str
			}
		}
		// Regular object - recursively decode all values
		result := make(map[string]interface{}, len(val))
		for k, v := range val {
			result[k] = decodeValue(v)
		}
		return result

	case []interface{}:
		// Array - recursively decode all elements
		result := make([]interface{}, len(val))
		for i, v := range val {
			result[i] = decodeValue(v)
		}
		return result

	default:
		// Primitive value - return as-is
		return val
	}
}

// EncodeJSON transforms a JSON object with plain base64url binary strings into tagged binary format.
// This is the inverse of DecodeJSON.
// Note: This only encodes fields that are known to contain binary data (specified in binaryFields).
// Input:  {"rawId": "SGVsbG8", "name": "test"} with binaryFields=["rawId"]
// Output: {"rawId": {"$b64u": "SGVsbG8"}, "name": "test"}
func EncodeJSON(data []byte, binaryFields map[string]bool) ([]byte, error) {
	var obj interface{}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON: %w", err)
	}

	encoded := encodeValue(obj, binaryFields, "")

	result, err := json.Marshal(encoded)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal encoded JSON: %w", err)
	}

	return result, nil
}

// encodeValue recursively processes a JSON value, converting specified fields to tagged binary.
func encodeValue(v interface{}, binaryFields map[string]bool, path string) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(val))
		for k, v := range val {
			fieldPath := k
			if path != "" {
				fieldPath = path + "." + k
			}
			result[k] = encodeValue(v, binaryFields, fieldPath)
		}
		return result

	case []interface{}:
		result := make([]interface{}, len(val))
		for i, v := range val {
			result[i] = encodeValue(v, binaryFields, path)
		}
		return result

	case string:
		// Check if this field should be encoded as tagged binary
		if binaryFields[path] {
			return map[string]interface{}{tagKey: val}
		}
		return val

	default:
		return val
	}
}

// TransformReader wraps a reader and transforms tagged binary on the fly.
type TransformReader struct {
	data   []byte
	offset int
}

// NewTransformReader creates a TransformReader that decodes tagged binary from the given data.
func NewTransformReader(data []byte) (*TransformReader, error) {
	decoded, err := DecodeJSON(data)
	if err != nil {
		return nil, err
	}
	return &TransformReader{data: decoded}, nil
}

// Read implements io.Reader.
func (r *TransformReader) Read(p []byte) (n int, err error) {
	if r.offset >= len(r.data) {
		return 0, fmt.Errorf("EOF")
	}
	n = copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

// MustDecodeJSON is like DecodeJSON but returns the original data if decoding fails.
// This is useful when you want to gracefully handle both tagged and non-tagged formats.
func MustDecodeJSON(data []byte) []byte {
	decoded, err := DecodeJSON(data)
	if err != nil {
		return data
	}
	return decoded
}

// IsTaggedBinary checks if the JSON data contains tagged binary format.
func IsTaggedBinary(data []byte) bool {
	return bytes.Contains(data, []byte(`"$b64u"`))
}

// TaggedBytes wraps a byte slice to marshal as tagged binary format.
// When serialized to JSON, it produces {"$b64u": "base64url-encoded"}.
type TaggedBytes []byte

// MarshalJSON implements json.Marshaler for TaggedBytes.
func (t TaggedBytes) MarshalJSON() ([]byte, error) {
	if t == nil {
		return []byte("null"), nil
	}
	// Encode to base64url (no padding)
	encoded := base64.RawURLEncoding.EncodeToString(t)
	return json.Marshal(map[string]string{tagKey: encoded})
}

// WriteJSON writes the MarshalJSON form of t to w, encoding the bytes as a
// stream instead of building the encoded value in memory.
func (t TaggedBytes) WriteJSON(w io.Writer) error {
	if t == nil {
		_, err := io.WriteString(w, "null")
		return err
	}
	if _, err := io.WriteString(w, `{"`+tagKey+`":"`); err != nil {
		return err
	}
	enc := base64.NewEncoder(base64.RawURLEncoding, w)
	if _, err := enc.Write(t); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	_, err := io.WriteString(w, `"}`)
	return err
}

// jsonSpace is the whitespace JSON allows between tokens.
const jsonSpace = " \t\r\n"

// isBase64URLText reports whether b holds only base64url characters and padding.
func isBase64URLText(b []byte) bool {
	for _, c := range b {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '=':
		default:
			return false
		}
	}
	return true
}

// taggedPayload returns the encoded value of data when data is exactly the
// JSON object {"$b64u":"<value>"} and the value holds only base64url
// characters and padding. The result aliases data.
func taggedPayload(data []byte) ([]byte, bool) {
	rest := bytes.Trim(data, jsonSpace)
	for _, tok := range []string{"{", `"` + tagKey + `"`, ":", `"`} {
		if !bytes.HasPrefix(rest, []byte(tok)) {
			return nil, false
		}
		rest = rest[len(tok):]
		if tok != `"` {
			rest = bytes.TrimLeft(rest, jsonSpace)
		}
	}
	if !bytes.HasSuffix(rest, []byte("}")) {
		return nil, false
	}
	rest = bytes.TrimRight(rest[:len(rest)-1], jsonSpace)
	if !bytes.HasSuffix(rest, []byte(`"`)) {
		return nil, false
	}
	payload := rest[:len(rest)-1]
	if !isBase64URLText(payload) {
		return nil, false
	}
	return payload, true
}

// decodeBase64URL decodes src as base64url, without or with padding.
func decodeBase64URL(src []byte) ([]byte, error) {
	dst := make([]byte, base64.RawURLEncoding.DecodedLen(len(src)))
	n, err := base64.RawURLEncoding.Decode(dst, src)
	if err != nil {
		// Try with padding
		n, err = base64.URLEncoding.Decode(dst, src)
		if err != nil {
			return nil, fmt.Errorf("failed to decode base64url: %w", err)
		}
	}
	return dst[:n], nil
}

// UnmarshalJSON implements json.Unmarshaler for TaggedBytes.
func (t *TaggedBytes) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		*t = nil
		return nil
	}

	// The common form is decoded straight from data.
	if payload, ok := taggedPayload(data); ok {
		decoded, err := decodeBase64URL(payload)
		if err != nil {
			return err
		}
		*t = decoded
		return nil
	}

	// Try tagged format first
	var tagged map[string]string
	if err := json.Unmarshal(data, &tagged); err == nil {
		if b64u, ok := tagged[tagKey]; ok {
			decoded, err := base64.RawURLEncoding.DecodeString(b64u)
			if err != nil {
				// Try with padding
				decoded, err = base64.URLEncoding.DecodeString(b64u)
				if err != nil {
					return fmt.Errorf("failed to decode base64url: %w", err)
				}
			}
			*t = decoded
			return nil
		}
	}

	// Try plain base64 string
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		decoded, err := base64.RawURLEncoding.DecodeString(str)
		if err != nil {
			// Try with padding
			decoded, err = base64.URLEncoding.DecodeString(str)
			if err != nil {
				// Try standard base64
				decoded, err = base64.StdEncoding.DecodeString(str)
				if err != nil {
					return fmt.Errorf("failed to decode base64: %w", err)
				}
			}
		}
		*t = decoded
		return nil
	}

	return fmt.Errorf("invalid tagged bytes format")
}
