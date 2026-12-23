package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

// ErrPrivateDataOwnership is returned when an uploaded private-data container
// cannot be shown to belong to the user it would be stored for. Handlers map
// it to HTTP 422 with PrivateDataOwnershipErrorCode (distinct from the 412 ETag
// conflict).
var ErrPrivateDataOwnership = errors.New("private data does not belong to user")

// PrivateDataOwnershipErrorCode is the stable machine-readable error code
// sent to clients alongside HTTP 422 for ErrPrivateDataOwnership.
const PrivateDataOwnershipErrorCode = "private_data_ownership"

// taggedBinaryKey is the key of the tagged binary representation
// {"$b64u": "<base64url-no-padding>"} used by the privatedata container.
const taggedBinaryKey = "$b64u"

func ownershipError(reason string) error {
	return fmt.Errorf("%w: %s", ErrPrivateDataOwnership, reason)
}

// Guards against storing one account's data for another, e.g. through a client
// bug with several accounts on one device. Contents are never logged.
func validatePrivateDataUser(logger *zap.Logger, userID domain.UserID, data []byte) error {
	err := checkPrivateDataUser(userID, data)
	if err != nil && logger != nil {
		logger.Warn("Private data rejected",
			zap.String("user_id", userID.String()),
			zap.String("reason", err.Error()))
	}
	return err
}

func checkPrivateDataUser(userID domain.UserID, data []byte) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return ownershipError("container is not a JSON object")
	}
	var id string
	if err := json.Unmarshal(obj["userId"], &id); err != nil {
		return ownershipError("userId missing or not a string")
	}
	if id != userID.String() {
		return ownershipError("userId does not match the user")
	}
	var ciphertext map[string]string
	if err := json.Unmarshal(obj["ciphertext"], &ciphertext); err != nil || len(ciphertext) != 1 {
		return ownershipError("ciphertext is not tagged binary")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(ciphertext[taggedBinaryKey], "="))
	if err != nil || len(raw) == 0 {
		return ownershipError("ciphertext is empty or not valid base64url")
	}
	return nil
}
