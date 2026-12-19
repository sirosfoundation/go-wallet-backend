package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

func TestHandlers_FinishAddPasskey(t *testing.T) {
	t.Run("appends the credential and leaves private data untouched", func(t *testing.T) {
		h, router, user, body := preparePasskeyFinish(t)
		beforeData, beforeEtag := storedPrivateData(t, h, user)

		w := postJSON(router, "/passkeys/finish", body, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Empty(t, w.Header().Get("X-Private-Data-ETag"))

		var resp map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		u, err := h.services.User.GetUserByID(context.Background(), user.UUID)
		require.NoError(t, err)
		require.Len(t, u.WebauthnCredentials, 2)
		assert.Equal(t, u.WebauthnCredentials[1].ID, resp["credentialId"])

		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
	})

	t.Run("ignores X-Private-Data-If-Match", func(t *testing.T) {
		_, router, _, body := preparePasskeyFinish(t)
		w := postJSON(router, "/passkeys/finish", body, map[string]string{"X-Private-Data-If-Match": "wrong"})
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}

func TestHandlers_DeletePasskey(t *testing.T) {
	t.Run("removes the credential and leaves private data untouched", func(t *testing.T) {
		h, router, user := preparePasskeyDelete(t, true)
		beforeData, beforeEtag := storedPrivateData(t, h, user)

		w := deletePasskey(router, testCredID("1"))
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		assert.Empty(t, w.Header().Get("X-Private-Data-ETag"))

		u, err := h.services.User.GetUserByID(context.Background(), user.UUID)
		require.NoError(t, err)
		require.Len(t, u.WebauthnCredentials, 1)
		assert.Equal(t, testCredID("2"), u.WebauthnCredentials[0].ID)

		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
	})

	t.Run("last credential is 409", func(t *testing.T) {
		h, router, user := preparePasskeyDelete(t, false)
		w := deletePasskey(router, testCredID("1"))
		assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		u, _ := h.services.User.GetUserByID(context.Background(), user.UUID)
		assert.Len(t, u.WebauthnCredentials, 1)
	})

	t.Run("unknown credential is 404", func(t *testing.T) {
		_, router, _ := preparePasskeyDelete(t, true)
		w := deletePasskey(router, testCredID("unknown"))
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	})
}

func preparePasskeyFinish(t *testing.T) (*Handlers, *gin.Engine, *domain.User, []byte) {
	t.Helper()
	h, router, user := setupTestHandlersWithUser(t)
	router.POST("/passkeys/finish", authMiddlewareForUser(user), h.FinishAddPasskey)

	begin, err := h.services.WebAuthn.BeginAddCredential(context.Background(), user.UUID, "")
	require.NoError(t, err)
	raw, err := json.Marshal(begin.CreateOptions)
	require.NoError(t, err)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	require.NoError(t, err)

	rp := virtualwebauthn.RelyingParty{ID: "localhost", Name: "Test Wallet", Origin: "http://localhost:8080"}
	auth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	resp := virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *opts)
	body, err := json.Marshal(map[string]any{
		"challengeId": begin.ChallengeID,
		"credential":  json.RawMessage(resp),
	})
	require.NoError(t, err)
	return h, router, user, body
}

func preparePasskeyDelete(t *testing.T, withSecond bool) (*Handlers, *gin.Engine, *domain.User) {
	t.Helper()
	h, router, user := setupTestHandlersWithUser(t)
	if withSecond {
		_, err := h.store.Users().Modify(context.Background(), user.UUID, func(u *domain.User) error {
			u.WebauthnCredentials = append(u.WebauthnCredentials, domain.WebauthnCredential{ID: testCredID("2"), CredentialID: []byte("cred-2")})
			return nil
		})
		require.NoError(t, err)
	}
	router.DELETE("/passkeys/:id", authMiddlewareForUser(user), h.DeletePasskey)
	return h, router, user
}

func deletePasskey(router *gin.Engine, id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/passkeys/"+id, nil))
	return w
}
