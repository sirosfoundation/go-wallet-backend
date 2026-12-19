package api

import (
	"bytes"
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
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/pkg/taggedbinary"
)

func TestHandlers_UpdatePrivateData_Ownership(t *testing.T) {
	post := func(t *testing.T, body func(*domain.User) []byte, hdr map[string]string) (*httptest.ResponseRecorder, *Handlers, *domain.User) {
		h, router, user := setupTestHandlersWithUser(t)
		router.POST("/private-data", authMiddlewareForUser(user), h.UpdatePrivateData)
		return postJSON(router, "/private-data", body(user), hdr), h, user
	}
	tagged := func(b []byte) []byte { out, _ := json.Marshal(taggedbinary.TaggedBytes(b)); return out }

	t.Run("other user's container is 422 and stored data and ETag unchanged", func(t *testing.T) {
		h, router, user := setupTestHandlersWithUser(t)
		router.POST("/private-data", authMiddlewareForUser(user), h.UpdatePrivateData)
		beforeData, beforeEtag := storedPrivateData(t, h, user)

		w := postJSON(router, "/private-data", tagged(testPrivateDataContainer(domain.NewUserID().String())), nil)
		assertOwnership422(t, w)
		assert.Empty(t, w.Header().Get("X-Private-Data-ETag"))

		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
	})

	t.Run("own container accepted, tagged or raw", func(t *testing.T) {
		for _, wrap := range []func([]byte) []byte{tagged, func(b []byte) []byte { return b }} {
			w, _, _ := post(t, func(u *domain.User) []byte { return wrap(testPrivateDataContainer(u.UUID.String(), "new")) }, nil)
			assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		}
	})

	t.Run("garbage is 422", func(t *testing.T) {
		for _, body := range [][]byte{[]byte("test-private-data"), []byte("null"), tagged([]byte("null")), tagged([]byte(`{"userId":null}`))} {
			w, _, _ := post(t, func(*domain.User) []byte { return body }, nil)
			assertOwnership422(t, w)
		}
	})

	t.Run("ETag conflict stays 412", func(t *testing.T) {
		w, _, _ := post(t, func(u *domain.User) []byte { return tagged(testPrivateDataContainer(u.UUID.String())) }, map[string]string{"X-Private-Data-If-Match": "wrong"})
		assert.Equal(t, http.StatusPreconditionFailed, w.Code)
	})
}

func TestHandlers_DeleteWebAuthnCredential_Ownership(t *testing.T) {
	setup := func(t *testing.T) (*Handlers, *gin.Engine, *domain.User) {
		h, router, user := setupTestHandlersWithUser(t)
		addSecondCredential(t, h, user)
		router.POST("/webauthn/credential/:id/delete", authMiddlewareForUser(user), h.DeleteWebAuthnCredential)
		return h, router, user
	}
	body := func(c []byte) []byte {
		b, _ := json.Marshal(map[string]any{"privateData": taggedbinary.TaggedBytes(c)})
		return b
	}
	path := "/webauthn/credential/" + testCredID("1") + "/delete"

	t.Run("other user's container is 422, nothing changes", func(t *testing.T) {
		h, router, user := setup(t)
		beforeData, beforeEtag := storedPrivateData(t, h, user)
		w := postJSON(router, path, body(testPrivateDataContainer(domain.NewUserID().String())), nil)
		assertOwnership422(t, w)
		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
		u, _ := h.services.User.GetUserByID(context.Background(), user.UUID)
		assert.Len(t, u.WebauthnCredentials, 2)
	})

	t.Run("own container accepted", func(t *testing.T) {
		_, router, user := setup(t)
		w := postJSON(router, path, body(testPrivateDataContainer(user.UUID.String(), "new")), nil)
		assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	})

	t.Run("malformed body is 400, nothing changes", func(t *testing.T) {
		h, router, user := setup(t)
		beforeData, beforeEtag := storedPrivateData(t, h, user)
		w := postJSON(router, path, []byte(`{"privateData":`), nil)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
		u, _ := h.services.User.GetUserByID(context.Background(), user.UUID)
		assert.Len(t, u.WebauthnCredentials, 2)
	})
}

func TestHandlers_FinishAddCredential_Ownership(t *testing.T) {
	t.Run("other user's container is 422, nothing stored", func(t *testing.T) {
		h, router, user := prepareAddCredential(t)
		beforeData, beforeEtag := storedPrivateData(t, h, user)
		w := finishAddCredential(t, h, router, user, testPrivateDataContainer(domain.NewUserID().String()))
		assertOwnership422(t, w)
		afterData, afterEtag := storedPrivateData(t, h, user)
		assert.Equal(t, beforeData, afterData)
		assert.Equal(t, beforeEtag, afterEtag)
		u, _ := h.services.User.GetUserByID(context.Background(), user.UUID)
		assert.Len(t, u.WebauthnCredentials, 1)
	})

	t.Run("own container accepted", func(t *testing.T) {
		h, router, user := prepareAddCredential(t)
		w := finishAddCredential(t, h, router, user, testPrivateDataContainer(user.UUID.String(), "new"))
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}

func postJSON(router *gin.Engine, path string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	router.ServeHTTP(w, req)
	return w
}

func assertOwnership422(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, w.Body.String())
	var resp map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, service.PrivateDataOwnershipErrorCode, resp["error"])
}

func storedPrivateData(t *testing.T, h *Handlers, u *domain.User) ([]byte, string) {
	t.Helper()
	d, etag, err := h.services.User.GetPrivateData(context.Background(), u.UUID)
	require.NoError(t, err)
	return d, etag
}

func prepareAddCredential(t *testing.T) (*Handlers, *gin.Engine, *domain.User) {
	t.Helper()
	h, router, user := setupTestHandlersWithUser(t)
	router.POST("/webauthn/add/finish", authMiddlewareForUser(user), h.FinishAddWebAuthnCredential)
	return h, router, user
}

func finishAddCredential(t *testing.T, h *Handlers, router *gin.Engine, user *domain.User, privateData []byte) *httptest.ResponseRecorder {
	t.Helper()
	begin, err := h.services.WebAuthn.BeginAddCredential(context.Background(), user.UUID, "")
	require.NoError(t, err)
	raw, err := json.Marshal(begin.CreateOptions)
	require.NoError(t, err)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	require.NoError(t, err)
	rp := virtualwebauthn.RelyingParty{ID: "localhost", Name: "Test Wallet", Origin: "http://localhost:8080"}
	auth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{})
	resp := virtualwebauthn.CreateAttestationResponse(rp, auth, virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2), *opts)
	body, err := json.Marshal(map[string]any{
		"challengeId": begin.ChallengeID,
		"credential":  json.RawMessage(resp),
		"privateData": taggedbinary.TaggedBytes(privateData),
	})
	require.NoError(t, err)
	return postJSON(router, "/webauthn/add/finish", body, nil)
}
