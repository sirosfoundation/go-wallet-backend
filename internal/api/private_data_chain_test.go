package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/gin-gonic/gin"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

// chainRouter registers the chain and permit routes for an authenticated user.
func chainRouter(t *testing.T) (*Handlers, *gin.Engine, *domain.User) {
	t.Helper()
	h, router, user := setupTestHandlersWithUser(t)
	auth := authMiddlewareForUser(user)
	router.GET("/chain", auth, h.GetTrustedPasskeyChain)
	router.PUT("/chain", auth, h.UpdateTrustedPasskeyChain)
	router.GET("/permits", auth, h.GetPermits)
	router.PUT("/permits", auth, h.AddPermit)
	router.DELETE("/permits/:hash", auth, h.DeletePermit)
	return h, router, user
}

// seedChain gives the user a one-step chain trusting owner.
func seedChain(t *testing.T, h *Handlers, user *domain.User) (*chainPasskey, []byte) {
	t.Helper()
	owner := newChainPasskey(t, []byte("owner"))
	first := chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner})
	_, err := h.store.Users().Modify(context.Background(), user.UUID, func(u *domain.User) error {
		u.TrustedPasskeyChain = [][]byte{first}
		u.PasskeyRecords = [][]byte{owner.record}
		return nil
	})
	require.NoError(t, err)
	return owner, first
}

func chainRequest(router *gin.Engine, method, path, contentType string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	router.ServeHTTP(w, req)
	return w
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	return resp["error"]
}

func chainOf(t *testing.T, h *Handlers, user *domain.User) *domain.User {
	t.Helper()
	u, err := h.store.Users().GetByID(context.Background(), user.UUID)
	require.NoError(t, err)
	return u
}

func TestHandlers_GetTrustedPasskeyChain(t *testing.T) {
	t.Run("an account without a chain gets empty lists", func(t *testing.T) {
		_, router, _ := chainRouter(t)
		w := chainRequest(router, http.MethodGet, "/chain", "", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.JSONEq(t, `{"steps":[],"passkey_records":[]}`, w.Body.String())
	})

	t.Run("JSON", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner, first := seedChain(t, h, user)

		w := chainRequest(router, http.MethodGet, "/chain", "", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body trustedPasskeyChainBody
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, [][]byte{first}, body.Steps)
		assert.Equal(t, [][]byte{owner.record}, body.PasskeyRecords)
	})

	t.Run("CBOR when asked", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner, first := seedChain(t, h, user)

		w := chainRequest(router, http.MethodGet, "/chain", "", nil, map[string]string{"Accept": "application/cbor"})
		require.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "application/cbor", w.Header().Get("Content-Type"))
		var body trustedPasskeyChainBody
		require.NoError(t, cbor.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, [][]byte{first}, body.Steps)
		assert.Equal(t, [][]byte{owner.record}, body.PasskeyRecords)
	})
}

func TestHandlers_UpdateTrustedPasskeyChain(t *testing.T) {
	// nextUpload is a valid second step that adds a passkey.
	nextUpload := func(t *testing.T, owner *chainPasskey, first []byte) (trustedPasskeyChainUpload, *chainPasskey) {
		second := newChainPasskey(t, []byte("second"))
		both := []*chainPasskey{owner, second}
		return trustedPasskeyChainUpload{
			Step:           chainStep(t, first, both, both),
			PasskeyRecords: [][]byte{second.record},
		}, second
	}

	t.Run("appends a JSON step", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner, first := seedChain(t, h, user)
		upload, second := nextUpload(t, owner, first)
		body, err := json.Marshal(upload)
		require.NoError(t, err)

		w := chainRequest(router, http.MethodPut, "/chain", "application/json", body, nil)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		u := chainOf(t, h, user)
		assert.Equal(t, [][]byte{first, upload.Step}, u.TrustedPasskeyChain)
		assert.Equal(t, [][]byte{owner.record, second.record}, u.PasskeyRecords)
	})

	t.Run("appends a CBOR step", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner, first := seedChain(t, h, user)
		upload, second := nextUpload(t, owner, first)
		body, err := cbor.Marshal(upload)
		require.NoError(t, err)

		w := chainRequest(router, http.MethodPut, "/chain", "application/cbor", body, nil)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		u := chainOf(t, h, user)
		assert.Equal(t, [][]byte{first, upload.Step}, u.TrustedPasskeyChain)
		assert.Equal(t, [][]byte{owner.record, second.record}, u.PasskeyRecords)
	})

	t.Run("an account without a chain cannot start one here", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner := newChainPasskey(t, []byte("owner"))
		body, err := json.Marshal(trustedPasskeyChainUpload{
			Step:           chainStep(t, nil, []*chainPasskey{owner}, []*chainPasskey{owner}),
			PasskeyRecords: [][]byte{owner.record},
		})
		require.NoError(t, err)

		w := chainRequest(router, http.MethodPut, "/chain", "application/json", body, nil)
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

		u := chainOf(t, h, user)
		assert.Empty(t, u.TrustedPasskeyChain)
		assert.Empty(t, u.PasskeyRecords)
	})

	refused := map[string]struct {
		body   func(t *testing.T, owner *chainPasskey, first []byte) []byte
		status int
		code   string
	}{
		"a step signed by an unlisted passkey": {
			body: func(t *testing.T, _ *chainPasskey, first []byte) []byte {
				intruder := newChainPasskey(t, []byte("intruder"))
				b, err := json.Marshal(trustedPasskeyChainUpload{
					Step:           chainStep(t, first, []*chainPasskey{intruder}, []*chainPasskey{intruder}),
					PasskeyRecords: [][]byte{intruder.record},
				})
				require.NoError(t, err)
				return b
			},
			status: http.StatusBadRequest, code: "step_not_signed_by_prev",
		},
		"a step that does not follow the last one": {
			body: func(t *testing.T, owner *chainPasskey, _ []byte) []byte {
				// A first step listing other passkeys, so its hash differs
				// from the stored one.
				both := []*chainPasskey{owner, newChainPasskey(t, []byte("elsewhere"))}
				elsewhere := chainStep(t, nil, both, both)
				b, err := json.Marshal(trustedPasskeyChainUpload{
					Step: chainStep(t, elsewhere, []*chainPasskey{owner}, []*chainPasskey{owner}),
				})
				require.NoError(t, err)
				return b
			},
			status: http.StatusConflict, code: "prev_mismatch",
		},
		"a body that is not JSON": {
			body:   func(*testing.T, *chainPasskey, []byte) []byte { return []byte("{not json") },
			status: http.StatusBadRequest, code: "step_unreadable",
		},
		"a body over the size limit": {
			body: func(*testing.T, *chainPasskey, []byte) []byte {
				return bytes.Repeat([]byte("a"), trustedPasskeyChainUploadLimit+1)
			},
			status: http.StatusRequestEntityTooLarge, code: "step_too_large",
		},
	}
	for name, tc := range refused {
		t.Run("refuses "+name, func(t *testing.T) {
			h, router, user := chainRouter(t)
			owner, first := seedChain(t, h, user)

			w := chainRequest(router, http.MethodPut, "/chain", "application/json", tc.body(t, owner, first), nil)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			assert.Equal(t, tc.code, errorCode(t, w))

			u := chainOf(t, h, user)
			assert.Equal(t, [][]byte{first}, u.TrustedPasskeyChain)
			assert.Equal(t, [][]byte{owner.record}, u.PasskeyRecords)
		})
	}
}

func TestHandlers_SessionPermits(t *testing.T) {
	t.Run("add, list and delete", func(t *testing.T) {
		h, router, user := chainRouter(t)
		owner, _ := seedChain(t, h, user)
		permit := sessionPermit(t, owner, time.Now().Add(time.Hour))

		w := chainRequest(router, http.MethodPut, "/permits", "application/cbor", permit, nil)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		w = chainRequest(router, http.MethodGet, "/permits", "", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var listed [][]byte
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
		assert.Equal(t, [][]byte{permit}, listed)

		hash := sessionPermitHash(t, permit).String()
		w = chainRequest(router, http.MethodDelete, "/permits/"+hash, "", nil, nil)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		w = chainRequest(router, http.MethodGet, "/permits", "", nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.JSONEq(t, `[]`, w.Body.String())
		assert.Empty(t, chainOf(t, h, user).Permits)
	})

	refused := map[string]struct {
		permit func(t *testing.T, owner *chainPasskey) []byte
		status int
		code   string
	}{
		"a permit signed by an unlisted passkey": {
			permit: func(t *testing.T, _ *chainPasskey) []byte {
				return sessionPermit(t, newChainPasskey(t, []byte("stranger")), time.Now().Add(time.Hour))
			},
			status: http.StatusBadRequest, code: "permit_not_trusted",
		},
		"a permit with a forged signature": {
			permit: func(t *testing.T, owner *chainPasskey) []byte {
				forger := &chainPasskey{id: owner.id, key: newChainPasskey(t, []byte("forger")).key}
				return sessionPermit(t, forger, time.Now().Add(time.Hour))
			},
			status: http.StatusBadRequest, code: "permit_bad_signature",
		},
		"an expired permit": {
			permit: func(t *testing.T, owner *chainPasskey) []byte {
				return sessionPermit(t, owner, time.Now().Add(-time.Hour))
			},
			status: http.StatusBadRequest, code: "permit_expired",
		},
		"a permit that lives too long": {
			permit: func(t *testing.T, owner *chainPasskey) []byte {
				return sessionPermit(t, owner, time.Now().Add(privatedata.PermitMaxLifeTime+time.Hour))
			},
			status: http.StatusBadRequest, code: "permit_too_long_lived",
		},
		"a permit over the size limit": {
			permit: func(*testing.T, *chainPasskey) []byte {
				return bytes.Repeat([]byte{0}, privatedata.PermitSizeLimit+1)
			},
			status: http.StatusRequestEntityTooLarge, code: "permit_too_large",
		},
		"a body that is not a permit": {
			permit: func(*testing.T, *chainPasskey) []byte { return []byte("not a permit") },
			status: http.StatusBadRequest, code: "permit_unreadable",
		},
	}
	for name, tc := range refused {
		t.Run("refuses "+name, func(t *testing.T) {
			h, router, user := chainRouter(t)
			owner, _ := seedChain(t, h, user)

			w := chainRequest(router, http.MethodPut, "/permits", "application/cbor", tc.permit(t, owner), nil)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			assert.Equal(t, tc.code, errorCode(t, w))
			assert.Empty(t, chainOf(t, h, user).Permits)
		})
	}

	t.Run("refuses a permit for an account without a chain", func(t *testing.T) {
		h, router, user := chainRouter(t)
		permit := sessionPermit(t, newChainPasskey(t, []byte("owner")), time.Now().Add(time.Hour))

		w := chainRequest(router, http.MethodPut, "/permits", "application/cbor", permit, nil)
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		assert.Equal(t, "permit_no_chain", errorCode(t, w))
		assert.Empty(t, chainOf(t, h, user).Permits)
	})

	t.Run("delete refuses a malformed hash", func(t *testing.T) {
		_, router, _ := chainRouter(t)
		w := chainRequest(router, http.MethodDelete, "/permits/not-a-hash", "", nil, nil)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Equal(t, "hash_invalid", errorCode(t, w))
	})
}

func TestHandlers_ChainAndPermits_RequireAuthentication(t *testing.T) {
	h, router := setupTestHandlers(t)
	router.GET("/chain", h.GetTrustedPasskeyChain)
	router.PUT("/chain", h.UpdateTrustedPasskeyChain)
	router.GET("/permits", h.GetPermits)
	router.PUT("/permits", h.AddPermit)
	router.DELETE("/permits/:hash", h.DeletePermit)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/chain"},
		{http.MethodPut, "/chain"},
		{http.MethodGet, "/permits"},
		{http.MethodPut, "/permits"},
		{http.MethodDelete, "/permits/some-hash"},
	} {
		w := chainRequest(router, rt.method, rt.path, "application/json", []byte(`{}`), nil)
		assert.Equal(t, http.StatusUnauthorized, w.Code, rt.method+" "+rt.path)
	}
}
