package registry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func testHandlerLogger() *zap.Logger {
	logger, _ := zap.NewDevelopment()
	return logger
}

func setupTestRouter(store *Store) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	handler := NewHandler(store, nil, nil, testHandlerLogger())
	handler.RegisterRoutes(router)
	return router
}

func TestNewHandler(t *testing.T) {
	store := NewStore("")
	logger := testHandlerLogger()

	handler := NewHandler(store, nil, nil, logger)

	require.NotNil(t, handler)
	assert.Equal(t, store, handler.store)
	assert.Equal(t, logger, handler.logger)
}

func TestHandler_GetTypeMetadata_Success(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:          "https://example.com/credential/v1",
		Name:         "Test Credential",
		Description:  "A test credential",
		Organization: "Test Org",
		Metadata:     json.RawMessage(`{"vct": "https://example.com/credential/v1", "claims": {"name": {"display": [{"name": "Name"}]}}}`),
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))

	// Should return the raw metadata
	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "https://example.com/credential/v1", result["vct"])
}

func TestHandler_GetTypeMetadata_NoMetadata(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:          "https://example.com/credential/v1",
		Name:         "Test Credential",
		Description:  "A test credential",
		Organization: "Test Org",
		Metadata:     nil, // No metadata
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	// Should return basic info
	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "https://example.com/credential/v1", result["vct"])
	assert.Equal(t, "Test Credential", result["name"])
	assert.Equal(t, "A test credential", result["description"])
	assert.Equal(t, "Test Org", result["organization"])
}

func TestHandler_GetTypeMetadata_AttestationLoS_WithMetadata(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential/v1",
		Name:           "Test Credential",
		Description:    "A test credential",
		Organization:   "Test Org",
		AttestationLoS: "iso_18045_high",
		Metadata:       json.RawMessage(`{"vct": "https://example.com/credential/v1", "claims": {"name": {"display": [{"name": "Name"}]}}}`),
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	// The raw document's own fields must be preserved.
	assert.Equal(t, "https://example.com/credential/v1", result["vct"])
	assert.Contains(t, result, "claims")
	// attestation_los must be merged in alongside them.
	assert.Equal(t, "iso_18045_high", result["attestation_los"])
}

func TestHandler_GetTypeMetadata_AttestationLoS_NoMetadata(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential/v1",
		Name:           "Test Credential",
		Description:    "A test credential",
		Organization:   "Test Org",
		AttestationLoS: "iso_18045_moderate",
		Metadata:       nil,
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "Test Credential", result["name"])
	assert.Equal(t, "iso_18045_moderate", result["attestation_los"])
}

func TestHandler_GetTypeMetadata_AttestationLoS_MdocDoctype(t *testing.T) {
	store := NewStore("")
	// mdoc doctype identifiers (not a "vct" URN) go through the exact same
	// serveEntry code path as sd-jwt VCTs.
	store.Put(&VCTMEntry{
		VCT:            "org.iso.18013.5.1.mDL",
		Name:           "Mobile Driving Licence",
		AttestationLoS: "iso_18045_basic",
		Metadata:       json.RawMessage(`{"doctype": "org.iso.18013.5.1.mDL", "namespaces": {}}`),
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=org.iso.18013.5.1.mDL", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "org.iso.18013.5.1.mDL", result["doctype"])
	assert.Equal(t, "iso_18045_basic", result["attestation_los"])
}

func TestHandler_GetTypeMetadata_AttestationLoS_Empty(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential/v1",
		Name:           "Test Credential",
		AttestationLoS: "", // not populated upstream
		Metadata:       json.RawMessage(`{"vct": "https://example.com/credential/v1"}`),
	})
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential/v2",
		Name:           "Test Credential 2",
		AttestationLoS: "",
		Metadata:       nil,
	})

	router := setupTestRouter(store)

	for _, vct := range []string{"https://example.com/credential/v1", "https://example.com/credential/v2"} {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/type-metadata?vct="+vct, nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var result map[string]interface{}
		err := json.Unmarshal(w.Body.Bytes(), &result)
		require.NoError(t, err)
		assert.NotContains(t, result, "attestation_los", "attestation_los must be omitted, not emitted empty, for vct=%s", vct)
	}
}

func TestHandler_GetTypeMetadata_AttestationLoS_MergeError(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential/v1",
		Name:           "Test Credential",
		AttestationLoS: "iso_18045_high",
		// Malformed upstream metadata: mergeAttestationLoS will fail to
		// decode it, so serveEntry must log a warning and fall back to
		// returning the original (unmodified) bytes rather than erroring
		// out the whole request.
		Metadata: json.RawMessage(`not-valid-json`),
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "not-valid-json", w.Body.String(), "on merge failure the original raw bytes must pass through unchanged")
}

func TestMergeAttestationLoS(t *testing.T) {
	t.Run("preserves nested fields and types exactly", func(t *testing.T) {
		// A JSON number that would change representation if round-tripped
		// through map[string]interface{} (float64) is the regression case:
		// it must come back byte-for-byte identical.
		input := json.RawMessage(`{"vct":"urn:example","claims":{"age":{"min":18}},"weight":1.50}`)

		merged, err := mergeAttestationLoS(input, "iso_18045_high")
		require.NoError(t, err)

		var result map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(merged, &result))
		assert.JSONEq(t, `"urn:example"`, string(result["vct"]))
		assert.JSONEq(t, `{"age":{"min":18}}`, string(result["claims"]))
		// Preserved exactly as the original bytes, not renormalized to "1.5".
		assert.Equal(t, "1.50", string(result["weight"]))
		assert.JSONEq(t, `"iso_18045_high"`, string(result["attestation_los"]))
	})

	t.Run("returns error on malformed input", func(t *testing.T) {
		_, err := mergeAttestationLoS(json.RawMessage(`not-valid-json`), "iso_18045_high")
		require.Error(t, err)
	})
}

func TestHandler_ListCredentials_AttestationLoS(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            "https://example.com/credential1",
		Name:           "Credential 1",
		AttestationLoS: "iso_18045_high",
	})
	store.Put(&VCTMEntry{
		VCT:  "https://example.com/credential2",
		Name: "Credential 2",
		// AttestationLoS empty - omitted
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/credentials", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)

	credentialsAny, ok := result["credentials"]
	require.True(t, ok, "response must contain a credentials field")
	credentials, ok := credentialsAny.([]interface{})
	require.True(t, ok, "credentials field must be a JSON array")
	require.Len(t, credentials, 2)

	var withLoS, withoutLoS map[string]interface{}
	for _, cred := range credentials {
		c, ok := cred.(map[string]interface{})
		require.True(t, ok, "each credential entry must be a JSON object")
		if c["vct"] == "https://example.com/credential1" {
			withLoS = c
		} else {
			withoutLoS = c
		}
	}
	require.NotNil(t, withLoS)
	require.NotNil(t, withoutLoS)
	assert.Equal(t, "iso_18045_high", withLoS["attestation_los"])
	assert.NotContains(t, withoutLoS, "attestation_los")
}

func TestHandler_GetTypeMetadata_NotFound(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/nonexistent", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "not_found", result["error"])
	assert.Equal(t, "https://example.com/nonexistent", result["vct"])
}

func TestHandler_GetTypeMetadata_MissingParameter(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "missing_parameter", result["error"])
}

func TestHandler_GetTypeMetadata_EmptyParameter(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct=", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandler_ListCredentials_Empty(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/credentials", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, float64(0), result["total"])
	assert.Empty(t, result["credentials"])
}

func TestHandler_ListCredentials_WithEntries(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:          "https://example.com/credential1",
		Name:         "Credential 1",
		Description:  "First credential",
		Organization: "Org 1",
	})
	store.Put(&VCTMEntry{
		VCT:          "https://example.com/credential2",
		Name:         "Credential 2",
		Description:  "Second credential",
		Organization: "Org 2",
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/credentials", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, float64(2), result["total"])

	credentials := result["credentials"].([]interface{})
	assert.Len(t, credentials, 2)

	// Check that each credential has the expected fields
	for _, cred := range credentials {
		c := cred.(map[string]interface{})
		assert.Contains(t, c, "vct")
		assert.Contains(t, c, "name")
		assert.Contains(t, c, "description")
		assert.Contains(t, c, "organization")
	}
}

func TestHandler_GetStatus_Empty(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/status", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "ok", result["status"])
	assert.Equal(t, float64(0), result["credentials"])
}

func TestHandler_GetStatus_WithData(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{VCT: "https://example.com/cred1"})
	store.Put(&VCTMEntry{VCT: "https://example.com/cred2"})
	store.Update(store.entries, "https://registry.example.com")

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/status", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "ok", result["status"])
	assert.Equal(t, float64(2), result["credentials"])
	assert.Equal(t, "https://registry.example.com", result["source_url"])
	assert.Contains(t, result, "last_updated")
}

func TestHandler_RegisterRoutes(t *testing.T) {
	store := NewStore("")
	router := setupTestRouter(store)

	// Test that all routes are registered
	routes := []struct {
		method string
		path   string
	}{
		{"GET", "/type-metadata"},
		{"GET", "/credentials"},
		{"GET", "/status"},
	}

	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			req, _ := http.NewRequest(route.method, route.path, nil)
			router.ServeHTTP(w, req)

			// Should not return 404
			assert.NotEqual(t, http.StatusNotFound, w.Code, "route %s %s should exist", route.method, route.path)
		})
	}
}

func TestHandler_GetTypeMetadata_URLEncoding(t *testing.T) {
	store := NewStore("")
	// VCT with URL-like value (note: query params in query values get complex)
	vct := "https://example.com/credential/v1"
	store.Put(&VCTMEntry{
		VCT:      vct,
		Name:     "Test Credential",
		Metadata: json.RawMessage(`{"vct": "test"}`),
	})

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	// Use URL encoding for the vct parameter
	req, _ := http.NewRequest("GET", "/type-metadata?vct=https%3A%2F%2Fexample.com%2Fcredential%2Fv1", nil)
	router.ServeHTTP(w, req)

	// Should find the credential (URL params are decoded by Go)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestHandler_Concurrent(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:      "https://example.com/credential/v1",
		Name:     "Test Credential",
		Metadata: json.RawMessage(`{"vct": "test"}`),
	})

	router := setupTestRouter(store)

	// Make concurrent requests
	done := make(chan bool)

	for i := 0; i < 10; i++ {
		go func() {
			w := httptest.NewRecorder()
			req, _ := http.NewRequest("GET", "/type-metadata?vct=https://example.com/credential/v1", nil)
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusOK, w.Code)
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		go func() {
			w := httptest.NewRecorder()
			req, _ := http.NewRequest("GET", "/credentials", nil)
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusOK, w.Code)
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		go func() {
			w := httptest.NewRecorder()
			req, _ := http.NewRequest("GET", "/status", nil)
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusOK, w.Code)
			done <- true
		}()
	}

	// Wait for all goroutines
	for i := 0; i < 30; i++ {
		<-done
	}
}

func TestHandler_GetStatus_LastUpdatedFormat(t *testing.T) {
	store := NewStore("")
	// Update to set a known time
	entries := map[string]*VCTMEntry{
		"https://example.com/cred": {VCT: "https://example.com/cred"},
	}
	store.Update(entries, "https://source.example.com")

	router := setupTestRouter(store)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/status", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &result)
	require.NoError(t, err)

	// Verify the last_updated is a valid HTTP time format
	lastUpdated, ok := result["last_updated"].(string)
	require.True(t, ok)

	_, err = time.Parse(http.TimeFormat, lastUpdated)
	require.NoError(t, err, "last_updated should be in HTTP time format")
}

func TestHandler_RegisterRootAliases(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewHandler(NewStore(""), nil, nil, zap.NewNop())
	r := gin.New()
	h.RegisterRootAliases(r)
	for path, want := range map[string]int{"/credentials": http.StatusOK, "/type-metadata": http.StatusBadRequest, "/status": http.StatusNotFound} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, want, w.Code, path)
	}
}

const servedTestVCT = "https://example.com/credential/v1"

// setupServedTest returns a handler and router over store. A non-nil client
// is used for image fetches.
func setupServedTest(t *testing.T, store *Store, client *http.Client) (*Handler, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var opts []HandlerOption
	if client != nil {
		opts = append(opts, WithHTTPClient(client))
	}
	handler := NewHandler(store, nil, nil, testHandlerLogger(), opts...)
	t.Cleanup(handler.Close)
	router := gin.New()
	handler.RegisterRoutes(router)
	return handler, router
}

func getTypeMetadata(router *gin.Engine, vct, ifNoneMatch string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/type-metadata?vct="+vct, nil)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	router.ServeHTTP(w, req)
	return w
}

// servedCount returns the number of cached documents after a collection.
func servedCount(h *Handler) int {
	runtime.GC()
	h.servedMu.Lock()
	defer h.servedMu.Unlock()
	return len(h.served)
}

// newImageServer serves a PNG at /logo.png, counting requests. While fail is
// set it answers 500.
func newImageServer(t *testing.T, hits *atomic.Int32, fail *atomic.Bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail != nil && fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 0x50, 0x4E, 0x47})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestHandler_GetTypeMetadata_ProcessesEntryOnce(t *testing.T) {
	var hits atomic.Int32
	srv := newImageServer(t, &hits, nil)

	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            servedTestVCT,
		AttestationLoS: "iso_18045_high",
		Metadata:       json.RawMessage(`{"vct":"` + servedTestVCT + `","logo":{"uri":"` + srv.URL + `/logo.png"}}`),
	})
	h, router := setupServedTest(t, store, srv.Client())

	first := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, first.Code)
	assert.Contains(t, first.Body.String(), "data:image/png;base64,")
	assert.Contains(t, first.Body.String(), `"attestation_los":"iso_18045_high"`)

	entry, _ := store.Get(servedTestVCT)
	doc := h.servedDocFor(t.Context(), entry)

	for i := 0; i < 5; i++ {
		w := getTypeMetadata(router, servedTestVCT, "")
		require.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, first.Body.Bytes(), w.Body.Bytes())
		assert.Equal(t, first.Header().Get("ETag"), w.Header().Get("ETag"))
	}

	assert.Equal(t, int32(1), hits.Load(), "the image must be fetched once for all requests")
	assert.Same(t, doc, h.servedDocFor(t.Context(), entry), "the processed document must be reused")
	assert.True(t, doc.expires.IsZero(), "a complete embed is kept for the entry's lifetime")
}

func TestHandler_GetTypeMetadata_ReplacedAndDeletedEntry(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            servedTestVCT,
		AttestationLoS: "iso_18045_high",
		Metadata:       json.RawMessage(`{"vct":"` + servedTestVCT + `","name":"old"}`),
	})
	h, router := setupServedTest(t, store, nil)

	old := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, old.Code)
	assert.Contains(t, old.Body.String(), `"name":"old"`)
	require.Equal(t, 1, servedCount(h))

	// Replace through Store.Update, as the poll loop does.
	store.Update(map[string]*VCTMEntry{
		servedTestVCT: {
			VCT:            servedTestVCT,
			AttestationLoS: "iso_18045_high",
			Metadata:       json.RawMessage(`{"vct":"` + servedTestVCT + `","name":"new"}`),
		},
	}, "https://registry.example.com")

	updated := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, updated.Code)
	assert.Contains(t, updated.Body.String(), `"name":"new"`)
	assert.NotEqual(t, old.Header().Get("ETag"), updated.Header().Get("ETag"))
	assert.Eventually(t, func() bool { return servedCount(h) == 1 }, 5*time.Second, 10*time.Millisecond,
		"the replaced entry's document must be released")

	// A same-content replacement through Store.Set, as a dynamic fetch does,
	// is served from the new entry.
	store.Set(servedTestVCT, &VCTMEntry{
		VCT:      servedTestVCT,
		Metadata: json.RawMessage(`{"vct":"` + servedTestVCT + `","name":"new"}`),
	})
	withoutLoS := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, withoutLoS.Code)
	assert.NotContains(t, withoutLoS.Body.String(), "attestation_los")
	assert.NotEqual(t, updated.Header().Get("ETag"), withoutLoS.Header().Get("ETag"))

	store.Delete(servedTestVCT)
	assert.Equal(t, http.StatusNotFound, getTypeMetadata(router, servedTestVCT, "").Code)
	assert.Eventually(t, func() bool { return servedCount(h) == 0 }, 5*time.Second, 10*time.Millisecond,
		"a deleted entry's document must be released")
}

func TestHandler_GetTypeMetadata_ETag(t *testing.T) {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:      servedTestVCT,
		Metadata: json.RawMessage(`{"vct":"` + servedTestVCT + `"}`),
	})
	_, router := setupServedTest(t, store, nil)

	first := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, first.Code)
	etag := first.Header().Get("ETag")
	require.Regexp(t, `^"[0-9a-f]{64}"$`, etag)

	for _, match := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		w := getTypeMetadata(router, servedTestVCT, match)
		assert.Equal(t, http.StatusNotModified, w.Code, "If-None-Match: %s", match)
		assert.Empty(t, w.Body.Bytes(), "If-None-Match: %s", match)
		assert.Equal(t, etag, w.Header().Get("ETag"), "If-None-Match: %s", match)
	}

	// A "*" inside an entity-tag is part of that tag.
	for _, match := range []string{`"unrelated,*,opaque"`, `"a", "b,*"`} {
		w := getTypeMetadata(router, servedTestVCT, match)
		assert.Equal(t, http.StatusOK, w.Code, "If-None-Match: %s", match)
	}

	stale := getTypeMetadata(router, servedTestVCT, `"0000"`)
	assert.Equal(t, http.StatusOK, stale.Code)
	assert.Equal(t, first.Body.Bytes(), stale.Body.Bytes())
	assert.Equal(t, etag, stale.Header().Get("ETag"))
}

func TestHandler_GetTypeMetadata_RawBytesUnchanged(t *testing.T) {
	// Whitespace, key order and number spelling of the stored document are
	// served as stored.
	raw := "{ \"vct\" : \"" + servedTestVCT + "\",\n  \"z\": 1.0, \"a\": [1e2, \"<&>\"] }\n"
	store := NewStore("")
	store.Put(&VCTMEntry{VCT: servedTestVCT, Metadata: json.RawMessage(raw)})
	_, router := setupServedTest(t, store, nil)

	for i := 0; i < 2; i++ {
		w := getTypeMetadata(router, servedTestVCT, "")
		require.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.Empty(t, w.Header().Get("Cache-Control"))
		assert.Equal(t, raw, w.Body.String())
	}
}

func TestHandler_GetTypeMetadata_PartialEmbedRetried(t *testing.T) {
	var hits atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	srv := newImageServer(t, &hits, &fail)

	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:      servedTestVCT,
		Metadata: json.RawMessage(`{"vct":"` + servedTestVCT + `","logo":{"uri":"` + srv.URL + `/logo.png"}}`),
	})
	h, router := setupServedTest(t, store, srv.Client())
	entry, _ := store.Get(servedTestVCT)

	// The failed image keeps its URL, and the result is reused until it expires.
	partial := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, partial.Code)
	assert.Contains(t, partial.Body.String(), srv.URL+"/logo.png")
	fail.Store(false)
	again := getTypeMetadata(router, servedTestVCT, "")
	assert.Equal(t, partial.Body.Bytes(), again.Body.Bytes())
	assert.Equal(t, int32(1), hits.Load(), "a partial embed is reused within its lifetime")

	doc := h.servedDocFor(t.Context(), entry)
	until := time.Until(doc.expires)
	assert.Greater(t, until, time.Duration(0))
	assert.LessOrEqual(t, until, partialEmbedTTL)

	// Once expired, the next request embeds again and keeps the complete result.
	h.servedMu.Lock()
	doc.expires = time.Now().Add(-time.Second)
	h.servedMu.Unlock()

	complete := getTypeMetadata(router, servedTestVCT, "")
	require.Equal(t, http.StatusOK, complete.Code)
	assert.Contains(t, complete.Body.String(), "data:image/png;base64,")
	assert.NotEqual(t, partial.Header().Get("ETag"), complete.Header().Get("ETag"))
	assert.Equal(t, int32(2), hits.Load())

	getTypeMetadata(router, servedTestVCT, "")
	assert.Equal(t, int32(2), hits.Load(), "a complete embed is not repeated")
	assert.True(t, h.servedDocFor(t.Context(), entry).expires.IsZero())
	assert.Equal(t, 1, servedCount(h))
}

func TestHandler_GetTypeMetadata_ConcurrentSingleBuild(t *testing.T) {
	var hits atomic.Int32
	srv := newImageServer(t, &hits, nil)

	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:            servedTestVCT,
		AttestationLoS: "iso_18045_high",
		Metadata:       json.RawMessage(`{"vct":"` + servedTestVCT + `","logo":{"uri":"` + srv.URL + `/logo.png"}}`),
	})
	_, router := setupServedTest(t, store, srv.Client())

	const n = 32
	bodies := make([]string, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			w := getTypeMetadata(router, servedTestVCT, "")
			assert.Equal(t, http.StatusOK, w.Code)
			bodies[i] = w.Body.String()
		}(i)
	}
	close(start)
	wg.Wait()

	for _, body := range bodies {
		assert.Equal(t, bodies[0], body)
	}
	assert.Contains(t, bodies[0], "data:image/png;base64,")
	assert.Equal(t, int32(1), hits.Load(), "concurrent requests share one embed")
}

// serveOnce builds a handler, serves one cached document from it, closes it
// and returns a weak reference to it.
//
//go:noinline
func serveOnce(t *testing.T) weak.Pointer[Handler] {
	store := NewStore("")
	store.Put(&VCTMEntry{
		VCT:      servedTestVCT,
		Metadata: json.RawMessage(`{"vct":"` + servedTestVCT + `"}`),
	})
	h := NewHandler(store, nil, nil, testHandlerLogger())
	entry, _ := store.Get(servedTestVCT)
	require.NotNil(t, h.servedDocFor(t.Context(), entry))
	h.Close()
	return weak.Make(h)
}

func TestHandler_ServedCacheDoesNotKeepHandlerAlive(t *testing.T) {
	ref := serveOnce(t)
	assert.Eventually(t, func() bool {
		runtime.GC()
		return ref.Value() == nil
	}, 5*time.Second, 10*time.Millisecond, "a released handler must be collectable")
}
