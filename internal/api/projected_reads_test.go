package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/taggedbinary"
)

// fullReadCountingUsers counts reads that load the whole user document.
type fullReadCountingUsers struct {
	storage.UserStore
	fullReads atomic.Int64
}

func (u *fullReadCountingUsers) GetByID(ctx context.Context, id domain.UserID) (*domain.User, error) {
	u.fullReads.Add(1)
	return u.UserStore.GetByID(ctx, id)
}

type fullReadCountingStore struct {
	storage.Store
	users *fullReadCountingUsers
}

func (s fullReadCountingStore) Users() storage.UserStore { return s.users }

func setupFullReadCounting(t *testing.T) (*gin.Engine, *fullReadCountingUsers, *domain.User) {
	t.Helper()
	base := memory.NewStore()
	user := &domain.User{
		UUID:                domain.NewUserID(),
		DID:                 "did:key:projected-reads",
		WebauthnCredentials: []domain.WebauthnCredential{{ID: "cred-1", CredentialID: []byte("a")}},
	}
	user.UpdatePrivateData([]byte("private-data-blob"))
	if err := base.Users().Create(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	users := &fullReadCountingUsers{UserStore: base.Users()}
	store := fullReadCountingStore{Store: base, users: users}
	cfg := &config.Config{Server: config.ServerConfig{Host: "localhost", Port: 8080, RPID: "localhost", RPOrigin: "http://localhost:8080", RPName: "T"}, JWT: config.JWTConfig{Secret: "s", Issuer: "i"}}
	logger := zap.NewNop()
	h := NewHandlersWithStore(service.NewServices(store, cfg, logger), store, cfg, logger, []string{"test"})

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(authMiddlewareForUser(user))
	r.GET("/private-data", h.GetPrivateData)
	r.GET("/account-info", h.GetAccountInfo)
	return r, users, user
}

func TestGetPrivateData_MatchingETagDoesNotLoadTheBlob(t *testing.T) {
	r, users, user := setupFullReadCounting(t)

	for _, header := range []string{"If-None-Match", "X-Private-Data-If-None-Match"} {
		users.fullReads.Store(0)
		req := httptest.NewRequest(http.MethodGet, "/private-data", nil)
		req.Header.Set(header, user.PrivateDataETag)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusNotModified {
			t.Fatalf("%s: status = %d, want 304", header, w.Code)
		}
		if got := w.Header().Get("X-Private-Data-ETag"); got != user.PrivateDataETag {
			t.Errorf("%s: ETag = %q, want %q", header, got, user.PrivateDataETag)
		}
		if w.Body.Len() != 0 {
			t.Errorf("%s: 304 carries a body of %d bytes", header, w.Body.Len())
		}
		if n := users.fullReads.Load(); n != 0 {
			t.Errorf("%s: %d full user reads, want 0", header, n)
		}
	}
}

func TestGetPrivateData_StaleETagReturnsTheBlob(t *testing.T) {
	r, users, user := setupFullReadCounting(t)

	req := httptest.NewRequest(http.MethodGet, "/private-data", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("X-Private-Data-ETag"); got != user.PrivateDataETag {
		t.Errorf("ETag = %q, want %q", got, user.PrivateDataETag)
	}
	if n := users.fullReads.Load(); n != 1 {
		t.Errorf("%d full user reads, want 1", n)
	}
}

// A record stored without an ETag is still answered 304 for its computed ETag.
func TestGetPrivateData_ComputedETagStillMatches(t *testing.T) {
	r, users, user := setupFullReadCounting(t)
	if _, err := users.Modify(context.Background(), user.UUID, func(u *domain.User) error {
		u.PrivateDataETag = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/private-data", nil)
	req.Header.Set("If-None-Match", domain.ComputePrivateDataETag(user.PrivateData))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", w.Code)
	}
}

func TestGetAccountInfo_DoesNotLoadTheBlob(t *testing.T) {
	r, users, _ := setupFullReadCounting(t)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/account-info", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if n := users.fullReads.Load(); n != 0 {
		t.Errorf("%d full user reads, want 0", n)
	}
}

// The streamed private data response is byte-identical to the marshalled one.
func TestGetPrivateData_BodyMatchesMarshalledForm(t *testing.T) {
	r, users, user := setupFullReadCounting(t)

	for _, data := range [][]byte{[]byte("private-data-blob"), {}, nil, bytes.Repeat([]byte{0xfb, 0xff}, 5000)} {
		if _, err := users.Modify(context.Background(), user.UUID, func(u *domain.User) error {
			u.UpdatePrivateData(data)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		stored, err := users.GetByID(context.Background(), user.UUID)
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(gin.H{"privateData": taggedbinary.TaggedBytes(stored.PrivateData)})
		if err != nil {
			t.Fatal(err)
		}

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/private-data", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("Content-Type = %q", ct)
		}
		if !bytes.Equal(w.Body.Bytes(), want) {
			t.Errorf("body = %q, want %q", w.Body.Bytes(), want)
		}
	}
}
