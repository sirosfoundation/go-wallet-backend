package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-tokenauth/claims"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/tokengate"
)

// countingTenantLookup counts GetByID calls. It answers with lookup when set,
// else with an enabled tenant for every id.
type countingTenantLookup struct {
	calls  atomic.Int64
	lookup func(id domain.TenantID) (*domain.Tenant, error)
}

func (l *countingTenantLookup) GetByID(_ context.Context, id domain.TenantID) (*domain.Tenant, error) {
	l.calls.Add(1)
	if l.lookup != nil {
		return l.lookup(id)
	}
	return &domain.Tenant{ID: id, Enabled: true}, nil
}

// fakeClock is a settable clock for CachedTenantLookup.now.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestTenantCache(next TenantLookup) (*CachedTenantLookup, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	cache := NewCachedTenantLookup(next)
	cache.now = clock.Now
	return cache, clock
}

func TestCachedTenantLookup_HitWithinTTL(t *testing.T) {
	next := &countingTenantLookup{}
	cache, clock := newTestTenantCache(next)

	for i := range 10 {
		tenant, err := cache.GetByID(t.Context(), "acme")
		if err != nil || tenant.ID != "acme" || !tenant.Enabled {
			t.Fatalf("call %d: got %+v, %v", i, tenant, err)
		}
		clock.Advance(tenantCacheTTL / 20)
	}
	if got := next.calls.Load(); got != 1 {
		t.Fatalf("underlying lookups = %d, want 1", got)
	}
}

func TestCachedTenantLookup_ExpiryRefetches(t *testing.T) {
	enabled := true
	next := &countingTenantLookup{lookup: func(id domain.TenantID) (*domain.Tenant, error) {
		return &domain.Tenant{ID: id, Enabled: enabled}, nil
	}}
	cache, clock := newTestTenantCache(next)

	if _, err := cache.GetByID(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}
	enabled = false

	clock.Advance(tenantCacheTTL - time.Nanosecond)
	tenant, _ := cache.GetByID(t.Context(), "acme")
	if !tenant.Enabled || next.calls.Load() != 1 {
		t.Fatalf("before expiry: enabled=%v lookups=%d, want cached enabled tenant and 1 lookup", tenant.Enabled, next.calls.Load())
	}

	clock.Advance(time.Nanosecond)
	tenant, _ = cache.GetByID(t.Context(), "acme")
	if tenant.Enabled || next.calls.Load() != 2 {
		t.Fatalf("at expiry: enabled=%v lookups=%d, want refetched disabled tenant and 2 lookups", tenant.Enabled, next.calls.Load())
	}
}

func TestCachedTenantLookup_NotFoundAndErrorsNotCached(t *testing.T) {
	errBackend := errors.New("backend down")
	for name, want := range map[string]error{"not found": storage.ErrNotFound, "error": errBackend} {
		t.Run(name, func(t *testing.T) {
			failing := true
			next := &countingTenantLookup{lookup: func(id domain.TenantID) (*domain.Tenant, error) {
				if failing {
					return nil, want
				}
				return &domain.Tenant{ID: id, Enabled: true}, nil
			}}
			cache, _ := newTestTenantCache(next)

			for range 3 {
				tenant, err := cache.GetByID(t.Context(), "acme")
				if tenant != nil || err != want { //nolint:errorlint // the middleware compares storage.ErrNotFound by identity
					t.Fatalf("got %+v, %v; want nil, %v", tenant, err, want)
				}
			}
			if got := next.calls.Load(); got != 3 {
				t.Fatalf("underlying lookups = %d, want 3", got)
			}

			failing = false
			if tenant, err := cache.GetByID(t.Context(), "acme"); err != nil || tenant == nil {
				t.Fatalf("after recovery: got %+v, %v", tenant, err)
			}
		})
	}
}

func TestCachedTenantLookup_ReturnsIndependentCopies(t *testing.T) {
	source := &domain.Tenant{
		ID:      "acme",
		Enabled: true,
		OIDCGate: domain.OIDCGateConfig{
			LoginOP:        &domain.OIDCProviderConfig{Issuer: "https://idp.example"},
			RequiredClaims: map[string]interface{}{"groups": []interface{}{"staff"}},
		},
	}
	next := &countingTenantLookup{lookup: func(domain.TenantID) (*domain.Tenant, error) { return source, nil }}
	cache, _ := newTestTenantCache(next)

	// Mutate the tenant of the miss, the tenant of a hit, and the looked-up source.
	for i := range 2 {
		got, err := cache.GetByID(t.Context(), "acme")
		if err != nil {
			t.Fatal(err)
		}
		if got == source {
			t.Fatalf("call %d returned the underlying lookup's own tenant", i)
		}
		got.Enabled = false
		got.OIDCGate.LoginOP.Issuer = "https://evil.example"
		got.OIDCGate.RequiredClaims["groups"].([]interface{})[0] = "admin"
		got.OIDCGate.RequiredClaims["extra"] = true
	}
	source.Enabled = false
	source.OIDCGate.LoginOP.Issuer = "https://evil.example"
	source.OIDCGate.RequiredClaims["groups"].([]interface{})[0] = "admin"

	got, err := cache.GetByID(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if next.calls.Load() != 1 {
		t.Fatalf("underlying lookups = %d, want 1", next.calls.Load())
	}
	if !got.Enabled || got.OIDCGate.LoginOP.Issuer != "https://idp.example" {
		t.Fatalf("cached tenant was mutated: %+v, login OP %+v", got, got.OIDCGate.LoginOP)
	}
	if groups := got.OIDCGate.RequiredClaims["groups"].([]interface{}); len(got.OIDCGate.RequiredClaims) != 1 || groups[0] != "staff" {
		t.Fatalf("cached required claims were mutated: %v", got.OIDCGate.RequiredClaims)
	}
}

func TestCachedTenantLookup_SizeBound(t *testing.T) {
	next := &countingTenantLookup{}
	cache, clock := newTestTenantCache(next)
	tenantID := func(i int) domain.TenantID { return domain.TenantID(fmt.Sprintf("tenant-%d", i)) }

	for i := range tenantCacheMaxEntries + 100 {
		if _, err := cache.GetByID(t.Context(), tenantID(i)); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(cache.entries); got != tenantCacheMaxEntries {
		t.Fatalf("entries = %d, want %d", got, tenantCacheMaxEntries)
	}

	// A full cache serves its entries and looks up every other tenant.
	before := next.calls.Load()
	for range 2 {
		_, _ = cache.GetByID(t.Context(), tenantID(0))
		_, _ = cache.GetByID(t.Context(), "overflow")
	}
	if got := next.calls.Load() - before; got != 2 {
		t.Fatalf("lookups with a full cache = %d, want 2 (both for the uncached tenant)", got)
	}

	// Expired entries make room.
	clock.Advance(tenantCacheTTL)
	before = next.calls.Load()
	for range 2 {
		_, _ = cache.GetByID(t.Context(), "overflow")
	}
	if got := next.calls.Load() - before; got != 1 {
		t.Fatalf("lookups after expiry = %d, want 1", got)
	}
	if got := len(cache.entries); got != 1 {
		t.Fatalf("entries after expiry = %d, want 1", got)
	}
}

func TestCachedTenantLookup_Concurrent(t *testing.T) {
	next := &countingTenantLookup{lookup: func(id domain.TenantID) (*domain.Tenant, error) {
		if id == "missing" {
			return nil, storage.ErrNotFound
		}
		return &domain.Tenant{ID: id, Enabled: true, OIDCGate: domain.OIDCGateConfig{
			RequiredClaims: map[string]interface{}{"email_verified": true},
		}}, nil
	}}
	cache, clock := newTestTenantCache(next)
	ids := []domain.TenantID{"a", "b", "c", "missing"}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				id := ids[(g+i)%len(ids)]
				tenant, err := cache.GetByID(context.Background(), id)
				if id == "missing" {
					if err != storage.ErrNotFound { //nolint:errorlint // identity is what the middleware checks
						t.Errorf("missing: err = %v", err)
					}
					continue
				}
				if err != nil || tenant.ID != id || tenant.OIDCGate.RequiredClaims["email_verified"] != true {
					t.Errorf("%s: got %+v, %v", id, tenant, err)
					return
				}
				// Each caller owns its copy.
				tenant.Enabled = false
				tenant.OIDCGate.RequiredClaims["email_verified"] = false
				if i%100 == 0 {
					clock.Advance(tenantCacheTTL)
				}
			}
		}()
	}
	wg.Wait()
}

func TestTokenAuthMiddleware_CachedTenantLookup(t *testing.T) {
	v, key, issuer := setupTokenAuthTest(t)
	next := &countingTenantLookup{}
	cache, _ := newTestTenantCache(next)

	// Two route groups with their own middleware share the one cache.
	r := gin.New()
	for _, path := range []string{"/a", "/b"} {
		g := r.Group(path)
		g.Use(TokenAuthMiddleware(v, cache, nil, tokengate.NoUserRecords{}, zap.NewNop()))
		g.GET("", func(c *gin.Context) {
			tenant, _ := GetTenant(c)
			tenant.Enabled = false // a handler's change stays in its own request
			c.Status(204)
		})
	}

	token := signToken(t, key, issuer, claims.AccessTokenClaims{
		Claims:   jwt.Claims{Subject: "user-123", Audience: jwt.Audience{testTokenAudience}},
		TenantID: "test-tenant",
		TAC:      "rwl",
	})
	const requests = 20
	for i := range requests {
		req := httptest.NewRequest("GET", []string{"/a", "/b"}[i%2], nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 204 {
			t.Fatalf("request %d: status %d: %s", i, w.Code, w.Body.String())
		}
	}
	if got := next.calls.Load(); got != 1 {
		t.Fatalf("tenant lookups for %d authenticated requests = %d, want 1", requests, got)
	}
}

func TestTenantHeaderMiddleware_CachedTenantLookup(t *testing.T) {
	next := &countingTenantLookup{}
	cache, _ := newTestTenantCache(next)

	r := gin.New()
	r.Use(TenantHeaderMiddleware(cache))
	r.GET("/test", func(c *gin.Context) { c.Status(204) })

	for i := range 5 {
		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("X-Tenant-ID", "test-tenant")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 204 {
			t.Fatalf("request %d: status %d", i, w.Code)
		}
	}
	if got := next.calls.Load(); got != 1 {
		t.Fatalf("tenant lookups = %d, want 1", got)
	}
}

// A lookup that started before a newer one and finishes after it leaves the
// newer result in the cache.
func TestCachedTenantLookup_OlderLookupFinishingLastIsDropped(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var n atomic.Int64
	next := &countingTenantLookup{lookup: func(id domain.TenantID) (*domain.Tenant, error) {
		if n.Add(1) == 1 {
			// The first lookup read the tenant while it was enabled.
			close(entered)
			<-release
			return &domain.Tenant{ID: id, Enabled: true}, nil
		}
		return &domain.Tenant{ID: id, Enabled: false}, nil
	}}
	cache, clock := newTestTenantCache(next)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cache.GetByID(context.Background(), "acme")
	}()
	<-entered

	clock.Advance(time.Second)
	if got, err := cache.GetByID(context.Background(), "acme"); err != nil || got.Enabled {
		t.Fatalf("second lookup = %+v, %v; want the disabled tenant", got, err)
	}

	close(release)
	<-done

	got, err := cache.GetByID(context.Background(), "acme")
	if err != nil || got.Enabled {
		t.Errorf("cached tenant = %+v, %v; want the newer, disabled tenant", got, err)
	}
	if calls := next.calls.Load(); calls != 2 {
		t.Errorf("lookups = %d, want 2", calls)
	}
}

// A result is served for tenantCacheTTL from the start of its lookup.
func TestCachedTenantLookup_TTLCountsFromLookupStart(t *testing.T) {
	var clock *fakeClock
	next := &countingTenantLookup{}
	next.lookup = func(id domain.TenantID) (*domain.Tenant, error) {
		if next.calls.Load() == 1 {
			clock.Advance(2 * time.Second) // the first lookup takes two seconds
		}
		return &domain.Tenant{ID: id, Enabled: true}, nil
	}
	var cache *CachedTenantLookup
	cache, clock = newTestTenantCache(next)

	_, _ = cache.GetByID(context.Background(), "acme")
	clock.Advance(tenantCacheTTL - 2*time.Second)
	_, _ = cache.GetByID(context.Background(), "acme")
	if calls := next.calls.Load(); calls != 2 {
		t.Errorf("lookups = %d, want 2: the entry expires %s after its lookup started", calls, tenantCacheTTL)
	}
}
