package middleware

import (
	"context"
	"sync"
	"time"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
)

const (
	// tenantCacheTTL is how long a looked-up tenant is served from memory.
	tenantCacheTTL = 5 * time.Second
	// tenantCacheMaxEntries bounds the number of cached tenants.
	tenantCacheMaxEntries = 4096
)

// CachedTenantLookup is a read-through cache in front of a TenantLookup, for
// the per-request tenant check of the authentication middleware. It caches
// found tenants for tenantCacheTTL; errors and unknown tenants always reach
// the underlying lookup. A tenant that is disabled, deleted or reconfigured
// therefore keeps its previous state on this process for at most
// tenantCacheTTL. Every call returns its own copy of the tenant. It is safe
// for concurrent use.
type CachedTenantLookup struct {
	next TenantLookup
	now  func() time.Time

	mu      sync.Mutex
	entries map[domain.TenantID]cachedTenant
}

type cachedTenant struct {
	tenant  *domain.Tenant
	expires time.Time
}

// NewCachedTenantLookup returns a CachedTenantLookup reading from next.
func NewCachedTenantLookup(next TenantLookup) *CachedTenantLookup {
	return &CachedTenantLookup{
		next:    next,
		now:     time.Now,
		entries: make(map[domain.TenantID]cachedTenant),
	}
}

// GetByID returns a copy of the cached tenant, or looks it up and caches it.
func (c *CachedTenantLookup) GetByID(ctx context.Context, id domain.TenantID) (*domain.Tenant, error) {
	c.mu.Lock()
	e, ok := c.entries[id]
	c.mu.Unlock()
	if ok && c.now().Before(e.expires) {
		return e.tenant.Clone(), nil
	}

	// The entry expires tenantCacheTTL after the lookup started, so a slow
	// lookup does not extend how long its result is served.
	start := c.now()
	tenant, err := c.next.GetByID(ctx, id)
	if err != nil || tenant == nil {
		return tenant, err
	}
	c.store(id, tenant.Clone(), start.Add(tenantCacheTTL))
	return tenant.Clone(), nil
}

// store caches tenant under id until expires. The result of a lookup that
// started earlier than the cached one is dropped, as is an expired result. At
// capacity it drops the expired entries and, when the cache is still full,
// leaves a new id uncached.
func (c *CachedTenantLookup) store(id domain.TenantID, tenant *domain.Tenant, expires time.Time) {
	now := c.now()
	if !now.Before(expires) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.entries[id]; ok {
		if !cur.expires.Before(expires) {
			return
		}
	} else if len(c.entries) >= tenantCacheMaxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= tenantCacheMaxEntries {
			return
		}
	}
	c.entries[id] = cachedTenant{tenant: tenant, expires: expires}
}
