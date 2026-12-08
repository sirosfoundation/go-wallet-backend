package issuermetadata

import (
	"fmt"
	"testing"
	"time"
)

// fillCache inserts n entries (issuer-0 .. issuer-n-1) whose fetch times
// increase with the index and end just before now.
func fillCache(r *Resolver, n int) {
	base := time.Now().Add(-time.Duration(n) * time.Millisecond)
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("https://issuer-%d.example", i)
		r.setCache(key, &fetchResult{metadata: map[string]interface{}{"credential_issuer": key}})
		r.mu.Lock()
		if e, ok := r.cache[key]; ok {
			e.fetchedAt = base.Add(time.Duration(i) * time.Millisecond)
		}
		r.mu.Unlock()
	}
}

func cacheLen(r *Resolver) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.cache)
}

func TestResolverCache_EntryCap(t *testing.T) {
	r := newCacheToggleResolver(t, false)
	const extra = 10
	fillCache(r, maxCacheEntries+extra)

	if n := cacheLen(r); n != maxCacheEntries {
		t.Fatalf("cache holds %d entries, want %d", n, maxCacheEntries)
	}
	// The oldest entries made room; the newest is served.
	if r.getCachedEntry("https://issuer-0.example") != nil {
		t.Error("oldest entry is still cached")
	}
	newest := fmt.Sprintf("https://issuer-%d.example", maxCacheEntries+extra-1)
	if r.getCachedEntry(newest) == nil {
		t.Error("newest entry is not served")
	}
}

func TestResolverCache_ExpiredEntriesEvictedFirst(t *testing.T) {
	r := newCacheToggleResolver(t, false)
	fillCache(r, maxCacheEntries)

	// issuer-0 is the oldest live entry; issuer-1..5 are expired.
	const expired = 5
	r.mu.Lock()
	for i := 1; i <= expired; i++ {
		r.cache[fmt.Sprintf("https://issuer-%d.example", i)].fetchedAt = time.Now().Add(-2 * r.cfg.CacheTTL)
	}
	r.mu.Unlock()

	r.setCache("https://new.example", &fetchResult{metadata: map[string]interface{}{}})

	if n, want := cacheLen(r), maxCacheEntries-expired+1; n != want {
		t.Errorf("cache holds %d entries, want %d", n, want)
	}
	r.mu.RLock()
	for i := 1; i <= expired; i++ {
		if _, ok := r.cache[fmt.Sprintf("https://issuer-%d.example", i)]; ok {
			t.Errorf("expired entry issuer-%d is still cached", i)
		}
	}
	r.mu.RUnlock()
	for _, key := range []string{"https://issuer-0.example", "https://new.example"} {
		if r.getCachedEntry(key) == nil {
			t.Errorf("live entry %s is not served", key)
		}
	}
}

// Refreshing a key that is already cached evicts nothing.
func TestResolverCache_UpdateAtCapKeepsEntries(t *testing.T) {
	r := newCacheToggleResolver(t, false)
	fillCache(r, maxCacheEntries)
	r.setCache("https://issuer-5.example", &fetchResult{metadata: map[string]interface{}{}})
	if n := cacheLen(r); n != maxCacheEntries {
		t.Errorf("cache holds %d entries, want %d", n, maxCacheEntries)
	}
	if r.getCachedEntry("https://issuer-0.example") == nil {
		t.Error("oldest entry was evicted by an update")
	}
}
