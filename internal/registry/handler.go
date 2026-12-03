package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"

	"github.com/sirosfoundation/go-wallet-backend/internal/embed"
)

// Handler handles HTTP requests for the registry
type Handler struct {
	store          *Store
	dynamicFetcher *DynamicFetcher
	imageEmbedder  *embed.ImageEmbedder
	config         *DynamicCacheConfig
	logger         *zap.Logger
	httpClient     *http.Client

	// sfGroup deduplicates concurrent dynamic fetches for the same VCT
	sfGroup singleflight.Group

	// served holds the response representation of each entry that has been
	// requested, keyed by the entry itself. Every store replacement installs
	// a new *VCTMEntry, so a replaced entry misses here, and the runtime
	// drops a key once its entry is unreachable.
	servedMu sync.Mutex
	served   map[weak.Pointer[VCTMEntry]]*servedDoc

	// servedGroup deduplicates concurrent builds of the same entry
	servedGroup singleflight.Group

	// Debounced save mechanism
	saveCh chan struct{}
}

// partialEmbedTTL is how long a document with images left un-embedded is
// served before the embed is attempted again.
const partialEmbedTTL = 60 * time.Second

// servedDoc is the processed type-metadata response for one stored entry.
type servedDoc struct {
	body []byte
	etag string

	// expires is when the document is rebuilt. Zero means it stays valid for
	// the lifetime of its entry.
	expires time.Time
}

// HandlerOption configures the Handler
type HandlerOption func(*Handler)

// WithHTTPClient sets the HTTP client for outbound requests
func WithHTTPClient(client *http.Client) HandlerOption {
	return func(h *Handler) {
		h.httpClient = client
	}
}

// NewHandler creates a new registry handler
func NewHandler(store *Store, config *DynamicCacheConfig, imageEmbedConfig *embed.Config, logger *zap.Logger, opts ...HandlerOption) *Handler {
	h := &Handler{
		store:  store,
		config: config,
		logger: logger,
		served: make(map[weak.Pointer[VCTMEntry]]*servedDoc),
		saveCh: make(chan struct{}, 1),
	}

	// Apply options first so httpClient is set
	for _, opt := range opts {
		opt(h)
	}

	// Initialize sub-components with the configured HTTP client
	if config != nil && config.Enabled {
		h.dynamicFetcher = NewDynamicFetcher(config, logger, h.httpClient)
	}
	if imageEmbedConfig == nil || imageEmbedConfig.Enabled {
		var embedOpts []embed.Option
		if h.httpClient != nil {
			embedOpts = append(embedOpts, embed.WithHTTPClient(h.httpClient))
		}
		h.imageEmbedder = embed.NewImageEmbedder(imageEmbedConfig, logger, embedOpts...)
	}

	// Start the debounced save worker
	go h.saveWorker()
	return h
}

// saveWorker runs in the background and coalesces save requests
func (h *Handler) saveWorker() {
	debounceDelay := 5 * time.Second
	timer := time.NewTimer(debounceDelay)
	timer.Stop() // Start with a stopped timer
	pendingSave := false

	for {
		select {
		case _, ok := <-h.saveCh:
			if !ok {
				// Channel closed, perform final save if pending
				timer.Stop()
				if pendingSave {
					if err := h.store.Save(); err != nil {
						h.logger.Error("failed to save store", zap.Error(err))
					}
				}
				return
			}
			// Request save, start/reset debounce timer
			if !pendingSave {
				pendingSave = true
				timer.Reset(debounceDelay)
			}
		case <-timer.C:
			if pendingSave {
				if err := h.store.Save(); err != nil {
					h.logger.Error("failed to save store after dynamic fetch", zap.Error(err))
				}
				pendingSave = false
			}
		}
	}
}

// requestSave signals that the store should be saved (debounced)
func (h *Handler) requestSave() {
	select {
	case h.saveCh <- struct{}{}:
	default:
		// Channel full, save already pending
	}
}

// GetTypeMetadata handles GET /type-metadata?vct=<vct-id>
// Returns the VCTM for the specified credential type
// If the VCT is not in the local store but is a valid URL, attempts dynamic fetch
func (h *Handler) GetTypeMetadata(c *gin.Context) {
	vctID := c.Query("vct")
	if vctID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "missing_parameter",
			"message": "vct query parameter is required",
		})
		return
	}

	entry, found := h.store.Get(vctID)

	// Check if we have a valid, non-expired entry
	if found && !entry.IsExpired() {
		h.serveEntry(c, entry)
		return
	}

	// If entry exists but is expired, or not found, try dynamic fetch
	if h.dynamicFetcher != nil && IsURL(vctID) {
		h.logger.Debug("attempting dynamic fetch",
			zap.String("vct", vctID),
			zap.Bool("existing_expired", found && entry.IsExpired()),
		)

		// Use existing entry for conditional request if available
		var existingEntry *VCTMEntry
		if found {
			existingEntry = entry
		}

		// Deduplicate concurrent fetches for the same VCT
		v, err, _ := h.sfGroup.Do(vctID, func() (interface{}, error) {
			return h.dynamicFetcher.Fetch(c.Request.Context(), vctID, existingEntry)
		})

		if err != nil {
			h.logger.Warn("dynamic fetch failed",
				zap.String("vct", vctID),
				zap.Error(err),
			)
			// If we have an expired entry, serve it with a warning header
			if found {
				c.Header("X-Cache-Status", "stale")
				h.serveEntry(c, entry)
				return
			}
			c.JSON(http.StatusNotFound, gin.H{
				"error":   "not_found",
				"message": "Credential type not found and could not be fetched",
				"vct":     vctID,
				"detail":  "dynamic fetch failed",
			})
			return
		}

		result, ok := v.(*FetchResult)
		if !ok || result == nil {
			h.logger.Error("dynamic fetch returned unexpected result type",
				zap.String("vct", vctID),
				zap.String("type", fmt.Sprintf("%T", v)),
			)
			c.JSON(http.StatusInternalServerError, gin.H{
				"error":   "internal_error",
				"message": "Unexpected dynamic fetch result",
				"vct":     vctID,
			})
			return
		}

		// Handle 304 Not Modified
		if result.NotModified && existingEntry != nil {
			// Refresh the expiration time without mutating the shared cached entry directly.
			updatedEntry := *existingEntry
			updatedEntry.ExpiresAt = h.dynamicFetcher.calculateExpiresAt(result.Headers)
			updatedEntry.FetchedAt = time.Now()
			h.store.Set(vctID, &updatedEntry)
			c.Header("X-Cache-Status", "revalidated")
			h.serveEntry(c, &updatedEntry)
			return
		}

		// Store the new entry
		if result.Entry != nil {
			h.store.Set(vctID, result.Entry)
			// Request debounced save to disk
			h.requestSave()
			c.Header("X-Cache-Status", "fetched")
			h.serveEntry(c, result.Entry)
			return
		}
	}

	// No entry found and dynamic fetch not applicable
	if !found {
		c.JSON(http.StatusNotFound, gin.H{
			"error":   "not_found",
			"message": "Credential type not found",
			"vct":     vctID,
		})
		return
	}

	// Serve expired entry as last resort
	c.Header("X-Cache-Status", "stale")
	h.serveEntry(c, entry)
}

// serveEntry serves a VCTMEntry to the client
func (h *Handler) serveEntry(c *gin.Context, entry *VCTMEntry) {
	// Return the full VCTM metadata document if available
	if entry.Metadata != nil {
		doc := h.servedDocFor(c.Request.Context(), entry)
		c.Header("ETag", doc.etag)
		if etagMatches(c.Request.Header.Values("If-None-Match"), doc.etag) {
			c.Status(http.StatusNotModified)
			return
		}
		c.Data(http.StatusOK, "application/json", doc.body)
		return
	}

	// No metadata available, return basic info
	response := gin.H{
		"vct":          entry.VCT,
		"name":         entry.Name,
		"description":  entry.Description,
		"organization": entry.Organization,
	}
	if entry.AttestationLoS != "" {
		response["attestation_los"] = entry.AttestationLoS
	}
	c.JSON(http.StatusOK, response)
}

// servedDocFor returns the processed document for entry, building it on first
// use and after a partial embed has expired.
func (h *Handler) servedDocFor(ctx context.Context, entry *VCTMEntry) *servedDoc {
	key := weak.Make(entry)
	if doc := h.lookupServed(key); doc != nil {
		return doc
	}

	v, _, _ := h.servedGroup.Do(fmt.Sprintf("%p", entry), func() (interface{}, error) {
		// A build that finished while this caller waited has filled the cache.
		if doc := h.lookupServed(key); doc != nil {
			return doc, nil
		}

		// The result is shared, so the build outlives the request that started it.
		doc := h.buildServedDoc(context.WithoutCancel(ctx), entry)

		h.servedMu.Lock()
		if _, tracked := h.served[key]; !tracked {
			// The cleanup holds the handler weakly: the handler reaches the
			// entry through its store, and a cleanup that reaches its own
			// target keeps both alive.
			runtime.AddCleanup(entry, dropServed, servedRef{handler: weak.Make(h), key: key})
		}
		h.served[key] = doc
		h.servedMu.Unlock()
		return doc, nil
	})
	doc, _ := v.(*servedDoc)
	return doc
}

// lookupServed returns the cached document for key while it is still valid.
func (h *Handler) lookupServed(key weak.Pointer[VCTMEntry]) *servedDoc {
	h.servedMu.Lock()
	defer h.servedMu.Unlock()

	doc := h.served[key]
	if doc == nil || (!doc.expires.IsZero() && !time.Now().Before(doc.expires)) {
		return nil
	}
	return doc
}

// servedRef names one cached document without keeping its handler or entry alive.
type servedRef struct {
	handler weak.Pointer[Handler]
	key     weak.Pointer[VCTMEntry]
}

// dropServed releases the cached document of an entry that has been collected.
func dropServed(ref servedRef) {
	h := ref.handler.Value()
	if h == nil {
		return
	}
	h.servedMu.Lock()
	defer h.servedMu.Unlock()

	delete(h.served, ref.key)
}

// buildServedDoc embeds images into the entry's metadata, merges
// attestation_los and computes the ETag of the result.
func (h *Handler) buildServedDoc(ctx context.Context, entry *VCTMEntry) *servedDoc {
	doc := &servedDoc{}
	data := entry.Metadata

	// Embed images if enabled
	if h.imageEmbedder != nil {
		embedded, err := h.imageEmbedder.EmbedImages(ctx, data)
		if err != nil {
			h.logger.Warn("failed to embed images",
				zap.String("vct", entry.VCT),
				zap.Error(err),
			)
			// Continue with original data
		} else {
			data = embedded
			// An image that could not be fetched keeps its URL; retry it later.
			if hasEmbeddableImages(data) {
				doc.expires = time.Now().Add(partialEmbedTTL)
			}
		}
	}

	// Best-effort: surface the TS11 key-storage assurance tier alongside
	// the document's own fields, so wallets can pick a WSCD plugin before
	// generating keys for this credential type. Upstream TS11 population
	// isn't guaranteed for every entry, so this is skipped when empty.
	if entry.AttestationLoS != "" {
		merged, err := mergeAttestationLoS(data, entry.AttestationLoS)
		if err != nil {
			h.logger.Warn("failed to merge attestation_los into metadata document",
				zap.String("vct", entry.VCT),
				zap.Error(err),
			)
		} else {
			data = merged
		}
	}

	sum := sha256.Sum256(data)
	doc.body = data
	doc.etag = `"` + hex.EncodeToString(sum[:]) + `"`
	return doc
}

// hasEmbeddableImages reports whether data still references images by URL.
func hasEmbeddableImages(data []byte) bool {
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	return len(embed.DefaultURLExtractor(doc)) > 0
}

// etagMatches reports whether an If-None-Match header selects etag, using
// the weak comparison RFC 9110 section 13.1.2 prescribes for that header.
func etagMatches(ifNoneMatch []string, etag string) bool {
	for _, value := range ifNoneMatch {
		// "*" is a wildcard only as the whole field value; inside an
		// entity-tag it is an ordinary character.
		if strings.TrimSpace(value) == "*" {
			return true
		}
		for _, candidate := range strings.Split(value, ",") {
			if strings.TrimPrefix(strings.TrimSpace(candidate), "W/") == etag {
				return true
			}
		}
	}
	return false
}

// mergeAttestationLoS decodes a raw VCTM/MDDL JSON document as an object,
// injects the attestation_los field, and re-serializes it. Fields are kept
// as json.RawMessage (not map[string]interface{}) so every other field's
// original bytes - number representations, key order within nested
// objects, everything - round-trip untouched; only the top-level key set
// changes (one key added).
func mergeAttestationLoS(data json.RawMessage, attestationLoS string) (json.RawMessage, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to decode metadata document: %w", err)
	}
	losJSON, err := json.Marshal(attestationLoS)
	if err != nil {
		return nil, fmt.Errorf("failed to encode attestation_los: %w", err)
	}
	doc["attestation_los"] = losJSON
	merged, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to re-serialize metadata document: %w", err)
	}
	return merged, nil
}

// ListCredentials handles GET /credentials
// Returns a list of all available credential types
func (h *Handler) ListCredentials(c *gin.Context) {
	entries := h.store.List()

	credentials := make([]gin.H, 0, len(entries))
	for _, entry := range entries {
		cred := gin.H{
			"vct":          entry.VCT,
			"name":         entry.Name,
			"description":  entry.Description,
			"organization": entry.Organization,
		}
		if entry.AttestationLoS != "" {
			cred["attestation_los"] = entry.AttestationLoS
		}
		credentials = append(credentials, cred)
	}

	c.JSON(http.StatusOK, gin.H{
		"credentials": credentials,
		"total":       len(credentials),
	})
}

// GetStatus handles GET /status
// Returns the health and status of the registry
func (h *Handler) GetStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":       "ok",
		"credentials":  h.store.Count(),
		"source_url":   h.store.SourceURL(),
		"last_updated": h.store.LastUpdated().Format(http.TimeFormat),
	})
}

// RegisterRoutes registers all handler routes on the router
func (h *Handler) RegisterRoutes(r gin.IRouter) {
	r.GET("/type-metadata", h.GetTypeMetadata)
	r.GET("/credentials", h.ListCredentials)
	r.GET("/status", h.GetStatus)
}

// RegisterRootAliases registers the endpoints that do not collide with the
// server's own health endpoints (/type-metadata, /credentials) on r.
func (h *Handler) RegisterRootAliases(r gin.IRouter) {
	r.GET("/type-metadata", h.GetTypeMetadata)
	r.GET("/credentials", h.ListCredentials)
}

// Close shuts down the handler's background goroutines.
// It signals the saveWorker to perform a final save and exit.
func (h *Handler) Close() {
	close(h.saveCh)
}
