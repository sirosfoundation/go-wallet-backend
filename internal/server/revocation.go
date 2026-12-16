package server

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/service"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/mongodb"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/postgres"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
)

// SharedBlacklist is the token blacklist of a process that has no storage
// backend of its own (a standalone engine or registry), backed by the shared
// revocation store (MongoDB or PostgreSQL).
type SharedBlacklist struct {
	*service.TokenBlacklist
	client  *mongo.Client
	closeFn func() error
}

// Close releases the database connection.
func (b *SharedBlacklist) Close() error {
	if b.closeFn == nil {
		return nil
	}
	return b.closeFn()
}

// NewSharedBlacklist connects to the shared revocation store for a process
// without a storage backend, so it rejects the revocations made by the
// backend replicas. It returns nil when revocations are not shared.
func NewSharedBlacklist(ctx context.Context, cfg *config.Config, logger *zap.Logger) (*SharedBlacklist, error) {
	warnProcessLocalState(cfg, logger, false)
	if !cfg.UsesSharedRevocationStore() {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, service.RevocationInitTimeout)
	defer cancel()

	switch cfg.Storage.Type {
	case "postgres":
		pool, err := postgres.Connect(ctx, &cfg.Storage.Postgres)
		if err != nil {
			return nil, fmt.Errorf("revocation store: %w", err)
		}
		rs, err := service.NewPostgresRevocationStore(ctx, pool)
		if err != nil {
			pool.Close()
			return nil, fmt.Errorf("revocation store: %w", err)
		}
		logger.Info("Token revocation: PostgreSQL store (shared by replicas, survives restarts)")
		return &SharedBlacklist{
			TokenBlacklist: service.NewTokenBlacklistWithStore(cfg.Security.TokenBlacklist, logger, rs),
			closeFn: func() error {
				pool.Close()
				return nil
			},
		}, nil

	case "mongodb":
		client, err := mongodb.Connect(ctx, &cfg.Storage.MongoDB)
		if err != nil {
			return nil, fmt.Errorf("revocation store: %w", err)
		}
		rs, err := service.NewMongoRevocationStore(ctx, client.Database(cfg.Storage.MongoDB.Database))
		if err != nil {
			_ = client.Disconnect(context.Background())
			return nil, fmt.Errorf("revocation store: %w", err)
		}
		logger.Info("Token revocation: MongoDB store (shared by replicas, survives restarts)")
		return &SharedBlacklist{
			TokenBlacklist: service.NewTokenBlacklistWithStore(cfg.Security.TokenBlacklist, logger, rs),
			client:         client,
			closeFn: func() error {
				dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer dcancel()
				return client.Disconnect(dctx)
			},
		}, nil

	default:
		return nil, fmt.Errorf("revocation store: security.token_blacklist.backend=storage requires storage.type=mongodb or postgres")
	}
}
