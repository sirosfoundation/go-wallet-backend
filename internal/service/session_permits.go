package service

import (
	"context"
	"log/slog"

	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"go.uber.org/zap"
	zapslog "go.uber.org/zap/exp/zapslog"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
)

func NewSessionPermitsService(
	store storage.Store,
	chain *privatedata.TrustedPasskeyChain,
	logger *zap.Logger,
) *privatedata.SessionPermits {

	return privatedata.NewSessionPermits(
		&sessionPermitsStorage{userStore: store.Users()},
		chain,
		slog.New(zapslog.NewHandler(logger.Core())),
	)
}

type sessionPermitsStorage struct {
	userStore storage.UserStore
}

// All returns all session permits for the account
func (s *sessionPermitsStorage) All(ctx context.Context, account string) ([][]byte, error) {
	user, err := s.userStore.GetByID(ctx, domain.UserIDFromString(account))
	if err != nil {
		return nil, err
	}

	list := make([][]byte, 0, len(user.Permits))
	for _, p := range user.Permits {
		list = append(list, p)
	}

	return list, nil
}

// Store saves a session permit for the account
func (s *sessionPermitsStorage) Store(
	ctx context.Context,
	account, hash string,
	expiresAt int64,
	data []byte,
) error {
	// TODO: probably limit number of permits per user, maybe 50.
	// At that point, we could remove the oldest permit. It's unlikely
	// that a user would get to that number anyway.

	_, err := s.userStore.Modify(ctx, domain.UserIDFromString(account), func(user *domain.User) error {
		if user.Permits == nil {
			user.Permits = make(map[string][]byte)
		}

		user.Permits[hash] = data

		return nil
	})
	return err
}

// Delete removes a session permit for the account
func (s *sessionPermitsStorage) Delete(ctx context.Context, account, hash string) error {
	_, err := s.userStore.Modify(ctx, domain.UserIDFromString(account), func(user *domain.User) error {
		delete(user.Permits, hash)
		return nil
	})
	return err
}
