package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"go.uber.org/zap"
	zapslog "go.uber.org/zap/exp/zapslog"
)

func NewTrustedPasskeyChainService(store storage.Store, logger *zap.Logger) *privatedata.TrustedPasskeyChain {
	return privatedata.NewTrustedPasskeyChain(
		&trustedPasskeyChainStorage{userStore: store.Users()},
		slog.New(zapslog.NewHandler(logger.Core())),
	)
}

type trustedPasskeyChainStorage struct {
	userStore storage.UserStore
}

// Steps returns the account's steps, oldest first.
func (s *trustedPasskeyChainStorage) Steps(ctx context.Context, account string) ([][]byte, error) {
	user, err := s.userStore.GetByID(ctx, domain.UserIDFromString(account))
	if err != nil {
		return nil, err
	}
	return user.TrustedPasskeyChain, nil
}

// Append relies on Modify re-running the check on fresh data whenever
// another write lands first, so two appends can never both save step n.
func (s *trustedPasskeyChainStorage) Append(ctx context.Context, account string, n int, step []byte) error {
	_, err := s.userStore.Modify(ctx, domain.UserIDFromString(account), func(user *domain.User) error {
		if n != len(user.TrustedPasskeyChain) {
			return privatedata.ErrStepNotNext
		}
		user.TrustedPasskeyChain = append(user.TrustedPasskeyChain, step)
		return nil
	})
	return err
}

// ErrInvalidTrustedPasskeyChainStep is returned when the first chain step sent
// at registration is rejected.
var ErrInvalidTrustedPasskeyChainStep = errors.New("invalid trusted passkey chain step")

// emptyChainStorage is a chain with no steps that discards appends, so the
// library's step rules can check a first step before the user exists.
type emptyChainStorage struct{}

func (emptyChainStorage) Steps(context.Context, string) ([][]byte, error) { return nil, nil }

func (emptyChainStorage) Append(context.Context, string, int, []byte) error { return nil }

// validateFirstChainStep checks step as the first step of a new chain. On top
// of the library's rules (which verify no signature on a first step), the
// passkey being registered must be listed in the step and must have signed it.
func validateFirstChainStep(ctx context.Context, step []byte, credentialID []byte) error {
	chain := privatedata.NewTrustedPasskeyChain(emptyChainStorage{}, nil)
	if err := chain.Append(ctx, "", step); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}

	// Append above has already unmarshaled both successfully.
	var packed privatedata.PackedStep
	var body privatedata.ParsedStepBody
	if err := cbor.Unmarshal(step, &packed); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}
	if err := cbor.Unmarshal(packed.Body, &body); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}

	passkey := body.FindPasskey(credentialID)
	if passkey == nil {
		return fmt.Errorf("%w: registered passkey not in step", ErrInvalidTrustedPasskeyChainStep)
	}

	for _, sig := range packed.Signatures {
		if bytes.Equal(sig.CredentialId, credentialID) {
			if err := passkey.VerifyChainSignature(privatedata.StepSignLabel, packed.Body, sig.Sig); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, privatedata.ErrStepBadSignature)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: step not signed by registered passkey", ErrInvalidTrustedPasskeyChainStep)
}
