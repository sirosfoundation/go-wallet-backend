package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"

	cbor "github.com/fxamacker/cbor/v2"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
	"github.com/veraison/go-cose"
	"go.uber.org/zap"
	zapslog "go.uber.org/zap/exp/zapslog"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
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

func (s *trustedPasskeyChainStorage) Steps(ctx context.Context, account string) ([][]byte, error) {
	user, err := s.userStore.GetByID(ctx, domain.UserIDFromString(account))
	if err != nil {
		return nil, err
	}
	return user.TrustedPasskeyChain, nil
}

func (s *trustedPasskeyChainStorage) PasskeyRecords(ctx context.Context, account string) ([][]byte, error) {
	user, err := s.userStore.GetByID(ctx, domain.UserIDFromString(account))
	if err != nil {
		return nil, err
	}
	return user.PasskeyRecords, nil
}

// Step and records are one Modify, so they are saved together or not at all.
// Modify re-runs the check on fresh data, so two appends can't both save step n.
func (s *trustedPasskeyChainStorage) Append(ctx context.Context, account string, n int, step []byte, records [][]byte) error {
	_, err := s.userStore.Modify(ctx, domain.UserIDFromString(account), func(user *domain.User) error {
		if n != len(user.TrustedPasskeyChain) {
			return privatedata.ErrStepNotNext
		}
		user.TrustedPasskeyChain = append(user.TrustedPasskeyChain, step)
		user.PasskeyRecords = append(user.PasskeyRecords, records...)
		return nil
	})
	return err
}

// ErrInvalidTrustedPasskeyChainStep is returned when the first chain step sent
// at registration is rejected.
var ErrInvalidTrustedPasskeyChainStep = errors.New("invalid trusted passkey chain step")

// The user doesn't exist yet at registration, so the first step is checked
// against an empty chain and the records the library would store are kept, to
// be saved with the new user.
type firstStepStorage struct {
	records [][]byte
}

func (*firstStepStorage) Steps(context.Context, string) ([][]byte, error) { return nil, nil }

func (*firstStepStorage) PasskeyRecords(context.Context, string) ([][]byte, error) { return nil, nil }

func (s *firstStepStorage) Append(_ context.Context, _ string, _ int, _ []byte, records [][]byte) error {
	s.records = records
	return nil
}

// validateFirstChainStep checks step as a new chain's first step and returns
// the passkey records to store with it. The library can't know which passkey
// is being registered, so this also requires that passkey to be listed in the
// step and to be one of its signers.
func validateFirstChainStep(ctx context.Context, step []byte, records [][]byte, credentialID []byte) ([][]byte, error) {
	storage := &firstStepStorage{}
	chain := privatedata.NewTrustedPasskeyChain(storage, nil)

	err := chain.Append(ctx, "", step, records)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}

	// Append above has already unmarshaled both successfully.
	var msg cose.SignMessage
	var body privatedata.ParsedStepBody

	err = cbor.Unmarshal(step, &msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}

	err = cbor.Unmarshal(msg.Payload, &body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustedPasskeyChainStep, err)
	}

	if !stepListsCredential(body, records, credentialID) {
		return nil, fmt.Errorf("%w: registered passkey not in step", ErrInvalidTrustedPasskeyChainStep)
	}

	for _, sig := range msg.Signatures {
		if kid, ok := sig.Headers.Protected[cose.HeaderLabelKeyID].([]byte); ok && bytes.Equal(kid, credentialID) {
			return storage.records, nil
		}
	}

	return nil, fmt.Errorf("%w: step not signed by registered passkey", ErrInvalidTrustedPasskeyChainStep)
}

func stepListsCredential(body privatedata.ParsedStepBody, records [][]byte, credentialID []byte) bool {
	for _, hash := range body.PasskeyRecords {
		for _, record := range records {
			if !hash.Matches(record) {
				continue
			}
			passkey, err := privatedata.ParsePasskeyRecord(record)
			if err == nil && bytes.Equal(passkey.CredentialID, credentialID) {
				return true
			}
		}
	}
	return false
}
