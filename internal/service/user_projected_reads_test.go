package service

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
)

func TestUserService_ProjectedReads(t *testing.T) {
	ctx := t.Context()
	store := memory.NewStore()
	service := NewUserService(store, testConfig(), testLogger())

	username := "projected"
	user, err := service.Register(ctx, &domain.RegisterRequest{
		Username:    &username,
		DisplayName: "Projected Reads User",
		WalletType:  domain.WalletTypeDB,
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	privateData := testPrivateDataContainer(user.UUID.String())
	setCredentialsAndPrivateData(t, store, user.UUID, privateData, domain.WebauthnCredential{ID: testCredID("a")})
	_, wantETag, err := service.GetPrivateData(ctx, user.UUID)
	if err != nil {
		t.Fatalf("GetPrivateData() error = %v", err)
	}

	t.Run("user without private data", func(t *testing.T) {
		got, err := service.GetUserWithoutPrivateData(ctx, user.UUID)
		if err != nil {
			t.Fatalf("GetUserWithoutPrivateData() error = %v", err)
		}
		if got.UUID != user.UUID || len(got.WebauthnCredentials) != 1 {
			t.Errorf("GetUserWithoutPrivateData() = %+v, want the stored user", got)
		}
		if got.PrivateData != nil {
			t.Error("GetUserWithoutPrivateData() returned the private data")
		}
	})

	t.Run("etag", func(t *testing.T) {
		got, err := service.GetPrivateDataETag(ctx, user.UUID)
		if err != nil || got != wantETag {
			t.Errorf("GetPrivateDataETag() = %q, %v; want %q", got, err, wantETag)
		}
	})

	t.Run("matching etag is not modified", func(t *testing.T) {
		data, etag, notModified, err := service.GetPrivateDataIfNoneMatch(ctx, user.UUID, wantETag)
		if err != nil {
			t.Fatalf("GetPrivateDataIfNoneMatch() error = %v", err)
		}
		if !notModified || data != nil || etag != wantETag {
			t.Errorf("GetPrivateDataIfNoneMatch(match) = %q, %q, %v; want no data, %q, true", data, etag, notModified, wantETag)
		}
	})

	for name, ifNoneMatch := range map[string]string{"no etag": "", "stale etag": `"stale"`} {
		t.Run(name+" returns the data", func(t *testing.T) {
			data, etag, notModified, err := service.GetPrivateDataIfNoneMatch(ctx, user.UUID, ifNoneMatch)
			if err != nil {
				t.Fatalf("GetPrivateDataIfNoneMatch() error = %v", err)
			}
			if notModified || !bytes.Equal(data, privateData) || etag != wantETag {
				t.Errorf("GetPrivateDataIfNoneMatch(%q) = %q, %q, %v; want the data, %q, false", ifNoneMatch, data, etag, notModified, wantETag)
			}
		})
	}

	t.Run("unknown user", func(t *testing.T) {
		unknown := domain.NewUserID()
		if _, err := service.GetUserWithoutPrivateData(ctx, unknown); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("GetUserWithoutPrivateData(unknown) error = %v, want ErrNotFound", err)
		}
		if _, err := service.GetPrivateDataETag(ctx, unknown); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("GetPrivateDataETag(unknown) error = %v, want ErrNotFound", err)
		}
		if _, _, _, err := service.GetPrivateDataIfNoneMatch(ctx, unknown, `"x"`); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("GetPrivateDataIfNoneMatch(unknown) error = %v, want ErrNotFound", err)
		}
	})
}
