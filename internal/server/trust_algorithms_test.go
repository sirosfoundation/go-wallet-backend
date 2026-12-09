package server

import (
	"testing"

	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/trust"
)

func TestTrustJWTAlgorithms(t *testing.T) {
	es256, _ := sigalg.ByName("ES256")
	es384, _ := sigalg.ByName("ES384")
	cfg := &config.Config{}
	if got := trustJWTAlgorithms(cfg); !got.Has(es256) || !got.Has(es384) {
		t.Error("unset: the default list is expected")
	}
	cfg.Trust.JWTAlgorithms = []string{"ES384"}
	if got := trustJWTAlgorithms(cfg); got.Has(es256) || !got.Has(es384) {
		t.Error("listed: exactly the list is expected")
	}
	// A list that does not resolve accepts nothing.
	cfg.Trust.JWTAlgorithms = []string{"ES384", "nope"}
	if got := trustJWTAlgorithms(cfg); got.Has(es256) || got.Has(es384) {
		t.Error("invalid: nothing is expected")
	}
}

// The engine provider installs trust.jwt_algorithms, so engine-only mode
// verifies JWTs against the configured list.
func TestNewEngineProvider_InstallsTrustJWTAlgorithms(t *testing.T) {
	t.Cleanup(func() { trust.SetJWTAlgorithms(sigalg.DefaultSet()) })
	trust.SetJWTAlgorithms(sigalg.DefaultSet())

	cfg := minimalEngineConfig(config.HTTPClientConfig{})
	cfg.Trust.JWTAlgorithms = []string{"ES384"}
	if _, err := NewEngineProvider(cfg, zap.NewNop(), nil, nil, nil); err != nil {
		t.Fatalf("NewEngineProvider: %v", err)
	}
	es256, _ := sigalg.ByName("ES256")
	es384, _ := sigalg.ByName("ES384")
	if got := trust.JWTAlgorithms(); got.Has(es256) || !got.Has(es384) {
		t.Error("trust.jwt_algorithms was not installed")
	}
}
