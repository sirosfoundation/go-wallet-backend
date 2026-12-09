package service

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/domain"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage/memory"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/jwk"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg/sigalgtest"
)

// A stored FIDO2 record is evidence only while its key's algorithm is in the
// current list. A record from before the algorithm was recorded is ES256.
func TestFido2VerifiedFromRecord_KeyAlgorithms(t *testing.T) {
	rec := func(alg string) *domain.KeyAttestationRecord {
		return &domain.KeyAttestationRecord{Kind: domain.KeyEvidenceFIDO2, AAGUID: "a", KeyAlgorithm: alg}
	}
	for _, tc := range []struct {
		name string
		rec  *domain.KeyAttestationRecord
		set  sigalg.Set
		want bool
	}{
		{"ES384 record, default list", rec("ES384"), sigalg.DefaultSet(), true},
		{"ES384 record, list narrowed to ES256", rec("ES384"), sigalg.MustSet("ES256"), false},
		{"ML-DSA record, listed", rec("ML-DSA-65"), sigalg.MustSet("ML-DSA-65"), true},
		{"legacy record, ES256 listed", rec(""), sigalg.MustSet("ES256"), true},
		{"legacy record, list without ES256", rec(""), sigalg.MustSet("ES384"), false},
		{"unknown algorithm", rec("nope"), sigalg.DefaultSet(), false},
		{"empty list", rec("ES256"), sigalg.Set{}, false},
		{"another kind", &domain.KeyAttestationRecord{Kind: domain.KeyEvidenceAndroidKey, KeyAlgorithm: "ES256"}, sigalg.DefaultSet(), false},
	} {
		if got := fido2VerifiedFromRecord(tc.rec, tc.set) != nil; got != tc.want {
			t.Errorf("%s: evidence = %v, want %v", tc.name, got, tc.want)
		}
		if got := isFIDO2KeyEvidence(tc.rec, tc.set); got != tc.want {
			t.Errorf("%s: isFIDO2KeyEvidence = %v, want %v", tc.name, got, tc.want)
		}
	}

	cfg := &config.Config{}
	es256, _ := sigalg.ByName("ES256")
	if !fido2KeyAlgorithms(cfg).Has(es256) {
		t.Error("unset list: the default is expected")
	}
	cfg.WalletProvider.Attestation.FIDO2Attestation.KeyAlgorithms = []string{"ES256", "nope"}
	if fido2KeyAlgorithms(cfg).Has(es256) {
		t.Error("a list that does not resolve must accept nothing")
	}
}

// Narrowing fido2_attestation.key_algorithms withdraws stored evidence: a
// batch whose key has a P-384 record keeps its client-declared key storage
// under a list with ES384 and loses it under one without.
func TestGenerateKeyAttestation_Fido2KeyAlgorithmsApplyToStoredEvidence(t *testing.T) {
	svc, instances, keyAttestations := newTestWalletProviderServiceWithInstances(t)
	const instanceID = "test-instance-p384"
	if err := instances.Upsert(context.Background(), &domain.WalletInstance{ID: instanceID}); err != nil {
		t.Fatal(err)
	}
	m, err := jwk.FromPublicKey(sigalgtest.GenerateKey(t, "ES384").Public())
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := jwk.Thumbprint(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyAttestations.MarkKeyAttested(context.Background(), &domain.KeyAttestationRecord{
		KeyThumbprint: thumbprint, WalletInstanceID: instanceID, VerifiedAt: time.Now().UTC(), KeyAlgorithm: "ES384",
	}); err != nil {
		t.Fatal(err)
	}

	keyStorage := func(list []string) interface{} {
		svc.cfg.WalletProvider.Attestation.FIDO2Attestation.KeyAlgorithms = list
		ka, err := svc.GenerateKeyAttestation(context.Background(), []map[string]interface{}{m}, "test-nonce",
			&SecurityProperties{KeyStorage: []string{"iso_18045_high"}}, instanceID, "")
		if err != nil {
			t.Fatalf("GenerateKeyAttestation: %v", err)
		}
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(ka, claims); err != nil {
			t.Fatal(err)
		}
		return claims["key_storage"]
	}
	high := func(v interface{}) bool {
		ks, ok := v.([]interface{})
		return ok && len(ks) == 1 && ks[0] == "iso_18045_high"
	}
	if got := keyStorage(nil); !high(got) {
		t.Errorf("default list: key_storage = %v", got)
	}
	if got := keyStorage([]string{"ES384"}); !high(got) {
		t.Errorf("ES384 listed: key_storage = %v", got)
	}
	if got := keyStorage([]string{"ES256"}); high(got) {
		t.Errorf("list narrowed to ES256: key_storage = %v, the stored P-384 evidence still counts", got)
	}
}

// A stored FIDO2 record outside the current list is no instance-key evidence
// either: the shared checker drops it before any evidence slot is built from
// it, and NewServices registers that check.
func TestFido2StoredEvidence_RecheckedAsInstanceKeyEvidence(t *testing.T) {
	cfg := &config.Config{}
	svc := NewFIDO2AttestationService(cfg, nil, nil, nil, zap.NewNop())
	checker := newInstanceKeyChecker(zap.NewNop())
	checker.register(svc)
	rec := &domain.KeyAttestationRecord{Kind: domain.KeyEvidenceFIDO2, Home: domain.KeyHomeFIDO2Hardware, KeyThumbprint: "jkt", KeyAlgorithm: "ES384"}

	got, err := checker.usable(context.Background(), nil, rec)
	if err != nil || got != rec {
		t.Fatalf("default list: got %v, %v", got, err)
	}
	cfg.WalletProvider.Attestation.FIDO2Attestation.KeyAlgorithms = []string{"ES256"}
	got, err = checker.usable(context.Background(), nil, rec)
	if err != nil || got != nil {
		t.Fatalf("list narrowed to ES256: got %v, %v", got, err)
	}
	res, err := svc.Recheck(context.Background(), rec, time.Now())
	if err != nil || res.Verdict != RecheckNotQualifying || res.Reason != NoHomeKeyAlgorithmNotAccepted {
		t.Fatalf("Recheck = %+v, %v", res, err)
	}

	services := NewServices(memory.NewStore(), &config.Config{
		Server: config.ServerConfig{Host: "localhost", Port: 8080, RPID: "localhost", RPOrigin: "http://localhost:8080", RPName: "Test Wallet"},
		JWT:    config.JWTConfig{Secret: "test-secret", Issuer: "test-wallet"},
	}, zap.NewNop())
	if services.WalletProvider.keyChecker == nil || services.WalletProvider.keyChecker.rechecks[domain.KeyEvidenceFIDO2] == nil {
		t.Fatal("NewServices does not re-check stored FIDO2 evidence")
	}
}
