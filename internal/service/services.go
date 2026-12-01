package service

import (
	"context"

	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"

	"github.com/sirosfoundation/go-wallet-backend/internal/assurance"
	"github.com/sirosfoundation/go-wallet-backend/internal/engine"
	"github.com/sirosfoundation/go-wallet-backend/internal/storage"
	"github.com/sirosfoundation/go-wallet-backend/pkg/audit"
	"github.com/sirosfoundation/go-wallet-backend/pkg/config"
	"github.com/sirosfoundation/go-wallet-backend/pkg/sigalg"
	"github.com/sirosfoundation/go-wallet-backend/pkg/trust"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
)

// Services aggregates all application services
type Services struct {
	User                *UserService
	Tenant              *TenantService
	UserTenant          *UserTenantService
	WebAuthn            *WebAuthnService
	Credential          *CredentialService
	Issuer              *IssuerService
	Verifier            *VerifierService
	Keystore            *KeystoreService
	Proxy               *ProxyService
	Helper              *HelperService
	WalletProvider      *WalletProviderService
	WIA                 *WIAService
	Status              *StatusService // verified Token Status List API; nil when status_check.enabled is false
	FIDO2Attestation    *FIDO2AttestationService
	TokenBlacklist      *TokenBlacklist
	ChallengeCleanup    *ChallengeCleanupWorker
	AAGUIDValidator     *AAGUIDValidator
	TrustedPasskeyChain *privatedata.TrustedPasskeyChain
	SessionPermits      *privatedata.SessionPermits
}

// registerAppAttestAssertionVerifier registers the App Attest assertion
// verifier. App Attest assertions as instance-key evidence need the stored
// attested keys, so they exist only where native attestation does.
func registerAppAttestAssertionVerifier(cfg *config.Config, store storage.Store, wiaSvc *WIAService, keyChecker *instanceKeyChecker, logger *zap.Logger) {
	nat := cfg.WalletProvider.Attestation.NativeAttestation
	if !nat.Enabled || nat.AppleAppID == "" || store.AppAttestKeys() == nil {
		return
	}
	v, err := NewAppAttestAssertionVerifier(store.AppAttestKeys(), nat.AppleAppID, nat.AppleAppAttestEnvironment, logger)
	if err != nil {
		logger.Warn("app_attest_assertion key attestation is not available", zap.Error(err))
		return
	}
	wiaSvc.RegisterInstanceKeyVerifier(v)
	// Stored assertion evidence is re-checked against its App Attest key on
	// every use (revocation, configuration).
	keyChecker.register(v)
}

// applyTrustJWTAlgorithms installs trust.jwt_algorithms as the list pkg/trust
// verifies JWTs against. Config.Validate has checked the list; an unusable one
// accepts nothing.
func applyTrustJWTAlgorithms(cfg *config.Config, logger *zap.Logger) {
	trustAlgs, err := sigalg.SetOrDefault(cfg.Trust.JWTAlgorithms)
	if err != nil {
		logger.Error("trust.jwt_algorithms is invalid; no JWT signature will be accepted", zap.Error(err))
	}
	trust.SetJWTAlgorithms(trustAlgs)
}

// newWebAuthnServiceForServer builds the WebAuthn service with its audit
// emitter, or returns nil when it cannot be built.
func newWebAuthnServiceForServer(store storage.Store, cfg *config.Config, logger *zap.Logger, validator *AAGUIDValidator) *WebAuthnService {
	webauthnSvc, err := NewWebAuthnServiceWithValidator(store, cfg, logger, validator)
	if err != nil {
		logger.Warn("Failed to create WebAuthn service", zap.Error(err))
		// Continue without WebAuthn - it will be nil
		return nil
	}
	// Use the shared SET audit emitter constructor so security events
	// (e.g. clone-authenticator warnings) are audited whenever cfg.Audit
	// is enabled, consistent with WIA/admin-API auditing.
	webauthnSvc.SetAuditEmitter(audit.NewFromConfig(cfg, logger))
	webauthnSvc.SetAuditIdentityConfig(cfg.Audit)
	return webauthnSvc
}

// NewServices creates a new Services instance
func NewServices(store storage.Store, cfg *config.Config, logger *zap.Logger) *Services {
	// Create AAGUID validator first since WebAuthn service needs it
	aaguidValidator := NewAAGUIDValidator(cfg.Security.AAGUIDBlacklist, logger)

	webauthnSvc := newWebAuthnServiceForServer(store, cfg, logger, aaguidValidator)

	applyTrustJWTAlgorithms(cfg, logger)

	wpSvc := NewWalletProviderService(cfg, logger, store.WalletInstances(), store.KeyAttestations())
	fido2Svc := NewFIDO2AttestationService(cfg, store.WalletInstances(), store.KeyAttestations(), engine.NewTrustService(cfg, logger), logger)
	// The assurance preview runs the same FIDO2 verifier in dry-run.
	wpSvc.SetFIDO2Verifier(fido2Svc)
	// One re-check of stored instance-key evidence (revocation, expiry) is
	// shared by the WIA path and the assurance preview.
	androidVerifier := newAndroidKeyVerifierForServer(cfg, logger)
	keyChecker := newInstanceKeyChecker(logger)
	keyChecker.register(androidVerifier)
	// A stored FIDO2 record is re-checked against the current key_algorithms.
	keyChecker.register(fido2Svc)
	wpSvc.SetInstanceKeyChecker(keyChecker)
	var assessor *assurance.Assessor
	if cfg.WalletProvider.Attestation.Assurance.Enabled {
		// cmd/server refuses to start on a bad policy (assurance.CheckConfig);
		// if one still fails to load here, Key Attestation fails closed
		// (ErrAssuranceUnavailable) rather than using another procedure.
		if a, err := assurance.NewFromConfig(cfg.WalletProvider.Attestation.Assurance, logger); err != nil {
			logger.Error("assurance policy failed to load; key attestation and WIA will fail closed", zap.Error(err))
		} else {
			assessor = a
			wpSvc.SetAssessor(assessor)
		}
	}

	// WIA shares the same signing key as the wallet provider. Uses
	// HasSigningKey (not IsSupported) because "ietf"-mode WIA only needs a
	// signing key, not a certificate — IsSupported additionally requires a
	// certificate chain, which is only mandatory for Key Attestation and
	// "etsi"-mode WIA.
	var wiaSvc *WIAService
	if cfg.WalletProvider.WIA.Enabled && wpSvc.HasSigningKey() {
		var challengeStore WIAChallengeStore
		// Use MongoDB-backed challenge store if the underlying storage is MongoDB.
		type databaseProvider interface {
			Database() *mongo.Database
		}
		if dbp, ok := store.(databaseProvider); ok {
			cs, err := NewMongoWIAChallengeStore(context.Background(), dbp.Database(), maxChallenges, maxChallengesPerTenant)
			if err != nil {
				logger.Warn("Failed to create MongoDB WIA challenge store, falling back to memory", zap.Error(err))
			} else {
				challengeStore = cs
			}
		}
		// Use the shared SET audit emitter constructor so WIA issuance events are
		// audited whenever cfg.Audit is enabled, consistent with admin-API auditing.
		wiaAuditor := audit.NewFromConfig(cfg, logger)
		wiaSvc = NewWIAService(cfg, logger, wpSvc.jwtSigner, wpSvc.certChain, store.WalletInstances(), wiaAuditor, challengeStore)
		wiaSvc.SetAssessor(assessor)
		wiaSvc.SetKeyAttestations(store.KeyAttestations())
		wiaSvc.SetAppAttestKeys(store.AppAttestKeys())
		registerAppAttestAssertionVerifier(cfg, store, wiaSvc, keyChecker, logger)
		// Instance-key evidence verifiers, one line per key_attestation type.
		wiaSvc.RegisterInstanceKeyVerifier(androidVerifier)
		wiaSvc.SetInstanceKeyChecker(keyChecker)
		// A signing key alone is enough to construct WIAService, but "etsi"
		// mode additionally requires a certificate chain (see IsSupported).
		// Leaving wiaSvc non-nil here would register the WIA routes, but
		// every actual call would fail with ErrWIANotSupported, which the
		// handlers map to a generic 500 rather than the clean 503
		// WIA_NOT_SUPPORTED they already return for services.WIA == nil -
		// nil it out here so that existing check covers this case too.
		if !wiaSvc.IsSupported() {
			wiaSvc = nil
		}
	}

	userSvc := NewUserService(store, cfg, logger)
	revocationStore, err := NewRevocationStore(context.Background(), cfg.Security.TokenBlacklist, store, logger)
	if err != nil {
		// Never fall back to memory on a configured shared store: every
		// revocation operation fails (and so refuses) until restart.
		logger.Error("Token revocation store unavailable; authenticated requests will be refused", zap.Error(err))
		revocationStore = unavailableRevocationStore{err: err}
	}
	tokenBlacklist := NewTokenBlacklistWithStore(cfg.Security.TokenBlacklist, logger, revocationStore)
	// Wire the blacklist into UserService so DeleteUser can revoke all of a
	// deleted user's previously-issued tokens (#383), mirroring the
	// SetSessionCleaner pattern below - but wired here, rather than by an
	// external caller like cmd/server/main.go does for SetSessionCleaner,
	// since both objects are already owned by this constructor.
	userSvc.SetTokenBlacklist(tokenBlacklist)
	trustSvc := engine.NewTrustService(cfg, logger)

	trustedPasskeyChain := NewTrustedPasskeyChainService(store, logger)
	sessionPermits := NewSessionPermitsService(store, trustedPasskeyChain, logger)

	return &Services{
		User:                userSvc,
		TrustedPasskeyChain: trustedPasskeyChain,
		SessionPermits:      sessionPermits,
		Tenant:              NewTenantService(store, logger),
		UserTenant:          NewUserTenantService(store, logger),
		WebAuthn:            webauthnSvc,
		Credential:          NewCredentialService(store, cfg, logger),
		Issuer:              NewIssuerService(store, logger),
		Verifier:            NewVerifierService(store, logger),
		Keystore:            NewKeystoreService(store, cfg, logger),
		Proxy:               NewProxyService(cfg, logger),
		Helper:              NewHelperService(logger, cfg.HTTPClient),
		WalletProvider:      wpSvc,
		WIA:                 wiaSvc,
		Status:              NewStatusService(cfg, trustSvc, logger.Named("status")),
		FIDO2Attestation:    fido2Svc,
		TokenBlacklist:      tokenBlacklist,
		ChallengeCleanup:    NewChallengeCleanupWorker(cfg.Security.ChallengeCleanup, store, logger),
		AAGUIDValidator:     aaguidValidator,
	}
}

// Start starts background workers
func (s *Services) Start() {
	if s.TokenBlacklist != nil {
		s.TokenBlacklist.Start()
	}
	if s.ChallengeCleanup != nil {
		s.ChallengeCleanup.Start()
	}
	if s.WIA != nil {
		s.WIA.Start()
	}
}

// Stop gracefully stops background workers
func (s *Services) Stop() {
	if s.WIA != nil {
		s.WIA.Stop()
	}
	if s.ChallengeCleanup != nil {
		s.ChallengeCleanup.Stop()
	}
	if s.TokenBlacklist != nil {
		s.TokenBlacklist.Stop()
	}
	if s.WalletProvider != nil {
		s.WalletProvider.Close()
	}
}
