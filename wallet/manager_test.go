package wallet

import (
	"context"
	"encoding/binary"
	"errors"
	"iter"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest/keyvaultmock"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestWalletID verifies that Wallet.ID returns the cached runtime ID.
func TestWalletID(t *testing.T) {
	t.Parallel()

	w := &Wallet{id: 42}

	require.Equal(t, uint32(42), w.ID())
}

// TestManagerBuildsWalletsFromRuntimePolicy verifies sibling SQL Wallets use
// inherited and explicit policy while retaining independent mutable snapshots.
func TestManagerBuildsWalletsFromRuntimePolicy(t *testing.T) {
	t.Parallel()

	// Arrange: Configure exact Store creations for inherited, disabled and
	// explicit lookahead policies using the same Manager snapshot.
	const (
		secondWalletName = "second"
		thirdWalletName  = "third"
	)

	store := &walletmock.Store{}
	for i, name := range []string{"first", secondWalletName, thirdWalletName} {
		walletID := uint32(i + 1)
		store.On(
			"CreateWallet", mock.Anything,
			mock.MatchedBy(func(params db.CreateWalletParams) bool {
				return params.Name == name
			}),
		).Return(&db.WalletInfo{
			ID:          walletID,
			Name:        name,
			IsWatchOnly: true,
		}, nil).Once()
		store.On("GetWallet", mock.Anything, name).Return(
			&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil,
		).Once()
		store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
			WalletID: walletID,
		}).
			Return([]db.AccountInfo{}, nil).Once()
		store.On("DeleteExpiredLeases", mock.Anything, walletID).
			Return(nil).Once()
	}

	manager := testSQLManager(t, store)
	chainSource := manager.config.ChainSource
	manager.config.SyncMethod = SyncMethodFullBlocks
	manager.config.WalletSyncRetryInterval = 2 * time.Second
	manager.config.RecoveryWindow = 12
	manager.config.AutoLockDuration = 3 * time.Minute
	manager.config.MaxCFilterItems = 50
	params := CreateWalletParams{
		Mode:              ModeShell,
		WatchOnly:         true,
		PrivatePassphrase: []byte("private"),
	}

	// Act: Create Wallets with inherited, zero and nonzero lookahead, then
	// mutate one network snapshot after all three are assembled.
	params.Name = "first"
	first, err := manager.Create(t.Context(), params)
	require.NoError(t, err)

	zero := uint32(0)
	params.Name = secondWalletName
	params.RecoveryWindow = &zero
	second, err := manager.Create(t.Context(), params)
	require.NoError(t, err)

	window := uint32(32)
	params.Name = thirdWalletName
	params.RecoveryWindow = &window
	third, err := manager.Create(t.Context(), params)
	require.NoError(t, err)

	first.cfg.ChainParams.Name = "mutated"

	// Assert: Verify the caller-owned source is shared while scalar policy is
	// copied, explicit overrides stay local, and each Store call occurs
	// exactly once.
	require.Same(t, chainSource, first.cfg.Chain)
	require.Same(t, chainSource, second.cfg.Chain)
	require.Equal(t, SyncMethodFullBlocks, first.cfg.SyncMethod)
	require.Equal(t, first.cfg.SyncMethod, second.cfg.SyncMethod)
	require.Equal(t, 2*time.Second, first.cfg.WalletSyncRetryInterval)
	require.Equal(t, first.cfg.WalletSyncRetryInterval,
		second.cfg.WalletSyncRetryInterval)
	require.Equal(t, uint32(12), first.cfg.RecoveryWindow)
	require.Zero(t, second.cfg.RecoveryWindow)
	require.Equal(t, window, third.cfg.RecoveryWindow)
	require.Equal(t, uint32(12), manager.config.RecoveryWindow)
	require.Equal(t, 3*time.Minute, first.cfg.AutoLockDuration)
	require.Equal(t, first.cfg.AutoLockDuration, second.cfg.AutoLockDuration)
	require.Equal(t, uint32(50), first.cfg.MaxCFilterItems)
	require.Equal(t, first.cfg.MaxCFilterItems, second.cfg.MaxCFilterItems)
	require.NotEqual(t, first.cfg.ChainParams.Name,
		second.cfg.ChainParams.Name)
}

// TestManagerCreateRecoveryValidation verifies excessive lookahead is rejected
// before persistence and a corrected request can create the same Wallet name.
func TestManagerCreateRecoveryValidation(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the existing real SQL fixture and valid creation input,
	// changing only the lookahead to exceed the supported recovery maximum.
	manager := testSQLiteManager(t)
	base := sqliteCreateParams(t)
	window := uint32(MaxRecoveryWindow + 1)
	params := base
	params.RecoveryWindow = &window

	// Act: Submit the excessive recovery request through public creation.
	w, err := manager.Create(t.Context(), params)

	// Assert: Rejection publishes no handle and consumes no durable identity;
	// corrected input must still create the same name on the same Manager.
	require.Nil(t, w)
	require.ErrorIs(t, err, ErrWalletParams)
	_, err = manager.Create(t.Context(), base)
	require.NoError(t, err)
}

// TestManagerCreateSuccess verifies that a wallet can be successfully created
// in various modes. It checks that the Manager correctly initializes the
// wallet structure and registers it for tracking.
func TestManagerCreateSuccess(t *testing.T) {
	t.Parallel()

	// Pre-calculate common setup values to be used in multiple test cases.
	// This ensures we have valid cryptographic material ready for import
	// scenarios.
	seed, err := hdkeychain.GenerateSeed(hdkeychain.RecommendedSeedLen)
	require.NoError(t, err)

	rootKey, err := hdkeychain.NewMaster(seed, &chainParams)
	require.NoError(t, err)

	// Create an account XPub for ModeShell testing.
	// Derive account key: m/44'/0'/0'
	acctKey, err := rootKey.Derive(hdkeychain.HardenedKeyStart + 44)
	require.NoError(t, err)
	acctKey, err = acctKey.Derive(hdkeychain.HardenedKeyStart + 0)
	require.NoError(t, err)
	acctKey, err = acctKey.Derive(hdkeychain.HardenedKeyStart + 0)
	require.NoError(t, err)
	acctXPub, err := acctKey.Neuter()
	require.NoError(t, err)

	// Supply zero explicitly so the shell retains its origin metadata.
	fingerprint := MasterFingerprint(0)

	// Arrange: Define test cases for different creation modes.
	tests := []struct {
		name   string
		params CreateWalletParams
	}{

		{
			name: "ModeGenSeed",
			params: CreateWalletParams{
				Mode:              ModeGenSeed,
				PrivatePassphrase: []byte("private"),
				Birthday:          time.Now(),
			},
		},
		{
			name: "ModeImportSeed",
			params: CreateWalletParams{
				Mode:              ModeImportSeed,
				Seed:              seed,
				PrivatePassphrase: []byte("private"),
				Birthday:          time.Now(),
			},
		},
		{
			name: "ModeImportExtKey",
			params: CreateWalletParams{
				Mode:              ModeImportExtKey,
				RootKey:           rootKey,
				PrivatePassphrase: []byte("private"),
				Birthday:          time.Now(),
			},
		},
		{
			name: "ModeShell",
			params: CreateWalletParams{
				Mode: ModeShell,
				InitialAccounts: []ImportAccountParams{{
					XPub:                 acctXPub,
					MasterKeyFingerprint: &fingerprint,
					Name:                 "test-shell-account",
					AddrType:             waddrmgr.NestedWitnessPubKey,
				}},
				WatchOnly: true,
				Birthday:  time.Now(),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := testKVDBManager(t)

			// Act: Attach the durable identity to the mode-specific request and
			// create it through the Manager-owned runtime policy.
			params := tc.params
			params.Name = testWalletName
			params.PubPassphrase = []byte("public")
			w, err := m.Create(t.Context(), params)

			// Verify that the wallet was created successfully and returned
			// without error.
			require.NoError(t, err)
			require.NotNil(t, w)
			require.Zero(t, w.ID())

			// Creation has settled, and this fixture has no native input
			// or further requests that could change the published Wallet set.
			loadedW, ok := m.wallets[testWalletName]
			require.True(t, ok)
			require.Same(t, w, loadedW)

			// If ModeShell, verify account was imported.
			if tc.params.Mode == ModeShell {
				info, err := w.cache.GetAccount(
					t.Context(), db.GetAccountQuery{
						WalletID: w.id,
						Scope: db.KeyScope(
							waddrmgr.KeyScopeBIP0049Plus,
						),
						Name: &tc.params.InitialAccounts[0].Name,
					},
				)
				require.NoError(t, err)
				require.Equal(
					t, tc.params.InitialAccounts[0].Name,
					info.AccountName,
				)
			}
		})
	}
}

// createWalletPolicyCase keeps creation inputs and expected outcomes
// together for the single public Manager policy-test loop.
type createWalletPolicyCase struct {
	name       string
	backend    DBBackend
	params     CreateWalletParams
	wantErr    error
	wantErrMsg string
}

// TestCreateWalletParamsPolicy proves invalid modes and genesis identities
// fail before backend creation; successful modes have their own creation test.
func TestCreateWalletParamsPolicy(t *testing.T) {
	t.Parallel()

	// Arrange: Keep valid mode inputs together and vary root metadata
	// independently so a missing check cannot be hidden by another failure.
	seed, err := hdkeychain.GenerateSeed(hdkeychain.RecommendedSeedLen)
	require.NoError(t, err)

	rootKey, err := hdkeychain.NewMaster(seed, &chainParams)
	require.NoError(t, err)
	rootXPub, err := rootKey.Neuter()
	require.NoError(t, err)

	accountKey, err := rootKey.Derive(hdkeychain.HardenedKeyStart + 44)
	require.NoError(t, err)
	accountKey, err = accountKey.Derive(hdkeychain.HardenedKeyStart)
	require.NoError(t, err)
	accountKey, err = accountKey.Derive(hdkeychain.HardenedKeyStart)
	require.NoError(t, err)
	accountXPub, err := accountKey.Neuter()
	require.NoError(t, err)

	// Supply valid zero metadata so rejection fixtures isolate declared
	// paths and script ownership rather than optional origin presence.
	fingerprint := MasterFingerprint(0)
	initialXPub := []ImportAccountParams{
		{
			Name:                 "initial",
			XPub:                 accountXPub,
			MasterKeyFingerprint: &fingerprint,
			AddrType:             waddrmgr.WitnessPubKey,
		},
	}
	initialXPrv := []ImportAccountParams{{XPub: rootKey}}
	initialNil := []ImportAccountParams{{}}

	tests := []createWalletPolicyCase{
		{
			name: "unknown mode",
			params: CreateWalletParams{
				Mode: ModeUnknown,
			},
		},
		{
			name: "generated seed watch-only",
			params: CreateWalletParams{
				Mode:      ModeGenSeed,
				WatchOnly: true,
			},
		},
		{
			name: "generated seed with explicit seed",
			params: CreateWalletParams{
				Mode: ModeGenSeed,
				Seed: seed,
			},
		},
		{
			name: "generated seed with root key",
			params: CreateWalletParams{
				Mode:    ModeGenSeed,
				RootKey: rootKey,
			},
		},
		{
			name: "generated seed with initial account",
			params: CreateWalletParams{
				Mode:            ModeGenSeed,
				InitialAccounts: initialXPub,
			},
		},
		{
			name: "imported seed watch-only",
			params: CreateWalletParams{
				Mode:      ModeImportSeed,
				Seed:      seed,
				WatchOnly: true,
			},
		},
		{
			name: "imported seed missing seed",
			params: CreateWalletParams{
				Mode: ModeImportSeed,
			},
		},
		{
			name: "imported seed with root key",
			params: CreateWalletParams{
				Mode:    ModeImportSeed,
				Seed:    seed,
				RootKey: rootKey,
			},
		},
		{
			name: "imported seed with initial account",
			params: CreateWalletParams{
				Mode:            ModeImportSeed,
				Seed:            seed,
				InitialAccounts: initialXPub,
			},
		},
		{
			name: "private root watch-only",
			params: CreateWalletParams{
				Mode:      ModeImportExtKey,
				RootKey:   rootKey,
				WatchOnly: true,
			},
		},
		{
			name: "extended root missing key",
			params: CreateWalletParams{
				Mode: ModeImportExtKey,
			},
		},
		{
			name: "XPub root spendable",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: rootXPub,
			},
		},
		{
			name: "XPub root watch-only",
			params: CreateWalletParams{
				Mode:      ModeImportExtKey,
				RootKey:   rootXPub,
				WatchOnly: true,
			},
		},
		{
			name: "extended root with seed",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: rootKey,
				Seed:    seed,
			},
		},
		{
			name: "extended root with initial account",
			params: CreateWalletParams{
				Mode:            ModeImportExtKey,
				RootKey:         rootKey,
				InitialAccounts: initialXPub,
			},
		},
		{
			name: "spendable shell",
			params: CreateWalletParams{
				Mode: ModeShell,
			},
		},
		{
			name: "shell with seed",
			params: CreateWalletParams{
				Mode:      ModeShell,
				Seed:      seed,
				WatchOnly: true,
			},
		},
		{
			name: "shell with root key",
			params: CreateWalletParams{
				Mode:      ModeShell,
				RootKey:   rootKey,
				WatchOnly: true,
			},
		},
		{
			name: "shell with nil account key",
			params: CreateWalletParams{
				Mode:            ModeShell,
				WatchOnly:       true,
				InitialAccounts: initialNil,
			},
			wantErrMsg: "needs XPub",
		},
		{
			name: "shell with private account key",
			params: CreateWalletParams{
				Mode:            ModeShell,
				WatchOnly:       true,
				InitialAccounts: initialXPrv,
			},
			wantErrMsg: "needs XPub, not XPrv",
		},
	}

	// Keep genesis fixture variants in a data-only builder so every mode and
	// identity row still exercises the same public call and strict mock.
	tests = append(tests, genesisKeyPolicyCases(
		t, rootKey, initialXPub[0],
	)...)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Allow no backend calls so each rejected input must
			// fail before Vault preparation or Store mutation can begin.
			backend := &managerBackendMock{}
			params := tc.params
			params.Name = testWalletName

			// Validation must leave Store untouched. Fixture cleanup joins work
			// without closing the strictly untouched backend.
			lifetimeCtx, cancel := context.WithCancel(context.Background())
			m := &Manager{
				lifetimeCtx: lifetimeCtx,
				cancel:      cancel,
				wallets:     make(map[string]*Wallet),
				requestChan: make(chan createWalletReq),
				backend:     backend,
				config: ManagerConfig{
					Backend:     tc.backend,
					ChainSource: &bwmock.Chain{},
					ChainParams: chainParams,
				},
			}

			m.started.Store(true)
			m.wg.Go(m.mainLoop)
			t.Cleanup(func() {
				cancel()
				m.wg.Wait()
			})

			// Act: Ask Manager to create from the selected parameter shape,
			// allowing validation to decide whether backend mutation begins.
			wallet, err := m.Create(t.Context(), params)

			// Assert: Invalid genesis input stays a validation error, leaves no
			// published Wallet and never crosses the strict backend boundary.
			require.Nil(t, wallet)
			require.Empty(t, m.wallets)
			require.NotErrorIs(t, err, ErrWalletExists)

			require.ErrorIs(t, err, ErrWalletParams)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}

			if tc.wantErrMsg != "" {
				require.ErrorContains(t, err, tc.wantErrMsg)
			}

			backend.AssertExpectations(t)
		})
	}
}

// genesisKeyPolicyCases constructs only malformed identity fixtures; the
// caller owns Manager invocation, dependency expectations, and assertions.
func genesisKeyPolicyCases(t *testing.T,
	rootKey *hdkeychain.ExtendedKey,
	initialAccount ImportAccountParams) []createWalletPolicyCase {

	t.Helper()

	// Construct malformed roots without a serialization round trip so the
	// public Manager boundary must reject each invalid origin field itself.
	rootPriv, err := rootKey.ECPrivKey()
	require.NoError(t, err)

	rootDepth := hdkeychain.NewExtendedKey(
		rootKey.Version(), rootPriv.Serialize(), rootKey.ChainCode(),
		[]byte{0, 0, 0, 0}, 1, 0, true,
	)
	rootParent := hdkeychain.NewExtendedKey(
		rootKey.Version(), rootPriv.Serialize(), rootKey.ChainCode(),
		[]byte{0, 0, 0, 1}, 0, 0, true,
	)
	rootChild := hdkeychain.NewExtendedKey(
		rootKey.Version(), rootPriv.Serialize(), rootKey.ChainCode(),
		[]byte{0, 0, 0, 0}, 0, 1, true,
	)
	wrongNetworkRoot, err := rootKey.CloneWithVersion(
		chaincfg.MainNetParams.HDPrivateKeyID[:],
	)
	require.NoError(t, err)

	// Keep key material fixed while varying origin metadata and version
	// bytes, proving that neither can distinguish overlapping script owners.
	accountXPub := initialAccount.XPub
	pubKey, err := accountXPub.ECPubKey()
	require.NoError(t, err)

	alias := hdkeychain.NewExtendedKey(
		binary.BigEndian.AppendUint32(
			nil, uint32(waddrmgr.HDVersionTestNetBIP0084),
		),
		pubKey.SerializeCompressed(), accountXPub.ChainCode(),
		[]byte{1, 2, 3, 4}, 3, hdkeychain.HardenedKeyStart+1, false,
	)
	otherFingerprint := MasterFingerprint(1)
	aliasAccount := initialAccount
	aliasAccount.Name = "alias"
	aliasAccount.XPub = alias
	aliasAccount.MasterKeyFingerprint = &otherFingerprint

	// Hybrid BIP49 shares its internal witness branch with the BIP84 alias,
	// so equal payloads still conflict across those different scopes.
	upubVersion := binary.BigEndian.AppendUint32(
		nil, uint32(waddrmgr.HDVersionTestNetBIP0049),
	)
	upub, err := accountXPub.CloneWithVersion(upubVersion)
	require.NoError(t, err)

	plusAccount := initialAccount
	plusAccount.XPub = upub

	// Custom scopes have no canonical schema; leaving their account override
	// absent must fail before dependencies can establish incomplete identity.
	missingSchema := initialAccount
	missingSchema.Scope = &waddrmgr.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}

	// Distinct keys at hardened child zero isolate occupied numbered slots
	// from payload collisions, independently of optional origin metadata.
	otherKey, _ := importAccountTestKey(t, 84)
	numberedFirst := initialAccount
	numberedScope := waddrmgr.KeyScopeBIP0084
	numberedFirst.Scope = &numberedScope
	numberedOther := numberedFirst
	numberedOther.Name = "other"
	numberedOther.XPub = otherKey

	return []createWalletPolicyCase{
		{
			name: "shell custom scope requires schema",
			params: CreateWalletParams{
				Mode:      ModeShell,
				WatchOnly: true,
				InitialAccounts: []ImportAccountParams{
					missingSchema,
				},
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "shell payload overlap within scope",
			params: CreateWalletParams{
				Mode:      ModeShell,
				WatchOnly: true,
				InitialAccounts: []ImportAccountParams{
					initialAccount,
					aliasAccount,
				},
			},
			wantErr: ErrAccountIdentityCollision,
		},
		{
			name: "shell internal overlap across scopes",
			params: CreateWalletParams{
				Mode:      ModeShell,
				WatchOnly: true,
				InitialAccounts: []ImportAccountParams{
					plusAccount,
					aliasAccount,
				},
			},
			wantErr: ErrAccountIdentityCollision,
		},
		{
			name:    "shell declared account number conflict",
			backend: DBBackendKVDB,
			params: CreateWalletParams{
				Mode:      ModeShell,
				WatchOnly: true,
				InitialAccounts: []ImportAccountParams{
					numberedFirst,
					numberedOther,
				},
			},
			wantErr: ErrAccountAlreadyExists,
		},
		{
			name: "root depth must be zero",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: rootDepth,
			},
		},
		{
			name: "root parent fingerprint must be zero",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: rootParent,
			},
		},
		{
			name: "root child index must be zero",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: rootChild,
			},
		},
		{
			name: "root network must match",
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: wrongNetworkRoot,
			},
		},
	}
}

// managerBackendMock is the strict Manager storage-boundary test double.
type managerBackendMock struct {
	mock.Mock
}

// managerBackendMock implements managerBackend.
var _ managerBackend = (*managerBackendMock)(nil)

// listWallets returns the durable data configured by the current test.
func (b *managerBackendMock) listWallets(
	ctx context.Context) ([]*walletData, error) {

	args := b.Called(ctx)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}

	//nolint:forcetypeassert // The strict expectation owns this return type.
	return args.Get(0).([]*walletData), args.Error(1)
}

// create returns the storage result configured by the current test.
func (b *managerBackendMock) create(params CreateWalletParams,
	rootKey *hdkeychain.ExtendedKey, imports []db.CreateImportedAccountParams,
	admission *db.WalletCreateAdmission) (*walletData, error) {

	err := admission.Claim()
	if err != nil {
		return nil, err
	}

	args := b.Called(admission.Context(), params, rootKey, imports)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}

	//nolint:forcetypeassert // The strict expectation owns this return type.
	return args.Get(0).(*walletData), args.Error(1)
}

// close returns the configured backend ownership-release result.
func (b *managerBackendMock) close() error {
	args := b.Called()
	return args.Error(0)
}

// newManagerLifecycleTest supplies strict backend and chain dependencies;
// fixture cleanup joins runtime work before verifying their expected calls.
func newManagerLifecycleTest(t *testing.T,
	backend *managerBackendMock, source *bwmock.Chain) *Manager {

	t.Helper()

	// Manager owns the service lifetime; fixture Stop joins before assertions.
	lifetimeCtx, cancel := context.WithCancel(context.Background())
	manager := &Manager{
		lifetimeCtx:    lifetimeCtx,
		cancel:         cancel,
		wallets:        make(map[string]*Wallet),
		requestChan:    make(chan createWalletReq),
		stopWalletChan: make(chan *Wallet),
		backend:        backend,
		config: ManagerConfig{
			ChainSource: source,
			ChainParams: chainParams,
		},
	}

	// LIFO cleanup keeps the mocked dependencies alive until shutdown joins.
	t.Cleanup(func() {
		backend.AssertExpectations(t)
		source.AssertExpectations(t)
	})
	t.Cleanup(func() {
		_ = stopManagerForTest(t, manager)
	})

	return manager
}

// TestManagerStartStopPublishesStableSet verifies only the admitted Start
// returns the complete ordered set, without rebuilding an active runtime.
func TestManagerStartStopPublishesStableSet(t *testing.T) {
	t.Parallel()

	// Arrange: Use real Wallet startup dependencies and a strict one-shot
	// discovery expectation to verify complete, ordered publication.

	data := make([]*walletData, 0, 2)
	for i, name := range []string{"first", "second"} {
		_, deps := createTestWalletWithMocks(t)
		id := uint32(i + 1)

		deps.store.On("GetWallet", mock.Anything, name).Return(
			&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil,
		).Once()
		deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
			WalletID: id,
		}).Return([]db.AccountInfo{}, nil).Once()
		deps.store.On("DeleteExpiredLeases", mock.Anything, id).
			Return(nil).Once()
		deps.vault.On("Lock").Return().Once()
		data = append(data, &walletData{
			id:    id,
			name:  name,
			store: deps.store,
			vault: deps.vault,
		})
	}

	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Return(data, nil).Once()
	backend.On("close").Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)
	chain, ok := manager.config.ChainSource.(*bwmock.Chain)
	require.True(t, ok)
	chain.On("IsCurrent").Return(false).Maybe()

	// Act: Publish the durable set, then reject another Start without
	// querying storage again or exposing a replacement set.
	wallets, err := manager.Start(t.Context())

	// Hold Stop before its callback cancels the lifetime or clears started.
	// A second Start during that pause must reject the still-running Manager
	// without rebuilding Wallets or touching storage again.
	reserved, release := make(chan struct{}), make(chan struct{})
	releaseStop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseStop)

	cancel := manager.cancel
	manager.cancel = sync.OnceFunc(func() {
		close(reserved)
		<-release
		cancel()
	})

	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()

	<-reserved

	late, lateErr := manager.Start(t.Context())

	releaseStop()

	stopErr := <-stopped

	// Assert: The rejected call returns no pointers, while Start exposes
	// every durable Wallet in the backend's stable identifier order. The
	// repeated-start diagnostic explains the rejection to callers.
	require.Nil(t, late)
	require.ErrorIs(t, lateErr, ErrStateForbidden)
	require.ErrorContains(t, lateErr, "already started")
	require.NoError(t, stopErr)
	require.NoError(t, err)
	require.Len(t, wallets, 2)

	for i, w := range wallets {
		require.Equal(t, uint32(i+1), w.ID())
	}
}

// TestManagerStartFailureCleansPartialSet verifies failed startup drains
// its partially assembled Wallet set before returning the primary error.
func TestManagerStartFailureCleansPartialSet(t *testing.T) {
	t.Parallel()

	// Arrange: The second Wallet fails its birthday read. Hold the first
	// Wallet's real vault cleanup so the primary error cannot escape before
	// the original call finishes cleaning up its partially started set.
	_, firstDeps := createTestWalletWithMocks(t)
	_, secondDeps := createTestWalletWithMocks(t)
	startErr := errors.New("birthday unavailable")

	firstDeps.store.On("GetWallet", mock.Anything, "first").Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil,
	).Once()
	firstDeps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 1,
	}).Return([]db.AccountInfo{}, nil).Once()
	firstDeps.store.On("DeleteExpiredLeases", mock.Anything, uint32(1)).
		Return(nil).Once()
	secondDeps.store.On("GetWallet", mock.Anything, "second").
		Return(nil, startErr).Once()

	cleanupEntered := make(chan struct{})
	releaseCleanup := make(chan struct{})
	firstDeps.vault.On("Lock").Run(func(mock.Arguments) {
		close(cleanupEntered)
		<-releaseCleanup
	}).Return().Once()

	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Return([]*walletData{
		{
			id:    1,
			name:  "first",
			store: firstDeps.store,
			vault: firstDeps.vault,
		},
		{
			id:    2,
			name:  "second",
			store: secondDeps.store,
			vault: secondDeps.vault,
		},
	}, nil).Once()
	backend.On("close").Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)
	chain, ok := manager.config.ChainSource.(*bwmock.Chain)
	require.True(t, ok)
	chain.On("IsCurrent").Return(false).Maybe()

	// Preserve both return values to detect any partial Wallet publication
	// alongside the primary startup failure.
	type startOutcome struct {
		wallets []*Wallet
		err     error
	}

	firstResult := make(chan startOutcome, 1)

	// Act: Hold the original attempt in cleanup, verify it has not returned,
	// then release the Wallet and collect the completed startup failure.
	go func() {
		wallets, err := manager.Start(t.Context())
		firstResult <- startOutcome{
			wallets: wallets,
			err:     err,
		}
	}()

	<-cleanupEntered

	select {
	case result := <-firstResult:
		close(releaseCleanup)
		t.Fatalf("Start returned before cleanup completed: %v", result.err)
	default:
	}

	close(releaseCleanup)

	first := <-firstResult
	terminalWallets, terminalErr := manager.Start(t.Context())

	// Assert: No partial pointers escape startup. The original call
	// returns its primary failure after storage closes; a later Start
	// cannot reuse the failed Manager.
	require.Nil(t, first.wallets)
	require.ErrorIs(t, first.err, startErr)
	require.Nil(t, terminalWallets)
	require.ErrorIs(t, terminalErr, ErrManagerStopped)

	w, err := manager.Create(t.Context(), CreateWalletParams{})
	require.Nil(t, w)
	require.ErrorIs(t, err, ErrManagerStopped)
}

// TestManagerStartCancellationCleansUp verifies the caller's cancellation
// reaches discovery and its failure returns only after storage cleanup.
func TestManagerStartCancellationCleansUp(t *testing.T) {
	t.Parallel()

	// Arrange: Discovery waits on the supplied context. The close callback
	// signals the cleanup boundary that must precede the caller's result.
	entered := make(chan struct{})
	closed := make(chan struct{})
	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Run(func(args mock.Arguments) {
		close(entered)
		ctx, ok := args.Get(0).(context.Context)
		if !ok {
			t.Error("discovery requires a context")

			return
		}

		<-ctx.Done()
	}).Return(nil, context.Canceled).Once()
	backend.On("close").Run(func(mock.Arguments) {
		close(closed)
	}).Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	result := make(chan error, 1)

	// Act: Cancel only after discovery has begun, exercising cancellation
	// of accepted work rather than a request rejected before admission.
	go func() {
		_, err := manager.Start(ctx)
		result <- err
	}()

	<-entered
	cancel()

	err := <-result

	// Assert: The caller receives cancellation after synchronous cleanup,
	// with no detached attempt left to hold the backend open.
	require.ErrorIs(t, err, context.Canceled)

	select {
	case <-closed:
	default:
		t.Fatal("Start returned before closing storage")
	}
}

// TestManagerStopWaitsForCleanup verifies the accepted Stop joins backend
// closure and returns its cleanup failure directly.
func TestManagerStopWaitsForCleanup(t *testing.T) {
	t.Parallel()

	// Arrange: Start an empty Manager and hold its backend closure so the
	// accepted Stop cannot report completion before the resource is released.
	entered := make(chan struct{})
	release := make(chan struct{})
	closeErr := errors.New("backend close")
	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Return([]*walletData{}, nil).Once()
	backend.On("close").Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(closeErr).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)

	releaseWork := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseWork)

	_, err := manager.Start(t.Context())
	require.NoError(t, err)

	// Act: Stop the started Manager and observe its result while storage is
	// held, then allow the resource owner to finish cleanup.
	result := make(chan error, 1)
	go func() { result <- manager.Stop() }()

	<-entered

	select {
	case err := <-result:
		t.Fatalf("Stop returned before storage cleanup: %v", err)
	default:
	}

	releaseWork()

	// Assert: The accepted caller receives the backend failure after closure;
	// the strict close expectation rules out a second resource release.
	require.ErrorIs(t, <-result, closeErr)
}

// TestManagerStopRejectsStopped verifies invalid Stop calls leave cleanup to
// the accepted lifecycle, including while that cleanup remains unfinished.
func TestManagerStopRejectsStopped(t *testing.T) {
	t.Parallel()

	t.Run("initial stopped", func(t *testing.T) {
		t.Parallel()

		// Arrange: Keep the newly constructed Manager Stopped. Strict calls
		// permit one later startup and one close by its accepted Stop only.
		backend := &managerBackendMock{}
		backend.On("listWallets", mock.Anything).
			Return([]*walletData{}, nil).Once()
		backend.On("close").Return(nil).Once()

		source := &bwmock.Chain{}
		manager := newManagerLifecycleTest(t, backend, source)

		// Act: Reject Stop before startup, then exercise the intended lifecycle
		// to verify that rejection did not dispose the constructor resources.
		rejected := manager.Stop()
		_, startErr := manager.Start(t.Context())
		stopErr := manager.Stop()

		// Assert: Only the first call is invalid; the subsequent legal calls
		// retain the open backend and complete its single resource release.
		require.ErrorIs(t, rejected, ErrManagerStopped)
		require.NoError(t, startErr)
		require.NoError(t, stopErr)
	})

	t.Run("duplicate during cleanup", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			t.Helper()

			// Arrange: Hold the accepted Stop inside backend closure. A second
			// Stop must reject without joining that held resource operation.
			entered, release := make(chan struct{}), make(chan struct{})
			backend := &managerBackendMock{}
			backend.On("listWallets", mock.Anything).
				Return([]*walletData{}, nil).Once()
			backend.On("close").Run(func(mock.Arguments) {
				close(entered)
				<-release
			}).Return(nil).Once()

			source := &bwmock.Chain{}
			manager := newManagerLifecycleTest(t, backend, source)

			releaseWork := sync.OnceFunc(func() { close(release) })
			t.Cleanup(releaseWork)
			_, err := manager.Start(t.Context())
			require.NoError(t, err)

			// Act: Leave the accepted caller blocked in cleanup, then settle a
			// duplicate caller while the owner still cannot finish the first.
			first, duplicate := make(chan error, 1), make(chan error, 1)
			go func() { first <- manager.Stop() }()

			<-entered

			go func() { duplicate <- manager.Stop() }()

			synctest.Wait()

			// Assert: The rejected caller returns before closure is released.
			// The accepted caller still waits, then completes the one close.
			select {
			case err := <-duplicate:
				require.ErrorIs(t, err, ErrManagerStopped)
			default:
				t.Fatal("duplicate Stop joined held cleanup")
			}

			require.Empty(t, first)
			releaseWork()
			require.NoError(t, <-first)
		})
	})
}

// TestManagerStopWaitsForStart verifies Stop lets synchronous startup settle
// before closing its storage, and cannot return while that work is still held.
func TestManagerStopWaitsForStart(t *testing.T) {
	t.Parallel()

	// Arrange: Discovery holds the Manager's accepted startup work. Closure
	// checks that this dependency has settled before it releases storage.
	entered := make(chan struct{})
	release := make(chan struct{})
	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return([]*walletData{}, nil).Once()
	backend.On("close").Run(func(mock.Arguments) {
		select {
		case <-release:
		default:
			t.Error("backend closed during discovery")
		}
	}).Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)

	started := make(chan error, 1)
	stopped := make(chan error, 1)
	callingStop := make(chan struct{})

	// Act: Queue Stop behind accepted discovery, then let startup settle.
	// After shutdown, attempt Start again to check terminal admission.
	go func() {
		_, err := manager.Start(t.Context())
		started <- err
	}()

	<-entered

	go func() {
		close(callingStop)

		err := manager.Stop()

		select {
		case <-release:
		default:
			t.Error("Stop returned during discovery")
		}

		stopped <- err
	}()

	<-callingStop
	<-manager.lifetimeCtx.Done()

	close(release)

	startErr := <-started
	stopErr := <-stopped
	terminalWallets, terminalErr := manager.Start(t.Context())

	// Assert: The admitted Start finishes normally; Stop waits and cleans up
	// exactly once. Terminal startup cannot publish another runtime set.
	require.NoError(t, startErr)
	require.NoError(t, stopErr)
	require.Nil(t, terminalWallets)
	require.ErrorIs(t, terminalErr, ErrManagerStopped)
}

// TestManagerCreateBeforeStart verifies creation rejects an inactive Manager
// before request validation or durable storage access.
func TestManagerCreateBeforeStart(t *testing.T) {
	t.Parallel()

	// Arrange: Leave the Manager unstarted and expect only fixture cleanup.
	// An empty request distinguishes lifecycle admission from validation.
	backend := &managerBackendMock{}
	backend.On("close").Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)

	// Act: Submit creation before any Start has admitted runtime work.
	w, err := manager.Create(t.Context(), CreateWalletParams{})

	// Assert: No Wallet escapes and the lifecycle sentinel takes precedence
	// over request errors; unexpected backend access fails the strict mock.
	require.Nil(t, w)
	require.ErrorIs(t, err, ErrManagerStopped)
}

// TestManagerCreateAfterStop verifies creation rejects a terminal Manager
// without accessing its closed storage or validating the request.
func TestManagerCreateAfterStop(t *testing.T) {
	t.Parallel()

	// Arrange: Complete terminal shutdown before attempting creation. The
	// strict close expectation also covers later fixture disposal.
	backend := &managerBackendMock{}
	backend.On("close").Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)
	backend.On("listWallets", mock.Anything).Return([]*walletData{}, nil).Once()

	_, err := manager.Start(t.Context())
	require.NoError(t, err)
	require.NoError(t, manager.Stop())

	// Act: Submit an empty request after shutdown has released storage.
	w, err := manager.Create(t.Context(), CreateWalletParams{})

	// Assert: Terminal admission returns no Wallet and preserves the stopped
	// identity instead of reaching validation or closed backend dependencies.
	require.Nil(t, w)
	require.ErrorIs(t, err, ErrManagerStopped)
}

// managerLifecycleCreateParams returns a rootless request so lifecycle tests
// exercise admission and teardown without unrelated random key derivation.
func managerLifecycleCreateParams(name string) CreateWalletParams {
	return CreateWalletParams{
		Name:              name,
		Mode:              ModeShell,
		WatchOnly:         true,
		PrivatePassphrase: []byte("private"),
	}
}

// TestManagerCreateRejectsInvalidInitialAccounts verifies bad import inputs
// cannot persist a candidate or stop an existing Wallet.
func TestManagerCreateRejectsInvalidInitialAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Use a valid account key and change only its network or address
	// type, so each request reaches the import checks missing from preflight.
	key, _ := importAccountTestKey(t, 44)
	wrongNetwork, err := key.CloneWithVersion(
		chaincfg.MainNetParams.HDPublicKeyID[:],
	)
	require.NoError(t, err)

	tests := []struct {
		name     string
		key      *hdkeychain.ExtendedKey
		addrType waddrmgr.AddressType
	}{
		{
			name:     "wrong network",
			key:      wrongNetwork,
			addrType: waddrmgr.WitnessPubKey,
		},
		{
			name:     "unsupported address type",
			key:      key,
			addrType: waddrmgr.PubKeyHash,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Keep one Wallet running in real storage to detect
			// both unwanted shutdown and a leftover candidate row.
			m := testSQLiteManager(t)
			existing, err := m.Create(
				t.Context(), managerLifecycleCreateParams("existing"),
			)
			require.NoError(t, err)

			fingerprint := MasterFingerprint(0)
			params := managerLifecycleCreateParams("candidate")
			params.InitialAccounts = []ImportAccountParams{
				{
					MasterKeyFingerprint: &fingerprint,
					Name:                 "initial-account",
					XPub:                 tc.key,
					AddrType:             tc.addrType,
				},
			}

			// Act: Request another Wallet with invalid initial account
			// input while the first Wallet is still in use.
			candidate, err := m.Create(t.Context(), params)

			// Assert: The request fails without a handle. A public read
			// still works, and corrected input can use the same Wallet
			// name, proving no durable candidate was left behind.
			require.Nil(t, candidate)
			require.ErrorIs(t, err, ErrWalletParams)

			_, err = existing.ListAccounts(t.Context())
			require.NoError(t, err)

			params.InitialAccounts[0].XPub = key
			params.InitialAccounts[0].AddrType = waddrmgr.WitnessPubKey
			candidate, err = m.Create(t.Context(), params)
			require.NoError(t, err)
			require.NotNil(t, candidate)
		})
	}
}

// TestManagerCreatePreservesInitialAccountIdentity verifies genesis accepts
// equal XPub payloads with disjoint scripts and per-account BIP49 schemas.
func TestManagerCreatePreservesInitialAccountIdentity(t *testing.T) {
	t.Parallel()

	// Arrange: Distinct BIP49 keys share inferred account slot 0 on SQL under
	// strict and hybrid schemas while coexisting with distinct names. Keep the
	// original key for a disjoint Taproot alias, omit the first fingerprint,
	// and supply zero on its peer to retain both origins.
	key, _ := importAccountTestKey(t, 44)
	otherKey, _ := importAccountTestKey(t, 84)
	upubVersion := binary.BigEndian.AppendUint32(
		nil, uint32(waddrmgr.HDVersionTestNetBIP0049),
	)
	strictKey, err := key.CloneWithVersion(upubVersion)
	require.NoError(t, err)
	hybridKey, err := otherKey.CloneWithVersion(upubVersion)
	require.NoError(t, err)

	fingerprint := MasterFingerprint(0)
	bip49Scope := waddrmgr.KeyScopeBIP0049Plus
	m := testSQLiteManager(t)
	params := managerLifecycleCreateParams("identities")
	params.InitialAccounts = []ImportAccountParams{
		{
			Name:     "first",
			XPub:     strictKey,
			AddrType: waddrmgr.NestedWitnessPubKey,
		},
		{
			Name:                 "second",
			XPub:                 key,
			MasterKeyFingerprint: &fingerprint,
			AddrType:             waddrmgr.TaprootPubKey,
		},
		{
			Name:                 "third",
			XPub:                 hybridKey,
			MasterKeyFingerprint: &fingerprint,
			AddrType:             waddrmgr.WitnessPubKey,
		},
	}

	// Act: Create the shell through Manager admission with all three accounts.
	w, err := m.Create(t.Context(), params)

	// Assert: Creation keeps every account and its effective branch schema;
	// a reused scope must not replace requested types or collapse omitted
	// origin metadata into a supplied-zero fingerprint.
	require.NoError(t, err)
	accounts, err := w.ListAccounts(t.Context())
	require.NoError(t, err)
	require.Len(t, accounts, len(params.InitialAccounts))

	strict, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(bip49Scope, "first"),
	)
	require.NoError(t, err)
	require.Equal(t, waddrmgr.KeyScopeBIP0049AddrSchema, strict.AddrSchema)
	require.Equal(t, AccountNumber(0), *strict.AccountNumber)
	require.Nil(t, strict.MasterKeyFingerprint)

	hybrid, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(bip49Scope, "third"),
	)
	require.NoError(t, err)
	require.Equal(t, waddrmgr.ScopeAddrMap[bip49Scope], hybrid.AddrSchema)
	require.Equal(t, AccountNumber(0), *hybrid.AccountNumber)
	require.Equal(t, &fingerprint, hybrid.MasterKeyFingerprint)
}

// TestManagerCreateLifecycleSerializesStop verifies accepted creation finishes
// startup before Stop can close storage, and real chain work drains first.
func TestManagerCreateLifecycleSerializesStop(t *testing.T) {
	t.Parallel()

	// Arrange: Block the candidate's runtime read and its chain worker at
	// separate dependencies. Storage closure checks that both have returned.
	_, deps := createTestWalletWithMocks(t)
	startupEntered := make(chan struct{})
	releaseStartup := make(chan struct{})
	chainEntered := make(chan struct{})
	releaseChain := make(chan struct{})

	deps.store.On("GetWallet", mock.Anything, "created").
		Run(func(mock.Arguments) {
			close(startupEntered)
			<-releaseStartup
		}).Return(&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 1,
	}).Return([]db.AccountInfo{}, nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything, uint32(1)).
		Return(nil).Once()
	vaultLock := deps.vault.On("Lock").Return().Once()

	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).Return([]*walletData{}, nil).Once()

	params := managerLifecycleCreateParams("created")
	backend.On("create", mock.Anything, params, mock.Anything,
		mock.Anything).
		Return(&walletData{
			id:    1,
			name:  params.Name,
			store: deps.store,
			vault: deps.vault,
		}, nil).Once()
	// Vault locking follows worker joins, so storage must close after it.
	backend.On("close").Return(nil).Once().NotBefore(vaultLock)

	source := &bwmock.Chain{}

	manager := newManagerLifecycleTest(t, backend, source)
	chain, ok := manager.config.ChainSource.(*bwmock.Chain)
	require.True(t, ok)
	chain.On("IsCurrent").Run(func(mock.Arguments) {
		close(chainEntered)
		<-releaseChain
	}).Return(false).Once()

	_, err := manager.Start(t.Context())
	require.NoError(t, err)

	type createOutcome struct {
		wallet *Wallet
		err    error
	}

	created := make(chan createOutcome, 1)
	stopped := make(chan error, 1)

	// Act: Accept creation, start Stop while startup is held, then let the
	// real chain dependency finish before shutdown can dispose storage.
	go func() {
		w, err := manager.Create(t.Context(), params)
		created <- createOutcome{
			wallet: w,
			err:    err,
		}
	}()

	<-startupEntered

	go func() { stopped <- manager.Stop() }()

	close(releaseStartup)

	outcome := <-created

	<-chainEntered
	close(releaseChain)

	stopErr := <-stopped

	// Assert: Create publishes a started pointer, whose owned worker joins
	// before the one storage close and whose retained API is then terminal.
	require.NoError(t, outcome.err)
	require.NotNil(t, outcome.wallet)
	require.NoError(t, stopErr)
	require.ErrorIs(t, outcome.wallet.Lock(t.Context()), ErrWalletStopped)
}

// TestManagerCreateLifecycleStartFailureStopsManager keeps startup and cleanup
// errors with Create until its failed candidate and shared storage close.
func TestManagerCreateLifecycleStartFailureStopsManager(t *testing.T) {
	t.Parallel()

	// Arrange: Hold startup and storage closure separately. Failure must
	// finish cleanup before either lifecycle caller completes.
	_, deps := createTestWalletWithMocks(t)
	createErr := errors.New("candidate birthday")
	closeErr := errors.New("backend close")
	birthdayEntered := make(chan struct{})
	birthdayRelease := make(chan struct{})
	deps.store.On("GetWallet", mock.Anything, "candidate").Run(
		func(mock.Arguments) {
			close(birthdayEntered)
			<-birthdayRelease
		},
	).Return(nil, createErr).Once()

	params := managerLifecycleCreateParams("candidate")
	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).
		Return([]*walletData{}, nil).Once()
	backend.On("create", mock.Anything, params, mock.Anything,
		mock.Anything).
		Return(&walletData{
			id:    1,
			name:  params.Name,
			store: deps.store,
			vault: deps.vault,
		}, nil).Once()
	// Hold storage closure so returning a primary Create error cannot hide
	// unfinished cleanup. Concurrent Stop must wait for the same result.
	closing := make(chan struct{})
	release := make(chan struct{})
	backend.On("close").Run(func(mock.Arguments) {
		close(closing)
		<-release
	}).Return(closeErr).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)
	// Release test gates before fixture Stop, even after failed assertions.
	releaseBirthday := sync.OnceFunc(func() { close(birthdayRelease) })
	releaseClose := sync.OnceFunc(func() { close(release) })

	t.Cleanup(releaseBirthday)
	t.Cleanup(releaseClose)

	_, err := manager.Start(t.Context())
	require.NoError(t, err)

	// Keep both results pending until cleanup finishes.
	type createOutcome struct {
		wallet *Wallet
		err    error
	}

	created := make(chan createOutcome, 1)
	stopped := make(chan error, 1)

	// Act: Run creation into the held dependency, then observe Stop and
	// the failing request while storage cleanup is still blocked.
	go func() {
		w, err := manager.Create(t.Context(), params)
		created <- createOutcome{
			wallet: w,
			err:    err,
		}
	}()

	<-birthdayEntered

	// Wait for Stop cancellation before releasing startup, so cleanup
	// ordering does not depend on mutex scheduling or the runtime owner.
	go func() { stopped <- manager.Stop() }()

	<-manager.lifetimeCtx.Done()

	releaseBirthday()

	select {
	case <-closing:
	case <-time.After(5 * time.Second):
		t.Fatal("failed Create did not reach storage cleanup")
	}

	// Assert: Neither the candidate nor its error escapes while storage
	// cleanup is held. Stop must wait for that same cleanup.
	select {
	case result := <-created:
		t.Fatalf("Create returned before cleanup completed: %v", result.err)
	default:
	}

	releaseClose()

	var outcome createOutcome
	select {
	case outcome = <-created:
	case <-time.After(5 * time.Second):
		t.Fatal("failed Create did not finish cleanup")
	}

	select {
	case stopErr := <-stopped:
		require.ErrorIs(t, stopErr, ErrManagerStopped)
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Stop did not join terminal cleanup")
	}

	require.Nil(t, outcome.wallet)
	require.ErrorIs(t, outcome.err, createErr)
	require.ErrorIs(t, outcome.err, closeErr)
}

// TestSQLManagerBackendListsWallets verifies ordered complete listing and
// all-or-nothing iterator failures.
func TestSQLManagerBackendListsWallets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		rows      []db.WalletInfo
		iterErr   error
		wantIDs   []uint32
		wantNames []string
	}{
		{
			name:      "empty store",
			wantIDs:   []uint32{},
			wantNames: []string{},
		},
		{
			name: "ordered store rows",
			rows: []db.WalletInfo{
				{
					ID:   4,
					Name: "first",
				},
				{
					ID:   9,
					Name: "second",
				},
			},
			wantIDs:   []uint32{4, 9},
			wantNames: []string{"first", "second"},
		},
		{
			name:    "iterator failure",
			iterErr: errDBMock,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Yield ordered rows and an optional terminal error from
			// the Store iterator used by the backend discovery boundary.
			store := &walletmock.Store{}
			sequence := iter.Seq2[db.WalletInfo, error](func(
				yield func(db.WalletInfo, error) bool) {

				for _, row := range test.rows {
					if !yield(row, nil) {
						return
					}
				}

				if test.iterErr != nil {
					yield(db.WalletInfo{}, test.iterErr)
				}
			})
			store.On(
				"IterWallets", mock.Anything, mock.Anything,
			).Return(sequence, nil).Once()

			backend := &sqlManagerBackend{store: store}

			// Act: Resolve the complete startup listing through the SQL
			// backend boundary rather than calling the Store directly.
			wallets, err := backend.listWallets(t.Context())

			// Assert: Iterator failure prevents a partial handoff; otherwise
			// the non-nil result preserves each durable ID and name exactly.
			if test.iterErr != nil {
				require.ErrorIs(t, err, test.iterErr)
				require.Nil(t, wallets)
			} else {
				require.NoError(t, err)
				require.NotNil(t, wallets)

				ids := make([]uint32, 0, len(wallets))
				names := make([]string, 0, len(wallets))

				for _, wallet := range wallets {
					ids = append(ids, wallet.id)
					names = append(names, wallet.name)
				}

				require.Equal(t, test.wantIDs, ids)
				require.Equal(t, test.wantNames, names)
			}

			store.AssertExpectations(t)
		})
	}
}

// TestKVDBManagerBackendListsZeroOrOneWallet verifies legacy startup listing
// treats an uninitialized database as empty and an initialized database as the
// backend's sole anonymous Wallet, without inventing another identity.
func TestKVDBManagerBackendListsZeroOrOneWallet(t *testing.T) {
	t.Parallel()

	t.Run("empty database", func(t *testing.T) {
		t.Parallel()

		// Arrange: Open a fresh legacy database whose address and transaction
		// namespaces have never been created.
		manager := testKVDBManager(t)
		backend, ok := manager.backend.(*kvdbManagerBackend)
		require.True(t, ok)

		// Act: List startup data through the backend's zero-or-one boundary.
		wallets, err := backend.listWallets(t.Context())

		// Assert: Absence is a successful, initialized empty result rather
		// than an attempted load or a missing-Wallet error.
		require.NoError(t, err)
		require.NotNil(t, wallets)
		require.Empty(t, wallets)
	})

	t.Run("initialized database", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create and close the sole legacy Wallet with a non-empty
		// public passphrase, then configure a new Manager with the same bytes.
		// Mutating the caller slice after construction proves listing uses the
		// Manager's immutable copy through the existing load path.
		dbPath := testKVDBPath(t)
		pubPassphrase := []byte("startup-public")
		creator := testKVDBManagerAt(t, dbPath)
		_, err := creator.Create(t.Context(), CreateWalletParams{
			Name:              testWalletName,
			Mode:              ModeShell,
			WatchOnly:         true,
			PubPassphrase:     pubPassphrase,
			PrivatePassphrase: []byte("private"),
			Birthday:          time.Now(),
		})
		require.NoError(t, err)
		require.NoError(t, creator.Stop())

		manager, err := NewManager(t.Context(), ManagerConfig{
			Backend:           DBBackendKVDB,
			DataSource:        dbPath,
			ChainParams:       chainParams,
			ChainSource:       createTestChain(t),
			KVDBPubPassphrase: pubPassphrase,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = stopManagerForTest(t, manager)
		})

		pubPassphrase[0] ^= 0xff

		backend, ok := manager.backend.(*kvdbManagerBackend)
		require.True(t, ok)

		// Act: List the occupied database through the backend boundary.
		wallets, err := backend.listWallets(t.Context())

		// Assert: The existing loader returns one Wallet under kvdb's absent
		// durable name rather than inventing an alias or a second identity.
		require.NoError(t, err)
		require.Len(t, wallets, 1)
		require.Empty(t, wallets[0].name)
	})
}

// TestManagerCreateRejectsMissingIdentityBeforeAssembly verifies Create
// rejects an absent durable key before Store work.
func TestManagerCreateRejectsMissingIdentityBeforeAssembly(t *testing.T) {
	t.Parallel()

	// Arrange: Give Create a strict Store mock with no expectations. The
	// otherwise empty request makes the missing durable identity the only
	// relevant input.
	store := &walletmock.Store{}
	manager := testSQLManager(t, store)

	// Act: Invoke Create without the durable identity required for cache and
	// Store selection.
	w, err := manager.Create(t.Context(), CreateWalletParams{})

	// Assert: The identity error is primary, no partial Wallet escapes, and
	// the strict Store confirms validation happened before durable work or
	// Wallet assembly.
	require.ErrorIs(t, err, ErrMissingParam)
	require.ErrorContains(t, err, "Name")
	require.Nil(t, w)
}

// TestManagerDeriveFromSeed verifies the internal helper method
// deriveFromSeed, checking that it correctly derives a master private key
// from a seed and validates inputs.
func TestManagerDeriveFromSeed(t *testing.T) {
	t.Parallel()

	m := testKVDBManager(t)

	t.Run("Success", func(t *testing.T) {
		t.Parallel()

		seed, err := hdkeychain.GenerateSeed(hdkeychain.RecommendedSeedLen)
		require.NoError(t, err)

		key, err := m.deriveFromSeed(seed)

		// Verify we got a valid private extended key.
		require.NoError(t, err)
		require.NotNil(t, key)
		require.True(t, key.IsPrivate())
	})

	t.Run("Empty Seed", func(t *testing.T) {
		t.Parallel()

		key, err := m.deriveFromSeed(nil)
		require.ErrorIs(t, err, ErrWalletParams)
		require.ErrorContains(t, err, "seed is required")
		require.Nil(t, key)
	})

	t.Run("Invalid Seed Length", func(t *testing.T) {
		t.Parallel()

		// Providing a seed that is too short for hdkeychain.NewMaster.
		key, err := m.deriveFromSeed([]byte{0x01})
		require.ErrorContains(t, err, "failed to derive master key")
		require.Nil(t, key)
	})
}

// TestManagerGenRootKey observes destruction of the generated seed without
// destroying the independently derived master returned to its owner.
func TestManagerGenRootKey(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the generator's original allocation observable and derive
	// the expected master before cleanup can erase its input bytes.
	m := testKVDBManager(t)
	seed := fixedTestSeed()
	wantMaster, err := hdkeychain.NewMaster(seed, &chainParams)
	require.NoError(t, err)

	// Act: Supply the owned buffer through the production generator signature
	// so the observation concerns the seed Manager receives, not a copy.
	key, err := m.genRootKey(func(length uint8) ([]byte, error) {
		require.Equal(t, uint8(hdkeychain.RecommendedSeedLen), length)

		return seed, nil
	})

	// Assert: The original seed is cleared while the returned master still
	// reproduces the expected private root and supports private derivation.
	require.NoError(t, err)
	require.NotNil(t, key)

	require.Equal(t, make([]byte, len(seed)), seed)
	require.Equal(t, wantMaster.String(), key.String())
	require.True(t, key.IsPrivate())
	_, err = key.Derive(hdkeychain.HardenedKeyStart)
	require.NoError(t, err)
}

// TestManagerCreateBoundsGenesisSecrets verifies successful creation destroys
// Manager-derived roots while preserving usable caller seeds and XPrvs.
func TestManagerCreateBoundsGenesisSecrets(t *testing.T) {
	t.Parallel()

	for name, tc := range genesisCreateCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Capture the live root at the existing backend boundary
			// and return mock-backed data with the required startup reads.
			params := tc.params
			params.Name = testWalletName
			params.PrivatePassphrase = []byte("private")
			_, deps := createTestWalletWithMocks(t)
			deps.store.On("GetWallet", mock.Anything, params.Name).
				Return(&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).
				Once()
			deps.store.On("ListAccounts", mock.Anything,
				db.ListAccountsQuery{WalletID: 1}).
				Return([]db.AccountInfo{}, nil).Once()
			deps.store.On("DeleteExpiredLeases", mock.Anything, uint32(1)).
				Return(nil).Once()
			deps.vault.On("Lock").Return().Once()

			var observedRoot *hdkeychain.ExtendedKey

			var observedPrivate bool

			backend := &managerBackendMock{}
			backend.On("create", mock.Anything, params, mock.Anything,
				mock.Anything).
				Return(&walletData{
					id:    1,
					name:  params.Name,
					store: deps.store,
					vault: deps.vault,
				}, nil).Run(func(args mock.Arguments) {
				observedRoot, _ = args.Get(2).(*hdkeychain.ExtendedKey)
				observedPrivate = observedRoot != nil &&
					observedRoot.IsPrivate()
			}).Once()
			backend.On("close").Return(nil).Once()

			source := &bwmock.Chain{}
			manager := newManagerLifecycleTest(t, backend, source)
			manager.started.Store(true)
			manager.wg.Go(manager.mainLoop)
			chain, ok := manager.config.ChainSource.(*bwmock.Chain)
			require.True(t, ok)
			chain.On("IsCurrent").Return(false).Maybe()

			// Act: Complete public creation, including private runtime startup,
			// before examining the captured preparation root and caller input.
			wallet, err := manager.Create(t.Context(), params)

			// Assert: Derived roots no longer expose key material; borrowed
			// roots and seeds retain their bytes and remain useful to callers.
			require.NoError(t, err)
			require.NotNil(t, wallet)
			require.True(t, observedPrivate)
			require.Equal(t, tc.wantRoot, observedRoot.String())
			require.Equal(t, tc.wantRootPrivate, observedRoot.IsPrivate())
			require.Equal(t, tc.wantSeed, params.Seed)

			// Preserved roots must retain caller identity and support private
			// derivation, beyond matching the case's serialized expectation.
			if tc.wantRootPrivate {
				require.Same(t, params.RootKey, observedRoot)
				_, err := params.RootKey.Derive(
					hdkeychain.HardenedKeyStart,
				)
				require.NoError(t, err)
			}

			// Preserved seed bytes must still reproduce the declared master
			// after public creation has returned.
			if tc.wantSeedMaster != "" {
				master, err := hdkeychain.NewMaster(
					params.Seed, &chainParams,
				)
				require.NoError(t, err)
				require.Equal(t, tc.wantSeedMaster, master.String())
			}
		})
	}
}

// TestManagerCreateBoundsGenesisSecretsOnFailure verifies backend failure
// destroys derived roots while caller material remains unchanged and usable.
func TestManagerCreateBoundsGenesisSecretsOnFailure(t *testing.T) {
	t.Parallel()

	for name, tc := range genesisCreateCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Observe a valid root before returning a later creation
			// error; fixture cleanup owns backend expectation verification.
			params := tc.params
			params.Name = testWalletName
			params.PrivatePassphrase = []byte("private")

			var observedRoot *hdkeychain.ExtendedKey

			var observedPrivate bool

			backend := &managerBackendMock{}
			backend.On("create", mock.Anything, params, mock.Anything,
				mock.Anything).
				Return(nil, errDBMock).Run(func(args mock.Arguments) {
				observedRoot, _ = args.Get(2).(*hdkeychain.ExtendedKey)
				observedPrivate = observedRoot != nil &&
					observedRoot.IsPrivate()
			}).Once()
			backend.On("close").Return(nil).Once()

			source := &bwmock.Chain{}
			manager := newManagerLifecycleTest(t, backend, source)
			manager.started.Store(true)
			manager.wg.Go(manager.mainLoop)

			// Act: Let the public request return its backend failure before
			// inspecting the original root object and borrowed input bytes.
			wallet, err := manager.Create(t.Context(), params)

			// Assert: Failure preserves the original error and borrowed
			// material, but leaves no usable Manager-derived root or Wallet.
			require.ErrorIs(t, err, errDBMock)
			require.Nil(t, wallet)
			require.True(t, observedPrivate)
			require.Equal(t, tc.wantRoot, observedRoot.String())
			require.Equal(t, tc.wantRootPrivate, observedRoot.IsPrivate())
			require.Equal(t, tc.wantSeed, params.Seed)

			// Preserved roots must retain caller identity and support private
			// derivation after the backend error has unwound preparation.
			if tc.wantRootPrivate {
				require.Same(t, params.RootKey, observedRoot)
				_, err := params.RootKey.Derive(
					hdkeychain.HardenedKeyStart,
				)
				require.NoError(t, err)
			}

			// Preserved seed bytes must still reproduce the declared master
			// even when no Wallet was returned.
			if tc.wantSeedMaster != "" {
				master, err := hdkeychain.NewMaster(
					params.Seed, &chainParams,
				)
				require.NoError(t, err)
				require.Equal(t, tc.wantSeedMaster, master.String())
			}
		})
	}
}

// genesisCreateCase declares the post-return secret outcomes independently
// of the inputs so each public-creation test can assert ownership directly.
type genesisCreateCase struct {
	params          CreateWalletParams
	wantRoot        string
	wantRootPrivate bool
	wantSeed        []byte
	wantSeedMaster  string
}

// genesisCreateCases shares deterministic inputs and expected ownership
// outcomes while leaving mock expectations and assertions in each test.
func genesisCreateCases(t *testing.T) map[string]genesisCreateCase {
	t.Helper()

	// Each test receives its own imported root; subtests share no mutable
	// signing material across separate public creation outcomes.
	root, err := hdkeychain.NewMaster(fixedTestSeed(), &chainParams)
	require.NoError(t, err)

	return map[string]genesisCreateCase{
		"generated seed": {
			params: CreateWalletParams{
				Mode: ModeGenSeed,
			},
			wantRoot:        "zeroed extended key",
			wantRootPrivate: false,
			wantSeed:        nil,
			wantSeedMaster:  "",
		},
		"imported seed": {
			params: CreateWalletParams{
				Mode: ModeImportSeed,
				Seed: fixedTestSeed(),
			},
			wantRoot:        "zeroed extended key",
			wantRootPrivate: false,
			wantSeed:        fixedTestSeed(),
			wantSeedMaster:  root.String(),
		},
		"imported XPrv": {
			params: CreateWalletParams{
				Mode:    ModeImportExtKey,
				RootKey: root,
			},
			wantRoot:        root.String(),
			wantRootPrivate: true,
			wantSeed:        nil,
			wantSeedMaster:  "",
		},
	}
}

// TestManagerCreateBoundsGenesisSecretsOnPanic verifies that preparation
// unwinding destroys the owned root even when backend creation panics.
func TestManagerCreateBoundsGenesisSecretsOnPanic(t *testing.T) {
	t.Parallel()

	// Arrange: Capture the valid generated root immediately before a backend
	// panic, without creating runtime resources that would obscure cleanup.
	params := CreateWalletParams{
		Name:              testWalletName,
		Mode:              ModeGenSeed,
		PrivatePassphrase: []byte("private"),
	}

	var observedRoot *hdkeychain.ExtendedKey

	backend := &managerBackendMock{}
	backend.On("create", mock.Anything, params, mock.Anything,
		mock.Anything).
		Return(nil, nil).Run(func(args mock.Arguments) {
		var ok bool
		observedRoot, ok = args.Get(2).(*hdkeychain.ExtendedKey)
		require.True(t, ok)
		require.True(t, observedRoot.IsPrivate())
		panic(errDBMock)
	}).Once()
	t.Cleanup(func() { backend.AssertExpectations(t) })

	manager := &Manager{
		config: ManagerConfig{
			ChainParams: chainParams,
		},
		backend: backend,
	}

	// Act: Recover in the preparation caller so the root-clearing defer has
	// unwound before inspecting the captured key; no runtime is involved.
	require.PanicsWithValue(t, errDBMock, func() {
		admission, release := db.NewWalletCreateAdmission(
			t.Context(), t.Context(),
		)
		defer release()

		_, _, _ = manager.createWallet(t.Context(), params, admission)
	})

	// Assert: The captured master no longer exposes private material even
	// though preparation did not return through an ordinary error path.
	require.NotNil(t, observedRoot)
	require.False(t, observedRoot.IsPrivate())
	require.Equal(t, "zeroed extended key", observedRoot.String())
}

// TestManagerDeriveRootKey verifies the high-level key derivation logic,
// checking that it correctly dispatches to the appropriate helper based on
// the creation mode.
func TestManagerDeriveRootKey(t *testing.T) {
	t.Parallel()

	m := testKVDBManager(t)

	// ModeShell should return nil/nil because it has no root key.
	t.Run("ModeShell", func(t *testing.T) {
		t.Parallel()

		key, err := m.deriveRootKey(CreateWalletParams{Mode: ModeShell})
		require.NoError(t, err)
		require.Nil(t, key)
	})

	// ModeGenSeed should return a newly generated private key.
	t.Run("ModeGenSeed", func(t *testing.T) {
		t.Parallel()

		key, err := m.deriveRootKey(CreateWalletParams{Mode: ModeGenSeed})
		require.NoError(t, err)
		require.NotNil(t, key)
		require.True(t, key.IsPrivate())
	})
}

// TestManagerKVDBCreateWatchOnlyShell verifies that the legacy kvdb backend
// creates a rootless watch-only wallet with an empty private passphrase,
// preserving the behavior of the legacy watch-only constructor.
func TestManagerKVDBCreateWatchOnlyShell(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:          testWalletName,
		Mode:          ModeShell,
		WatchOnly:     true,
		PubPassphrase: []byte("public"),
		Birthday:      time.Now(),
	}

	w, err := testKVDBManager(t).Create(t.Context(), params)
	require.NoError(t, err)
	require.NotNil(t, w)
	require.True(t, w.IsWatchOnly())

	// No root key was supplied, so no master fingerprint is cached. The value
	// is unobservable on a watch-only wallet regardless: it is reported only
	// for derived accounts, which such a wallet cannot have.
	require.Zero(t, w.masterFingerprint)
}

// TestManagerKVDBRejectsSecondCreate verifies cached names and other aliases
// share the duplicate identity without replacing the original Wallet.
func TestManagerKVDBRejectsSecondCreate(t *testing.T) {
	t.Parallel()

	// Arrange: Occupy the database so the same-name cache and the legacy
	// single-wallet guard can reject their respective duplicate requests.
	m := testKVDBManager(t)
	params := CreateWalletParams{
		Name:              "first",
		Mode:              ModeGenSeed,
		PubPassphrase:     []byte("public"),
		PrivatePassphrase: []byte("private"),
		Birthday:          time.Now(),
	}
	first, err := m.Create(t.Context(), params)
	require.NoError(t, err)

	// Act: Request both the cached name and a different legacy alias.
	for _, name := range []string{params.Name, "second"} {
		replacement := params
		replacement.Name = name
		duplicate, err := m.Create(t.Context(), replacement)

		// Assert: Each alias reports the public duplicate identity without
		// returning another Wallet or replacing the published pointer.
		require.ErrorIs(t, err, ErrWalletExists)
		require.Nil(t, duplicate)
		require.Same(t, first, m.wallets[params.Name])
	}
}

// TestManagerKVDBOpenerStartsWallet verifies that successive Managers can
// acquire the same database and unlock its original wallet.
func TestManagerKVDBOpenerStartsWallet(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare an empty database. Each call to the opener must
	// acquire its own file lock, so a leaked first handle prevents reopen.
	path := testKVDBPath(t)
	conn, err := walletdb.Create("bdb", path, true, time.Second, false)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	cfg := ManagerConfig{
		Backend:           DBBackendKVDB,
		ChainParams:       chainParams,
		ChainSource:       createTestChain(t),
		KVDBPubPassphrase: []byte(InsecurePubPassphrase),
		OpenKVDB: func(context.Context) (walletdb.DB, error) {
			return walletdb.Open(
				"bdb", path, true, time.Second, false,
			)
		},
	}

	// Persist a spendable wallet in the database selected by the opener.
	first, err := NewManager(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stopManagerForTest(t, first) })
	_, err = first.Start(t.Context())
	require.NoError(t, err)

	pass := []byte("private")
	_, err = first.Create(t.Context(), CreateWalletParams{
		Name:              testWalletName,
		Mode:              ModeGenSeed,
		PubPassphrase:     cfg.KVDBPubPassphrase,
		PrivatePassphrase: pass,
		Birthday:          time.Now(),
	})
	require.NoError(t, err)
	require.NoError(t, first.Stop())

	// Act: End the second construction request before starting the wallet.
	// The handle must remain usable throughout the wallet lifetime.
	openCtx, cancel := context.WithCancel(t.Context())
	second, err := NewManager(openCtx, cfg)

	cancel()
	require.NoError(t, err)
	t.Cleanup(func() { _ = stopManagerForTest(t, second) })
	loaded, err := second.Start(t.Context())

	// Assert: Unlocking the recovered wallet with its creation credential
	// proves that startup used the database prepared by the first Manager.
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.NoError(t, loaded[0].Unlock(t.Context(), UnlockRequest{
		Passphrase: pass,
	}))
}

// TestManagerKVDBOpenerError verifies that failed acquisition cannot publish
// a Manager or silently select a different database.
func TestManagerKVDBOpenerError(t *testing.T) {
	t.Parallel()

	// Arrange: The opener returns its request error. A live request thus
	// models a nil success and a canceled one provides a concrete error.
	cfg := ManagerConfig{
		Backend:     DBBackendKVDB,
		ChainParams: chainParams,
		ChainSource: createTestChain(t),
		OpenKVDB: func(ctx context.Context) (walletdb.DB, error) {
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Act: Construct with each request to exercise both opener outcomes.
	failed, openErr := NewManager(ctx, cfg)
	missing, nilErr := NewManager(t.Context(), cfg)

	// Assert: Preserve the cancellation and diagnose the invalid handle
	// at construction, before startup can attempt its first wallet read.
	require.ErrorIs(t, openErr, context.Canceled)
	require.Nil(t, failed)
	require.ErrorIs(t, nilErr, ErrInvalidParam)
	require.Nil(t, missing)
}

// TestManagerKVDBCreateMissingNameAfterReopen verifies an unnamed startup
// entry cannot hide the caller's missing-name validation error.
func TestManagerKVDBCreateMissingNameAfterReopen(t *testing.T) {
	t.Parallel()

	// Arrange: Use the fixture's public passphrase across reopen so startup
	// installs the existing Wallet under its unnamed legacy cache key.
	dbPath := testKVDBPath(t)
	m := testKVDBManagerAt(t, dbPath)
	params := managerLifecycleCreateParams("existing")
	params.PubPassphrase = []byte(InsecurePubPassphrase)
	_, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.NoError(t, m.Stop())
	m = testKVDBManagerAt(t, dbPath)

	// Act: Request creation without a name while the unnamed entry is cached.
	duplicate, err := m.Create(t.Context(), CreateWalletParams{})

	// Assert: Validation keeps its public identity instead of misclassifying
	// the absent name as a duplicate of the startup entry.
	require.ErrorIs(t, err, ErrMissingParam)
	require.Nil(t, duplicate)
}

// TestManagerCreateRejectsActiveDuplicate verifies an occupied active name
// prevents a second Store create and keeps the original Wallet usable.
func TestManagerCreateRejectsActiveDuplicate(t *testing.T) {
	t.Parallel()

	// Arrange: Permit exactly one durable create and its ordinary startup;
	// fixture cleanup verifies that a duplicate never consumes another call.
	params := managerLifecycleCreateParams("active-wallet")
	store := &walletmock.Store{}
	store.On("CreateWallet", mock.Anything,
		mock.AnythingOfType("db.CreateWalletParams")).Return(&db.WalletInfo{
		ID:          1,
		Name:        params.Name,
		IsWatchOnly: true,
	}, nil).Once()
	store.On("GetWallet", mock.Anything, params.Name).
		Return(&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: 1,
	}).Return([]db.AccountInfo{}, nil).Once()
	store.On("DeleteExpiredLeases", mock.Anything, uint32(1)).Return(nil).Once()
	m := testSQLManager(t, store)
	first, err := m.Create(t.Context(), params)
	require.NoError(t, err)

	// Act: Ask for the same active name with replacement credentials.
	params.PrivatePassphrase = []byte("replacement-private")
	duplicate, err := m.Create(t.Context(), params)

	// Assert: The public duplicate identity returns no candidate, leaves the
	// original pointer published, and permits a public call on that Wallet.
	require.ErrorIs(t, err, ErrWalletExists)
	require.Nil(t, duplicate)
	require.Same(t, first, m.wallets[params.Name])
	require.NoError(t, first.Lock(t.Context()))
}

// TestManagerCreateFailureLeavesManagerReusable verifies that a failed Create
// leaves no durable trace in the Manager: the wallet is not published, the name
// is still free, and the database the Manager opened is released exactly once
// by Stop. The harness relies on this — it registers the Manager before any
// Create so that a failing Create still releases the database it opened.
func TestManagerCreateFailureLeavesManagerReusable(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		manager func(testing.TB) *Manager
	}{
		{
			name:    "kvdb",
			manager: testKVDBManager,
		},
		{
			name:    "sqlite",
			manager: testSQLiteManager,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := tc.manager(t)
			// Arrange + Act: a seed too short for BIP32 fails root
			// derivation, after the Manager has already opened its
			// database.
			seed, err := hdkeychain.GenerateSeed(
				hdkeychain.RecommendedSeedLen,
			)
			require.NoError(t, err)

			w, err := m.Create(t.Context(), CreateWalletParams{
				Name:              testWalletName,
				Mode:              ModeImportSeed,
				Seed:              seed[:hdkeychain.MinSeedBytes-1],
				PubPassphrase:     []byte("public"),
				PrivatePassphrase: []byte("private"),
				Birthday:          time.Now(),
			})
			require.ErrorIs(t, err, hdkeychain.ErrInvalidSeedLen)
			require.Nil(t, w)

			// Assert: nothing was published, so the name is free and
			// a corrected create succeeds over the same database.
			w, err = m.Create(t.Context(), CreateWalletParams{
				Name:              testWalletName,
				Mode:              ModeImportSeed,
				Seed:              seed,
				PubPassphrase:     []byte("public"),
				PrivatePassphrase: []byte("private"),
				Birthday:          time.Now(),
			})
			require.NoError(t, err)
			require.NotNil(t, w)

			// Stop releases the one database the Manager owns. It is
			// called once, after quiescence.
			require.NoError(t, m.Stop())
		})
	}
}

// TestManagerCreateImportsDeclaredAccount verifies pre-start SQL imports use
// the same declared scope/schema and encoded account number as public imports.
func TestManagerCreateImportsDeclaredAccount(t *testing.T) {
	t.Parallel()

	// Arrange: use generic XPub version bytes with lnd's custom witness scope,
	// requesting SQL chain exclusion through the same pre-start import input.
	m := testSQLiteManager(t)
	key, _ := importAccountTestKey(t, 44)
	scope := waddrmgr.KeyScope{Purpose: 1017, Coin: 0}
	schema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]
	fingerprint := MasterFingerprint(0)
	params := managerLifecycleCreateParams("declared-initial")
	params.InitialAccounts = []ImportAccountParams{
		{
			MasterKeyFingerprint: &fingerprint,
			Name:                 testAccountName,
			XPub:                 key,
			Scope:                &scope,
			AddrSchema:           &schema,
			NoChainSync:          true,
		},
	}

	// Act: create the shell with its initial imported account before startup,
	// then inspect the returned account through the started public interface.
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	info, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(scope, testAccountName),
	)

	// Assert: initial import retains declared identity and a present-zero
	// fingerprint, effective witness schema and persisted SQL chain exclusion.
	require.NoError(t, err)
	require.True(t, info.IsImported)
	require.True(t, info.NoChainSync)
	require.Equal(t, AccountNumber(0), *info.AccountNumber)
	require.Equal(t, scope, info.KeyScope)
	require.Equal(t, schema, info.AddrSchema)
	require.Equal(t, MasterFingerprint(0), *info.MasterKeyFingerprint)
}

// TestManagerCreateImportsDeclaredKVDBAccount verifies initial kvdb imports
// use the same custom scope, schema and known number as live imports.
func TestManagerCreateImportsDeclaredKVDBAccount(t *testing.T) {
	t.Parallel()

	// Arrange: a generic account XPub declares lnd's custom key-family scope.
	// Its explicit witness schema supplies the missing canonical scope default.
	m := testKVDBManager(t)
	key, _ := importAccountTestKey(t, 84)
	scope := waddrmgr.KeyScope{Purpose: 1017, Coin: 0}
	schema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]
	fingerprint := MasterFingerprint(0)
	params := managerLifecycleCreateParams("kvdb-initial")
	params.InitialAccounts = []ImportAccountParams{
		{
			MasterKeyFingerprint: &fingerprint,
			Name:                 testAccountName,
			XPub:                 key,
			Scope:                &scope,
			AddrSchema:           &schema,
		},
	}

	// Act: create and start the Wallet with its declared import before startup.
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	info, err := w.GetAccount(
		t.Context(), NewAccountSelectorByName(scope, testAccountName),
	)

	// Assert: declaration metadata survives Manager preflight and native kvdb
	// persistence, including account zero and its caller-supplied fingerprint.
	require.NoError(t, err)
	require.True(t, info.IsImported)
	require.Equal(t, AccountNumber(0), *info.AccountNumber)
	require.Equal(t, scope, info.KeyScope)
	require.Equal(t, schema, info.AddrSchema)
	require.Equal(t, MasterFingerprint(0), *info.MasterKeyFingerprint)
}

// TestManagerPerWalletEventSubscriptions verifies that Manager never reads
// Notifications and each managed Wallet opens its own independent chain event
// subscription when synced.
func TestManagerPerWalletEventSubscriptions(t *testing.T) {
	t.Parallel()

	// Arrange: Provide a strict chain source with no Notifications
	// expectation, arrange one strict Cancel expectation per Wallet
	// subscription, create two Wallets, and wait for both to reach Synced.
	source := bwmock.NewGenesisChain(t, true)
	source.On("Notifications").Unset()

	subOne := newMockEventSub(source)
	subOne.sub.On("Cancel").Unset()
	subOne.sub.On("Cancel").Return().Once()

	subTwo := newMockEventSub(source)
	subTwo.sub.On("Cancel").Unset()
	subTwo.sub.On("Cancel").Return().Once()

	source.On("SubscribeChainEvents", mock.Anything).Unset()
	source.On("SubscribeChainEvents", mock.Anything).Return(subOne.sub).
		Once()
	source.On("SubscribeChainEvents", mock.Anything).Return(subTwo.sub).
		Once()

	m := testSQLiteManagerWithChain(t, source)

	firstParams := sqliteCreateParams(t)
	firstParams.Name = "wallet-first"
	first, err := m.Create(t.Context(), firstParams)
	require.NoError(t, err)

	secondParams := sqliteCreateParams(t)
	secondParams.Name = "wallet-second"
	second, err := m.Create(t.Context(), secondParams)
	require.NoError(t, err)

	for _, w := range []*Wallet{first, second} {
		require.Eventually(t, func() bool {
			info, err := w.SyncInfo(t.Context())
			return err == nil && info.Synced
		}, 5*time.Second, time.Millisecond)
	}

	// Act: Stop Manager to tear down both Wallets and their subscriptions.
	err = m.Stop()

	// Assert: Manager stops cleanly and cancels each independent
	// subscription exactly once.
	require.NoError(t, err)
	subOne.sub.AssertExpectations(t)
	subTwo.sub.AssertExpectations(t)
}

// TestManagerChainCanceledSourceRejectsCreate rejects terminal admission after
// Stop cancels its lifetime, before it obtains the lock to close storage.
func TestManagerChainCanceledSourceRejectsCreate(t *testing.T) {
	t.Parallel()

	// Arrange: Reproduce the terminal source lifetime while backend remains
	// open and started remains true. No create/storage expectation is allowed.
	backend := &managerBackendMock{}
	backend.On("close").Return(nil).Once()

	source := &bwmock.Chain{}
	manager := newManagerLifecycleTest(t, backend, source)
	manager.started.Store(true)
	manager.cancel()

	// Act: Try creation before the ordinary cleanup owner closes the Store.
	w, err := manager.Create(t.Context(), CreateWalletParams{Name: "late"})

	// Assert: The terminal source rejects this call before validation or
	// backend preparation; fixture cleanup alone owns the one Store close.
	require.ErrorIs(t, err, ErrManagerStopped)
	require.Nil(t, w)
}

// TestManagerRollbackKvdbAheadOfTip reproduces mined notifications arriving
// before the sync stamp and requires immediate, readable replacement history.
func TestManagerRollbackKvdbAheadOfTip(t *testing.T) {
	t.Parallel()

	// Arrange real stores while syncing, with an owned credit persisted by a
	// mined notification that does not advance the earlier complete sync tip.
	source := bwmock.NewGenesisChain(t, true)
	source.On("TestMempoolAccept", mock.Anything, float64(0)).
		Return(nil, chain.ErrTxAlreadyInMempool).Maybe()
	m, err := NewManager(t.Context(), ManagerConfig{
		Backend: DBBackendKVDB, DataSource: testKVDBPath(t),
		ChainParams: chainParams, ChainSource: source,
		KVDBPubPassphrase: []byte(InsecurePubPassphrase),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Stop()) })
	_, err = m.Start(t.Context())
	require.NoError(t, err)

	params := managerLifecycleCreateParams(testWalletName)
	params.PubPassphrase = []byte(InsecurePubPassphrase)
	w, err := m.Create(t.Context(), params)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		info, readErr := w.SyncInfo(t.Context())
		return readErr == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	// Stop the wallet's background workers before reconfiguring the mock
	// chain source and invoking syncer block handlers directly from the
	// test goroutine, preventing concurrent writes to syncer state. The
	// KVDB backend and store stay open until m.Stop runs in cleanup.
	require.NoError(t, w.stop())

	backend, ok := m.backend.(*kvdbManagerBackend)
	require.True(t, ok)
	s, ok := w.sync.(*syncer)
	require.True(t, ok)

	mgr, conn := backend.addressMgr, backend.db

	s.state.Store(uint32(syncStateSyncing))

	stamp := waddrmgr.BlockStamp{
		Height:    1,
		Hash:      chainhash.Hash{1},
		Timestamp: time.Unix(1, 0).UTC(),
	}
	err = walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		return mgr.SetSyncedTo(tx.ReadWriteBucket(waddrmgrNamespaceKey), &stamp)
	})
	require.NoError(t, err)

	old := reorgBlock(2)
	replacement := old
	replacement.Hash = chainhash.Hash{22}
	oldTx, newTx := reorgRecord(t, 80), reorgRecord(t, 81)

	// The configured source must supply the canonical observation. After
	// it, a lower source tip answers the delayed stale-detach lookup
	// without advancing history before any rescan can help.
	source.On("GetBestBlock").Unset()
	source.On("GetBestBlock").Return(&replacement.Hash, int32(2), nil).Twice()
	source.On("GetBestBlock").Return(chainParams.GenesisHash, int32(0), nil).
		Maybe()
	source.On("GetBlockHash", int64(1)).Return(&stamp.Hash, nil).Once()
	expectDisconnectHeaders(source, 2, stamp.Hash, replacement.Hash)
	require.NoError(t, s.putTxNotifications(
		t.Context(), liveMatches(oldTx), &old,
	))

	err = walletdb.Update(conn, func(tx walletdb.ReadWriteTx) error {
		return s.txStore.AddCredit(
			tx.ReadWriteBucket(wtxmgrNamespaceKey), oldTx, &old, 0, false,
		)
	})
	require.NoError(t, err)
	require.Equal(t, stamp, mgr.SyncedTo())

	// Act on the disconnect while the manager is still below the orphan.
	require.NoError(t, s.processBlockEvent(
		t.Context(), chain.Event{
			Type:  chain.EventBlockDisconnected,
			Block: &old,
		},
	))

	// Assert the orphan and its credit are already unmined before any
	// replacement or later rescan; its earlier full sync stamp is unchanged.
	orphan, err := s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: 0,
		Txid:     oldTx.Hash,
	})
	require.NoError(t, err)
	require.Nil(t, orphan.Block)
	require.Len(t, orphan.OwnedOutputs, 1)
	require.Equal(t, stamp, mgr.SyncedTo())

	// Act by accepting the replacement and replaying a delayed old detach.
	// The stored replacement identity must make that replay harmless.
	require.NoError(t, s.processBlockEvent(t.Context(), chain.Event{
		Type:        chain.EventBlockConnected,
		Block:       &replacement,
		PrevBlock:   stamp.Hash,
		RelevantTxs: []*wtxmgr.TxRecord{newTx},
	}))
	require.NoError(t, s.processBlockEvent(
		t.Context(), chain.Event{
			Type:  chain.EventBlockDisconnected,
			Block: &old,
		},
	))

	// Assert one complete history query resolves the replacement, while the
	// old transaction remains in the unmined pool with its credit intact.
	history, err := s.store.ListTxns(
		t.Context(), db.ListTxnsQuery{EndHeight: 2},
	)
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, newTx.Hash, history[0].Hash)
	require.Equal(t, replacement.Hash, history[0].Block.Hash)
	orphan, err = s.store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		Txid: oldTx.Hash,
	})
	require.NoError(t, err)
	require.Nil(t, orphan.Block)
	require.Len(t, orphan.OwnedOutputs, 1)
}

// newLifecycleGenesisChain returns a genesis-synced chain mock without
// registering its own t.Cleanup assertion so newManagerLifecycleTest remains
// the sole AssertExpectations owner for the mock.
func newLifecycleGenesisChain() *bwmock.Chain {
	source := &bwmock.Chain{}
	source.On("BackEnd").Return("mock").Maybe()
	source.On("IsCurrent").Return(true).Maybe()
	source.On("NotifyBlocks").Return(nil).Maybe()
	source.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Maybe()
	source.On("GetBestBlock").
		Return(chainParams.GenesisHash, int32(0), nil).Maybe()

	return source
}

// mockGenesisWalletData creates one in-memory Wallet store and vault wired for
// genesis startup and syncer initialization, registering strict expectation
// cleanup on t. Passing getWalletCalls == 0 skips the default GetWallet
// expectation so a caller can install a gated first birthday read followed by
// explicit syncer reads to control startup timing deterministically.
func mockGenesisWalletData(t *testing.T, id uint32, name string,
	getWalletCalls int) (*walletData, *walletmock.Store,
	*keyvaultmock.Vault) {

	t.Helper()

	store := &walletmock.Store{}
	vault := &keyvaultmock.Vault{}
	t.Cleanup(func() {
		store.AssertExpectations(t)
		vault.AssertExpectations(t)
	})

	genesis := &db.Block{
		Hash:   *chainParams.GenesisHash,
		Height: 0,
	}
	info := &db.WalletInfo{
		ID:            id,
		Name:          name,
		BirthdayBlock: genesis,
		SyncedTo:      genesis,
	}

	// Only install the default GetWallet expectation when the caller wants
	// ungated reads; zero leaves GetWallet unset so the caller can gate the
	// first verifyBirthday read to force deterministic startup ordering.
	if getWalletCalls > 0 {
		store.On("GetWallet", mock.Anything, name).
			Return(info, nil).Times(getWalletCalls)
	}

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: id,
	}).Return([]db.AccountInfo{}, nil).Once()
	store.On("DeleteExpiredLeases", mock.Anything, id).
		Return(nil).Once()
	store.On("LoadWatchSet", mock.Anything, id).
		Return(db.WatchSet{}, nil).Once()

	return &walletData{
		id:    id,
		name:  name,
		store: store,
		vault: vault,
	}, store, vault
}

// TestManagerFatalSubLossStopsOnlyAffectedWallet verifies that losing one
// Wallet's chain event subscription stops only that Wallet via Manager's main
// loop, locking its live key vault, closing its transaction subscriptions,
// transitioning to lifecycleStopped, and keeping duplicate Create rejected
// while a healthy sibling Wallet stays synced and usable.
func TestManagerFatalSubLossStopsOnlyAffectedWallet(t *testing.T) {
	t.Parallel()

	// Arrange: Start a SQLite Manager over a two-subscription chain source,
	// create two spendable Wallets sequentially so each deterministically
	// claims its subscription, unlock the first Wallet with auto-lock
	// disabled, and subscribe to its transaction stream.
	source := bwmock.NewGenesisChain(t, true)
	source.On("Notifications").Unset()

	subOne := newMockEventSub(source)
	subOne.sub.On("Err").Unset()
	subOne.sub.On("Err").Return(errTestSubLost).Once()
	subOne.sub.On("Cancel").Unset()
	subOne.sub.On("Cancel").Return().Once()

	subTwo := newMockEventSub(source)
	subTwo.sub.On("Cancel").Unset()
	subTwo.sub.On("Cancel").Return().Once()

	source.On("SubscribeChainEvents", mock.Anything).Unset()
	source.On("SubscribeChainEvents", mock.Anything).
		Return(subOne.sub).Once()
	source.On("SubscribeChainEvents", mock.Anything).
		Return(subTwo.sub).Once()

	m := testSQLiteManagerWithChain(t, source)

	firstPass := []byte("first-private")
	firstParams := CreateWalletParams{
		Name:              "wallet-first",
		Mode:              ModeGenSeed,
		PrivatePassphrase: firstPass,
		Birthday:          time.Now(),
	}
	first, err := m.Create(t.Context(), firstParams)
	require.NoError(t, err)

	// Wait for first to reach Synced before creating second so subOne
	// deterministically binds to first and subTwo to second.
	require.Eventually(t, func() bool {
		info, infoErr := first.SyncInfo(t.Context())
		return infoErr == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	// Unlock with auto-lock disabled and verify the vault is unlocked so
	// the post-fatal IsLocked check proves teardown cleared live secrets.
	require.NoError(t, first.Unlock(t.Context(), UnlockRequest{
		Passphrase: firstPass,
		Timeout:    -1,
	}))
	require.False(t, first.keyVault.IsLocked())

	txEvents, cancelTxSub, err := first.SubscribeTxns(t.Context())
	require.NoError(t, err)
	t.Cleanup(cancelTxSub)

	second, err := m.Create(t.Context(), CreateWalletParams{
		Name:              "wallet-second",
		Mode:              ModeGenSeed,
		PrivatePassphrase: []byte("second-private"),
		Birthday:          time.Now(),
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		info, infoErr := second.SyncInfo(t.Context())
		return infoErr == nil && info.Synced
	}, 5*time.Second, time.Millisecond)

	// Act: End only the first Wallet's subscription following the real
	// chain contract (close both delivery channels before Done), wait for
	// its transaction stream to close, then issue a duplicate Create as a
	// synchronous barrier proving Manager.mainLoop finished first.stop().
	close(subOne.blockEvents)
	close(subOne.mempoolTxns)
	close(subOne.done)

	select {
	case _, open := <-txEvents:
		require.False(t, open)

	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for tx stream to close")
	}

	duplicate, dupErr := m.Create(t.Context(), firstParams)

	// Assert: Only the affected Wallet reached lifecycleStopped with its
	// vault locked and public calls rejected, duplicate Create returns
	// ErrWalletExists, the sibling stays synced, and Stop succeeds cleanly.
	// NewGenesisChain already verifies source in t.Cleanup.
	require.Nil(t, duplicate)
	require.ErrorIs(t, dupErr, ErrWalletExists)
	require.Equal(
		t, lifecycleStopped, lifecycle(first.state.lifecycle.Load()),
	)
	require.True(t, first.keyVault.IsLocked())

	_, firstInfoErr := first.Info(t.Context())
	require.ErrorIs(t, firstInfoErr, ErrWalletStopped)

	secondInfo, err := second.SyncInfo(t.Context())
	require.NoError(t, err)
	require.True(t, secondInfo.Synced)
	require.NoError(t, second.Lock(t.Context()))

	require.NoError(t, m.Stop())
	subOne.sub.AssertExpectations(t)
	subTwo.sub.AssertExpectations(t)
}

// TestManagerStopJoinsInFlightFatalWalletTeardown verifies that concurrent
// Manager.Stop waits for an in-flight single-Wallet fatal teardown in
// Manager.mainLoop to drain admitted Wallet work and finish keyVault.Lock
// before closing shared storage.
func TestManagerStopJoinsInFlightFatalWalletTeardown(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start one in-memory Wallet whose ListLeasedOutputs
		// handler and keyVault.Lock each pause on an explicit gate so
		// we can prove backend.close waits until both stages return.
		// Four GetWallet reads occur: verifyBirthday, initChainSync,
		// first advanceChainSync (openSubscription), and second
		// advanceChainSync (ensureSyncedAtTip).
		firstData, firstStore, firstVault := mockGenesisWalletData(
			t, 1, "first", 4,
		)
		firstStore.On("ListTxns", mock.Anything, db.ListTxnsQuery{
			WalletID:    1,
			UnminedOnly: true,
		}).Return(nil, nil).Once()

		handlerEntered := make(chan struct{})
		releaseHandler := make(chan struct{})
		releaseHandlerOnce := sync.OnceFunc(func() {
			close(releaseHandler)
		})

		firstStore.On("ListLeasedOutputs", mock.Anything, uint32(1)).
			Run(func(mock.Arguments) {
				close(handlerEntered)
				<-releaseHandler
			}).Return(nil, nil).Once()

		lockEntered := make(chan struct{})
		releaseLock := make(chan struct{})
		releaseLockOnce := sync.OnceFunc(func() {
			close(releaseLock)
		})

		firstVault.On("Lock").Run(func(mock.Arguments) {
			close(lockEntered)
			<-releaseLock
		}).Return().Once()

		backendClosedCh := make(chan struct{})
		backend := &managerBackendMock{}
		backend.On("listWallets", mock.Anything).
			Return([]*walletData{firstData}, nil).Once()
		backend.On("close").Run(func(mock.Arguments) {
			close(backendClosedCh)
		}).Return(nil).Once()

		source := newLifecycleGenesisChain()
		sub := newMockEventSub(source)
		sub.sub.On("Err").Unset()
		sub.sub.On("Err").
			Return(errTestSubLost).Once()
		sub.sub.On("Cancel").Unset()
		sub.sub.On("Cancel").Return().Once()
		source.On("SubscribeChainEvents", mock.Anything).
			Return(sub.sub).Once()

		manager := newManagerLifecycleTest(t, backend, source)

		// Register gate releases and goroutine joins AFTER
		// newManagerLifecycleTest so LIFO cleanup unblocks held mocks
		// and finishes launched calls before stopManagerForTest runs.
		var (
			leaseDone chan error
			stopDone  chan error
		)
		t.Cleanup(func() {
			releaseHandlerOnce()
			releaseLockOnce()

			if leaseDone != nil {
				<-leaseDone
			}

			if stopDone != nil {
				<-stopDone
			}
		})

		wallets, err := manager.Start(t.Context())
		require.NoError(t, err)
		require.Len(t, wallets, 1)
		synctest.Wait()

		// Admitted work holds wallets[0].wg so Manager.mainLoop pauses
		// inside wallets[0].stop() while we invoke concurrent Stop().
		leaseDone = make(chan error, 1)
		go func() {
			_, leaseErr := wallets[0].ListLeasedOutputs(t.Context())
			leaseDone <- leaseErr
		}()

		<-handlerEntered

		// Act: Retire the subscription (delivery channels before Done)
		// so mainLoop enters lifecycleStopping, start concurrent Stop,
		// prove storage stays open while the lease handler is held,
		// release the handler so teardown enters keyVault.Lock, prove
		// storage stays open while Lock is held, then release Lock.
		close(sub.blockEvents)
		close(sub.mempoolTxns)
		close(sub.done)
		synctest.Wait()
		require.Equal(
			t, lifecycleStopping,
			lifecycle(wallets[0].state.lifecycle.Load()),
		)

		stopDone = make(chan error, 1)
		go func() { stopDone <- manager.Stop() }()

		synctest.Wait()

		select {
		case <-backendClosedCh:
			require.FailNow(
				t, "backend closed while admitted handler ran",
			)

		case <-lockEntered:
			require.FailNow(
				t, "vault locked while admitted handler ran",
			)

		default:
		}

		releaseHandlerOnce()
		<-lockEntered
		synctest.Wait()

		select {
		case <-backendClosedCh:
			require.FailNow(
				t, "backend closed before keyVault.Lock returned",
			)

		default:
		}

		releaseLockOnce()

		stopErr := <-stopDone
		stopDone = nil
		leaseErr := <-leaseDone
		leaseDone = nil

		// Assert: Admitted work and concurrent Stop finish cleanly,
		// backend.close ran only after Lock returned, and the Wallet
		// reached lifecycleStopped.
		require.NoError(t, leaseErr)
		require.NoError(t, stopErr)
		<-backendClosedCh
		require.Equal(
			t, lifecycleStopped,
			lifecycle(wallets[0].state.lifecycle.Load()),
		)
		sub.sub.AssertExpectations(t)
	})
}

// TestManagerStartImmediateFatalSubLossSuccess verifies that an immediate
// ErrEventSubscriptionClosed emitted during Manager.Start before mainLoop
// begins serializes cleanly after startup completes, stopping only the failed
// Wallet while keeping a healthy sibling running.
func TestManagerStartImmediateFatalSubLossSuccess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Load two in-memory Wallets where the first receives
		// an already-failed subscription (both delivery channels
		// and Done closed, WatchAddrs returning the source error)
		// and durably blocks on fatalStopChan while the second Wallet's
		// birthday read is paused. Three GetWallet reads occur on first
		// (verifyBirthday, initChainSync, advanceChainSync before
		// WatchAddrs fails in openSubscription); second uses zero in
		// the helper to install one gated verifyBirthday read plus four
		// subsequent reads (initChainSync, two advanceChainSync steps,
		// and the post-start SyncInfo check).
		firstData, _, firstVault := mockGenesisWalletData(
			t, 1, "first", 3,
		)
		firstVault.On("Lock").Return().Once()

		secondData, secondStore, secondVault := mockGenesisWalletData(
			t, 2, "second", 0,
		)
		genesis := &db.Block{
			Hash:   *chainParams.GenesisHash,
			Height: 0,
		}
		secondInfo := &db.WalletInfo{
			ID:            2,
			Name:          "second",
			BirthdayBlock: genesis,
			SyncedTo:      genesis,
		}
		secondEntered := make(chan struct{})
		releaseSecond := make(chan struct{})
		releaseSecondOnce := sync.OnceFunc(func() {
			close(releaseSecond)
		})

		secondStore.On("GetWallet", mock.Anything, "second").
			Run(func(mock.Arguments) {
				close(secondEntered)
				<-releaseSecond
			}).Return(secondInfo, nil).Once()
		secondStore.On("GetWallet", mock.Anything, "second").
			Return(secondInfo, nil).Times(4)
		secondStore.On("ListTxns", mock.Anything, db.ListTxnsQuery{
			WalletID:    2,
			UnminedOnly: true,
		}).Return(nil, nil).Once()
		secondVault.On("Lock").Return().Once()

		backend := &managerBackendMock{}
		backend.On("listWallets", mock.Anything).
			Return([]*walletData{firstData, secondData}, nil).Once()
		backend.On("close").Return(nil).Once()

		source := newLifecycleGenesisChain()
		source.On("GetBestBlockStamp", mock.Anything).Return(
			&waddrmgr.BlockStamp{
				Hash:      *chainParams.GenesisHash,
				Height:    0,
				Timestamp: chainParams.GenesisBlock.Header.Timestamp,
			}, nil,
		).Once()
		subOne := newMockEventSub(source)
		close(subOne.blockEvents)
		close(subOne.mempoolTxns)
		close(subOne.done)
		subOne.sub.On("WatchAddrs", mock.Anything, mock.Anything).
			Unset()
		subOne.sub.On("WatchAddrs", mock.Anything, mock.Anything).
			Return(errTestSubLost).Once()
		subOne.sub.On("Err").Unset()
		subOne.sub.On("Err").
			Return(errTestSubLost).Once()
		subOne.sub.On("Cancel").Unset()
		subOne.sub.On("Cancel").Return().Once()

		subTwo := newMockEventSub(source)
		subTwo.sub.On("Cancel").Unset()
		subTwo.sub.On("Cancel").Return().Once()

		source.On("SubscribeChainEvents", mock.Anything).
			Return(subOne.sub).Once()
		source.On("SubscribeChainEvents", mock.Anything).
			Return(subTwo.sub).Once()

		manager := newManagerLifecycleTest(t, backend, source)

		type startResult struct {
			wallets []*Wallet
			err     error
		}

		// Register cleanup AFTER newManagerLifecycleTest so LIFO
		// releases second's gate and drains Start before fixture Stop.
		var resCh chan startResult
		t.Cleanup(func() {
			releaseSecondOnce()

			if resCh != nil {
				<-resCh
			}
		})

		// Act: Start Manager in a goroutine, wait until first's fatal
		// send is durably blocked before mainLoop exists, then release
		// second's setup and let mainLoop process the queued stop.
		resCh = make(chan startResult, 1)
		go func() {
			wallets, err := manager.Start(t.Context())
			resCh <- startResult{
				wallets: wallets,
				err:     err,
			}
		}()

		<-secondEntered
		synctest.Wait()
		releaseSecondOnce()

		res := <-resCh
		resCh = nil

		synctest.Wait()

		// Assert: Start published both Wallets, the failed Wallet
		// transitioned cleanly to lifecycleStopped after toStarted(),
		// the sibling is synced, and Stop succeeds cleanly.
		require.NoError(t, res.err)
		require.Len(t, res.wallets, 2)
		require.Equal(
			t, lifecycleStopped,
			lifecycle(res.wallets[0].state.lifecycle.Load()),
		)

		_, firstInfoErr := res.wallets[0].Info(t.Context())
		require.ErrorIs(t, firstInfoErr, ErrWalletStopped)

		secondOut, err := res.wallets[1].SyncInfo(t.Context())
		require.NoError(t, err)
		require.True(t, secondOut.Synced)

		require.NoError(t, manager.Stop())
		subOne.sub.AssertExpectations(t)
		subTwo.sub.AssertExpectations(t)
	})
}

// TestManagerStartFailureUnblocksFatalStopSignal verifies that an immediate
// fatal subscription error on an already-started Wallet does not deadlock
// Manager.Start failure cleanup when a later sibling fails startup, because
// stopWallets calls w.stop() and cancels w.lifetimeCtx before w.wg.Wait().
func TestManagerStartFailureUnblocksFatalStopSignal(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start the first Wallet with an already-failed
		// subscription (delivery channels and Done closed, WatchAddrs
		// failing with the source error) so its sync loop durably blocks on
		// fatalStopChan before releasing the second Wallet's GetWallet
		// mock to return startErr. Three GetWallet reads occur on first:
		// verifyBirthday, initChainSync, and advanceChainSync before
		// WatchAddrs fails in openSubscription.
		firstData, _, firstVault := mockGenesisWalletData(
			t, 1, "first", 3,
		)
		firstVault.On("Lock").Return().Once()

		secondStore := &walletmock.Store{}
		secondVault := &keyvaultmock.Vault{}
		t.Cleanup(func() {
			secondStore.AssertExpectations(t)
			secondVault.AssertExpectations(t)
		})

		startErr := errors.New("second wallet birthday unavailable")
		secondEntered := make(chan struct{})
		failSecond := make(chan struct{})
		failSecondOnce := sync.OnceFunc(func() {
			close(failSecond)
		})

		secondStore.On("GetWallet", mock.Anything, "second").
			Run(func(mock.Arguments) {
				close(secondEntered)
				<-failSecond
			}).Return(nil, startErr).Once()

		backend := &managerBackendMock{}
		backend.On("listWallets", mock.Anything).Return([]*walletData{
			firstData,
			{
				id:    2,
				name:  "second",
				store: secondStore,
				vault: secondVault,
			},
		}, nil).Once()
		backend.On("close").Return(nil).Once()

		source := newLifecycleGenesisChain()
		subOne := newMockEventSub(source)
		close(subOne.blockEvents)
		close(subOne.mempoolTxns)
		close(subOne.done)
		subOne.sub.On("WatchAddrs", mock.Anything, mock.Anything).
			Unset()
		subOne.sub.On("WatchAddrs", mock.Anything, mock.Anything).
			Return(errTestSubLost).Once()
		subOne.sub.On("Err").Unset()
		subOne.sub.On("Err").
			Return(errTestSubLost).Once()
		subOne.sub.On("Cancel").Unset()
		subOne.sub.On("Cancel").Return().Once()
		source.On("SubscribeChainEvents", mock.Anything).
			Return(subOne.sub).Once()

		manager := newManagerLifecycleTest(t, backend, source)

		type startResult struct {
			wallets []*Wallet
			err     error
		}

		// Register cleanup AFTER newManagerLifecycleTest so LIFO
		// releases second's gate and drains Start before fixture Stop.
		var resCh chan startResult
		t.Cleanup(func() {
			failSecondOnce()

			if resCh != nil {
				<-resCh
			}
		})

		// Act: Start Manager in a goroutine, wait until both the second
		// Wallet's setup and the first Wallet's fatalStopChan send are
		// durably blocked, then release the startup failure.
		resCh = make(chan startResult, 1)
		go func() {
			wallets, err := manager.Start(t.Context())
			resCh <- startResult{
				wallets: wallets,
				err:     err,
			}
		}()

		<-secondEntered
		synctest.Wait()
		failSecondOnce()

		res := <-resCh
		resCh = nil

		// Assert: Start returns the primary startup error without
		// deadlocking in stopWallets, publishes no Wallets, and cancels
		// the subscription once while cleanup verifies lock and close.
		require.Nil(t, res.wallets)
		require.ErrorIs(t, res.err, startErr)
		subOne.sub.AssertExpectations(t)
	})
}

// errTestSubLost ends a mock chain event subscription with a source failure.
// The fatal-stop tests use it rather than a buffer overflow, which the sync
// loop retries instead of stopping the Wallet.
var errTestSubLost = errors.New("chain source failed")

// TestManagerCreateCancelWhileQueued holds the actor on a previous request so
// cancellation must release the second caller without a backend call.
func TestManagerCreateCancelWhileQueued(t *testing.T) {
	t.Parallel()

	// Arrange: Hold the first Create until the second request has settled.
	first := managerLifecycleCreateParams("first")
	backend := &managerBackendMock{}
	backend.On("listWallets", mock.Anything).
		Return([]*walletData{}, nil).Once()

	entered, release := make(chan struct{}), make(chan struct{})

	var releaseOnce sync.Once

	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	refused := errors.New("first create refused")
	backend.On("create", mock.Anything, first, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) {
			close(entered)
			<-release
		}).Return(nil, refused).Once()
	backend.On("close").Return(nil).Once()

	manager := newManagerLifecycleTest(t, backend, &bwmock.Chain{})
	_, err := manager.Start(t.Context())
	require.NoError(t, err)

	initial := make(chan error, 1)
	go func() {
		_, err := manager.Create(t.Context(), first)
		initial <- err
	}()

	<-entered

	// Act: The actor cannot receive a second request while Create is held.
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()

	wallet, err := manager.Create(ctx, managerLifecycleCreateParams("queued"))

	// Assert: The strict mock permits only the first request. No candidate
	// escaped and the Manager remains able to settle admitted work.
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, wallet)
	unblock()
	require.ErrorIs(t, <-initial, refused)
}

// TestManagerCreateIndeterminateCommit verifies an unknown SQL result is
// translated at the Manager boundary without a retry, readback, or Wallet.
func TestManagerCreateIndeterminateCommit(t *testing.T) {
	t.Parallel()

	// Arrange: The strict SQL Store allows a single claimed write and no
	// runtime reads.
	params := managerLifecycleCreateParams("unknown-commit")
	store := &walletmock.Store{}
	store.On("CreateWallet", mock.Anything,
		mock.AnythingOfType("db.CreateWalletParams")).
		Run(func(args mock.Arguments) {
			params, ok := args.Get(1).(db.CreateWalletParams)
			if !ok {
				t.Error("missing SQL genesis parameters")
				return
			}

			err := params.Admission.Claim()
			if err != nil {
				t.Error(err)
			}
		}).Return(nil, db.ErrIndeterminateCommit).Once()

	manager := testSQLManager(t, store)

	// Act: Run through the public Create and the SQL backend's wrapping.
	wallet, err := manager.Create(t.Context(), params)

	// Assert: The Manager owns the public classification, returns no Wallet
	// for the uncertain identity, and rejects subsequent creation.
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, db.ErrIndeterminateCommit)
	require.Nil(t, wallet)

	retry, err := manager.Create(t.Context(), params)
	require.ErrorIs(t, err, ErrManagerStopped)
	require.Nil(t, retry)
	store.AssertExpectations(t)
}

// TestManagerCreateStartupDeadlineStopsManager verifies that the elapsed
// work budget after a committed genesis makes startup failure terminal.
func TestManagerCreateStartupDeadlineStopsManager(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Accept one committed wallet. Its birthday lookup waits
		// on the Manager work deadline while the caller remains live.
		params := managerLifecycleCreateParams("startup-deadline")
		store := &walletmock.Store{}
		store.On("GetWallet", mock.Anything, params.Name).
			Run(func(args mock.Arguments) {
				ctx, ok := args.Get(0).(context.Context)
				if !ok {
					t.Error("missing startup context")
					return
				}

				<-ctx.Done()
			}).Return(nil, context.DeadlineExceeded).Once()

		backend := &managerBackendMock{}
		backend.On("listWallets", mock.Anything).
			Return([]*walletData{}, nil).Once()
		backend.On("create", mock.Anything, params, mock.Anything,
			mock.Anything).Return(&walletData{
			id: 1, name: params.Name, store: store,
		}, nil).Once()
		backend.On("close").Return(nil).Once()

		manager := newManagerLifecycleTest(t, backend, &bwmock.Chain{})
		_, err := manager.Start(t.Context())
		require.NoError(t, err)

		// Act: Let the Manager's deadline expire during private startup.
		wallet, err := manager.Create(t.Context(), params)

		// Assert: The caller saw the startup failure and the failed
		// candidate remained private while Manager closed its Store.
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Nil(t, wallet)

		retry, err := manager.Create(t.Context(), params)
		require.ErrorIs(t, err, ErrManagerStopped)
		require.Nil(t, retry)
		store.AssertExpectations(t)
	})
}

// createTestKVDB exposes the first legacy write and bucket creation while
// every actual transaction still belongs to the underlying database.
type createTestKVDB struct {
	walletdb.DB

	firstWrite sync.Once
	onWrite    func()
	onBucket   func()
}

// Update reports entry to the first write and wraps its transaction.
func (d *createTestKVDB) Update(write func(walletdb.ReadWriteTx) error,
	reset func()) error {

	first := false
	d.firstWrite.Do(func() { first = true })

	if !first {
		return d.DB.Update(write, reset)
	}

	d.onWrite()

	return d.DB.Update(func(tx walletdb.ReadWriteTx) error {
		return write(&createTestKVDBTx{
			ReadWriteTx: tx, onBucket: d.onBucket,
		})
	}, reset)
}

// createTestKVDBTx reports when the legacy path reaches its first mutation.
type createTestKVDBTx struct {
	walletdb.ReadWriteTx

	onBucket func()
}

// CreateTopLevelBucket observes the first mutation before forwarding it.
func (tx *createTestKVDBTx) CreateTopLevelBucket(
	key []byte) (walletdb.ReadWriteBucket, error) {

	tx.onBucket()

	return tx.ReadWriteTx.CreateTopLevelBucket(key)
}

// TestManagerKVDBCreateCancelBeforeClaim verifies that a caller canceled while
// the legacy writer is held gets its error and leaves no durable Wallet.
func TestManagerKVDBCreateCancelBeforeClaim(t *testing.T) {
	t.Parallel()

	// Arrange: Hold a real legacy writer so Create waits in admission. A
	// canceled genesis must never reach a bucket.
	path := testKVDBPath(t)
	manager := testKVDBManagerAt(t, path)
	backend, ok := manager.backend.(*kvdbManagerBackend)
	require.True(t, ok)

	held, err := backend.db.BeginReadWriteTx()
	require.NoError(t, err)

	defer func() { _ = held.Rollback() }()

	caller, cancel := context.WithCancel(t.Context())
	defer cancel()

	entered := make(chan struct{})
	backend.db = &createTestKVDB{
		DB:      backend.db,
		onWrite: func() { close(entered) },
		onBucket: func() {
			t.Error("canceled genesis reached a bucket")
		},
	}
	params := managerLifecycleCreateParams("legacy-genesis")
	params.PubPassphrase = []byte(InsecurePubPassphrase)

	// Act: Start Create, cancel it while the writer is held, then release
	// the writer so the legacy write can observe the cancellation.
	result := make(chan createWalletResp, 1)
	go func() {
		w, err := manager.Create(caller, params)
		result <- createWalletResp{wallet: w, err: err}
	}()

	<-entered
	cancel()
	require.NoError(t, held.Rollback())

	outcome := <-result

	// Assert: The caller won, so no Wallet is returned or durable.
	require.ErrorIs(t, outcome.err, context.Canceled)
	require.Nil(t, outcome.wallet)
	require.NoError(t, manager.Stop())

	reopened := testKVDBManagerAt(t, path)
	require.Empty(t, reopened.wallets)
}

// TestManagerKVDBCreateCancelAfterClaim verifies that a caller canceled during
// the claimed legacy write still gets a running, durable Wallet.
func TestManagerKVDBCreateCancelAfterClaim(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Cancel the caller at the first bucket mutation, after
		// the legacy write has claimed genesis.
		path := testKVDBPath(t)
		manager := testKVDBManagerAt(t, path)
		backend, ok := manager.backend.(*kvdbManagerBackend)
		require.True(t, ok)

		caller, cancel := context.WithCancel(t.Context())
		defer cancel()

		backend.db = &createTestKVDB{
			DB:       backend.db,
			onWrite:  func() {},
			onBucket: cancel,
		}
		params := managerLifecycleCreateParams("legacy-genesis")
		params.PubPassphrase = []byte(InsecurePubPassphrase)

		// Act: Create while the caller is canceled mid-genesis, then let
		// any reaction to that cancellation settle.
		w, err := manager.Create(caller, params)

		synctest.Wait()

		// Assert: The claim won, so the Wallet is published, still
		// running after the caller is done, and durable.
		require.ErrorIs(t, caller.Err(), context.Canceled)
		require.NoError(t, err)
		require.Same(t, w, manager.wallets[params.Name])
		require.NoError(t, w.Lock(t.Context()))
		require.NoError(t, manager.Stop())

		reopened := testKVDBManagerAt(t, path)
		require.Len(t, reopened.wallets, 1)
	})
}

// TestManagerCreateOwnerRejectsAfterStop verifies that a request the owner
// receives after Stop cancels the lifetime does no backend work.
func TestManagerCreateOwnerRejectsAfterStop(t *testing.T) {
	t.Parallel()

	// Arrange: Cancel the lifetime while storage is still open. The strict
	// backend allows only the fixture's one close.
	backend := &managerBackendMock{}
	backend.On("close").Return(nil).Once()

	manager := newManagerLifecycleTest(t, backend, &bwmock.Chain{})
	manager.started.Store(true)
	manager.cancel()

	req := createWalletReq{
		ctx:    t.Context(),
		params: managerLifecycleCreateParams("late"),
		resp:   make(chan createWalletResp, 1),
	}

	// Act: Hand the owner a request that won the queue race with Stop.
	err := manager.handleCreateWalletReq(req)

	// Assert: The owner keeps running and rejects the request before it
	// reaches the backend.
	require.NoError(t, err)

	resp := <-req.resp
	require.ErrorIs(t, resp.err, ErrManagerStopped)
	require.Nil(t, resp.wallet)
}

// TestManagerCreateClaimedFailureKeepsCause verifies that a write failing after
// the claim returns its own error even when the caller has canceled.
func TestManagerCreateClaimedFailureKeepsCause(t *testing.T) {
	t.Parallel()

	// Arrange: The Store claims, the caller cancels, then the write fails
	// for a reason other than the caller.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	writeErr := errors.New("genesis write failed")
	store := &walletmock.Store{}
	store.On("CreateWallet", mock.Anything,
		mock.AnythingOfType("db.CreateWalletParams")).
		Run(func(args mock.Arguments) {
			params, ok := args.Get(1).(db.CreateWalletParams)
			if !ok {
				t.Error("missing SQL genesis parameters")
				return
			}

			err := params.Admission.Claim()
			if err != nil {
				t.Error(err)
			}

			cancel()
		}).Return(nil, writeErr).Once()

	manager := testSQLManager(t, store)

	// Act: Create through the SQL backend.
	wallet, err := manager.Create(ctx, managerLifecycleCreateParams("claimed"))

	// Assert: The claimed write's error wins over the caller's.
	require.ErrorIs(t, err, writeErr)
	require.NotErrorIs(t, err, context.Canceled)
	require.Nil(t, wallet)
	store.AssertExpectations(t)
}
