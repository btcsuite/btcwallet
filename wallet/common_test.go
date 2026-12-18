package wallet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest/keyvaultmock"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// testWalletName is the wallet name shared by Store-backed wallet tests.
const testWalletName = "test-wallet"

// fixedTestSeed returns a deterministic HD seed for tests that assert on
// derived key material.
func fixedTestSeed() []byte {
	seed := make([]byte, hdkeychain.RecommendedSeedLen)
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	return seed
}

var (
	errDBMock         = errors.New("db error")
	errChainMock      = errors.New("chain error")
	errPutMock        = errors.New("put error")
	errDBFail         = errors.New("db fail")
	errDeriveFail     = errors.New("derive fail")
	errLoadStateFail  = errors.New("load state fail")
	errRollbackFail   = errors.New("rollback fail")
	errCFilterFail    = errors.New("cfilter fail")
	errActiveMgrsFail = errors.New("active managers fail")

	errOther     = errors.New("other error")
	errBroadcast = errors.New("broadcast fail")
	errScan      = errors.New("scan fail")
	errBlocks    = errors.New("blocks fail")
	errBestBlock = errors.New("best block fail")
	errGetBlocks = errors.New("get blocks fail")
	errBlockHash = errors.New("block hash fail")
	errRemote    = errors.New("remote fail")
	errNotify    = errors.New("notify fail")
	errHashes    = errors.New("hashes fail")
	errHeaders   = errors.New("headers fail")
	errHeader    = errors.New("header fail")
)

var (
	// chainParams are the chain parameters used throughout the wallet
	// tests.
	chainParams = chaincfg.RegressionNetParams
)

// setupTestDB creates a temporary database for testing.
func setupTestDB(t *testing.T) (walletdb.DB, func()) {
	t.Helper()

	f, err := os.CreateTemp(t.TempDir(), "wallet-test-*.db")
	require.NoError(t, err)

	dbPath := f.Name()
	require.NoError(t, f.Close())
	require.NoError(t, os.Remove(dbPath))

	db, err := walletdb.Create("bdb", dbPath, true, time.Second*10, false)
	require.NoError(t, err)

	cleanup := func() {
		_ = db.Close()
		_ = os.Remove(dbPath)
	}

	// Create buckets.
	err = walletdb.Update(db, func(tx walletdb.ReadWriteTx) error {
		_, err := tx.CreateTopLevelBucket(waddrmgrNamespaceKey)
		if err != nil {
			return err
		}

		_, err = tx.CreateTopLevelBucket(wtxmgrNamespaceKey)

		return err
	})
	require.NoError(t, err)

	return db, cleanup
}

// testKVDBPath returns an unused test walletdb path. The file lives under
// tb.TempDir, which the test framework removes, so no cleanup is returned.
func testKVDBPath(tb testing.TB) string {
	tb.Helper()

	return filepath.Join(tb.TempDir(), "wallet.db")
}

// testKVDBManager opens a Manager over a fresh temp-file kvdb database. It
// names the kvdb backend explicitly because ManagerConfig.Backend is required
// and has no default, and because these tests assert kvdb runtime behavior.
func testKVDBManager(tb testing.TB) *Manager {
	tb.Helper()

	return testKVDBManagerAt(tb, testKVDBPath(tb))
}

// createTestChain supplies a genesis-only chain for real Wallet startup.
// Keeping the backend unsynced lets workers wait for owned cancellation without
// doing unrelated block synchronization. Birthday queries are optional because
// empty Managers and reopened verified Wallets do not need them.
func createTestChain(tb testing.TB) *bwmock.Chain {
	tb.Helper()

	return bwmock.NewGenesisChain(tb, false)
}

// testSQLiteManager opens a Manager over a real SQLite database at a fresh temp
// path, for tests that exercise the SQL path end to end rather than against a
// mock store.
func testSQLiteManager(tb testing.TB) *Manager {
	tb.Helper()

	return testSQLiteManagerWithChain(tb, createTestChain(tb))
}

var (
	sqliteTemplateOnce  sync.Once
	sqliteTemplateBytes []byte
	errSQLiteTemplate   error
)

// getSQLiteTestTemplate returns a pre-migrated SQLite wallet database image
// created once per process after Manager Stop closes the sole connection pool.
func getSQLiteTestTemplate() ([]byte, error) {
	sqliteTemplateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "wallet-sqlite-template-")
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		defer func() { _ = os.RemoveAll(dir) }()

		dbPath := filepath.Join(dir, "template.sqlite")
		ctx := context.Background()

		mgr, err := NewManager(ctx, ManagerConfig{
			Backend:     DBBackendSQLite,
			DataSource:  dbPath,
			ChainParams: chainParams,
		})
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		_, err = mgr.Start(ctx)
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		err = mgr.Stop()
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		sqliteTemplateBytes, errSQLiteTemplate = os.ReadFile(dbPath)
	})

	return sqliteTemplateBytes, errSQLiteTemplate
}

// testSQLiteManagerWithChain opens a started SQLite Manager like
// testSQLiteManager, but over the supplied chain source.
func testSQLiteManagerWithChain(tb testing.TB, chain *bwmock.Chain) *Manager {
	tb.Helper()

	templateBytes, err := getSQLiteTestTemplate()
	require.NoError(tb, err)

	dbPath := filepath.Join(tb.TempDir(), "runtime.sqlite")
	require.NoError(tb, os.WriteFile(dbPath, templateBytes, 0o600))

	m, err := NewManager(context.Background(), ManagerConfig{
		Backend:     DBBackendSQLite,
		DataSource:  dbPath,
		ChainParams: chainParams,
		ChainSource: chain,
	})
	require.NoError(tb, err)

	// Register shutdown before startup can fail; mock assertions run after
	// this cleanup has joined every real Wallet worker.
	tb.Cleanup(func() {
		_ = stopManagerForTest(tb, m)
	})

	_, err = m.Start(context.Background())
	require.NoError(tb, err)

	return m
}

// testSQLManager builds a Manager whose SQL store is the supplied one, so a
// test can drive the SQL path against a mock without a package-level injection
// point. Stop drains its Wallets while the caller retains Store ownership.
func testSQLManager(tb testing.TB, store *walletmock.Store) *Manager {
	tb.Helper()

	// Match the service lifetime; the existing Stop cleanup cancels and joins.
	lifetimeCtx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		lifetimeCtx:    lifetimeCtx,
		cancel:         cancel,
		wallets:        make(map[string]*Wallet),
		requestChan:    make(chan createWalletReq),
		stopWalletChan: make(chan *Wallet),
		backend: &sqlManagerBackend{
			store:   store,
			closeFn: func() error { return nil },
		},
		config: ManagerConfig{
			ChainSource:             createTestChain(tb),
			ChainParams:             chainParams,
			WalletSyncRetryInterval: initialBackoff,
			AutoLockDuration:        defaultLockDuration,
		},
	}

	// This Store fixture has no native input; the owner serves Create.
	m.started.Store(true)
	m.wg.Go(m.mainLoop)

	// The fixture owns required-call verification. Stop joins workers before
	// assertions run, while the caller retains ownership of the mock Store.
	tb.Cleanup(func() {
		store.AssertExpectations(tb)
	})
	tb.Cleanup(func() {
		_ = stopManagerForTest(tb, m)
	})

	return m
}

// startLoadedWalletForTest starts the request loop for a loaded wallet without
// launching chain sync goroutines. This lets tests exercise maintained public
// methods without requiring an active chain backend.
func startLoadedWalletForTest(t *testing.T, w *Wallet) {
	t.Helper()

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	// Partial test fixtures may start mainLoop without wiring chain sync;
	// supply an inert syncer whose nil readiness channel disables
	// selection without adding a nil guard to production code.
	if w.sync == nil {
		w.sync = &syncer{}
	}

	// mainLoop reads syncReadyChan once on startup to select on readiness
	// notifications; tests using the mock syncer stub a nil channel.
	if mockSyncer, ok := w.sync.(*mockChainProcessor); ok {
		mockSyncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()
	}

	// The request loop is part of the started Wallet contract, so keep it
	// alive until the test finishes even though chain sync remains disabled.
	w.wg.Add(1)

	go w.mainLoop()

	t.Cleanup(func() {
		// Canceling the Wallet releases the request loop before waiting for
		// its WaitGroup, matching the production shutdown order.
		w.cancel()
		w.wg.Wait()
	})
}

// stopManagerForTest releases fixture-owned storage after runtime work joins.
// Callers finish public Start/Stop calls before exclusive fixture disposal;
// this also handles never-started Managers that public Stop cannot dispose.
func stopManagerForTest(tb testing.TB, m *Manager) error {
	tb.Helper()

	// Joining canceled work gives this fixture exclusive resource ownership.
	// A failed operation or explicit Stop may already have released storage.
	m.cancel()
	m.wg.Wait()

	if m.backend == nil {
		return nil
	}

	return m.stopWallets(nil)
}

// testKVDBManagerAt opens a Manager over an existing kvdb path, so a test can
// simulate a restart by stopping one Manager and opening another over the same
// database.
func testKVDBManagerAt(tb testing.TB, dbPath string) *Manager {
	tb.Helper()

	return testKVDBManagerAtWithChain(tb, dbPath, createTestChain(tb))
}

// testKVDBManagerAtWithChain opens a started kvdb Manager over dbPath and the
// supplied chain source.
func testKVDBManagerAtWithChain(tb testing.TB, dbPath string,
	chain *bwmock.Chain) *Manager {

	tb.Helper()

	m, err := NewManager(context.Background(), ManagerConfig{
		Backend:           DBBackendKVDB,
		DataSource:        dbPath,
		ChainParams:       chainParams,
		ChainSource:       chain,
		KVDBPubPassphrase: []byte(InsecurePubPassphrase),
	})
	require.NoError(tb, err)

	// Register shutdown before startup can fail; mock assertions run after
	// this cleanup has joined every real Wallet worker.
	tb.Cleanup(func() {
		_ = stopManagerForTest(tb, m)
	})

	_, err = m.Start(context.Background())
	require.NoError(tb, err)

	return m
}

// mockWalletDeps holds the mocked dependencies for the Wallet.
type mockWalletDeps struct {
	addrStore      *bwmock.AddrStore
	vault          *keyvaultmock.Vault
	store          *walletmock.Store
	txStore        *bwmock.TxStore
	syncer         *mockChainProcessor
	chain          *bwmock.Chain
	addr           *bwmock.ManagedAddress
	accountManager *bwmock.AccountStore
	pubKeyAddr     *bwmock.ManagedPubKeyAddr
	taprootAddr    *bwmock.ManagedTaprootScriptAddress
}

// createTestWalletWithMocks creates a Wallet instance with mocked
// dependencies. It returns the wallet and the struct holding the mocks for
// assertion.
func createTestWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	mockAddrStore := &bwmock.AddrStore{}
	mockVault := &keyvaultmock.Vault{}
	mockStore := &walletmock.Store{}
	mockTxStore := &bwmock.TxStore{}
	mockSyncer := &mockChainProcessor{}
	mockChain := &bwmock.Chain{}
	mockAddr := &bwmock.ManagedAddress{}
	mockAccountManager := &bwmock.AccountStore{}
	mockPubKeyAddr := &bwmock.ManagedPubKeyAddr{}
	mockTaprootAddr := &bwmock.ManagedTaprootScriptAddress{}

	ctx, cancel := context.WithCancel(t.Context())

	w := &Wallet{
		addrStore:   mockAddrStore,
		store:       mockStore,
		txStore:     mockTxStore,
		keyVault:    mockVault,
		unsafeVault: mockVault,
		sync:        mockSyncer,
		state:       newWalletState(mockSyncer),
		lifetimeCtx: ctx,
		cancel:      cancel,
		// Unbuffered, matching production: a buffered channel here would
		// let a send succeed without the main loop taking the request.
		requestChan: make(chan any),
		lockTimer:   time.NewTimer(time.Hour),
		birthdayBlock: waddrmgr.BlockStamp{
			Height: 100,
		},
		cfg: Config{
			DB:          db,
			Chain:       mockChain,
			ChainParams: &chainParams,
		},
	}
	w.cache = newStoreRuntimeCache(mockStore)

	// Stop the timer immediately to avoid leaks.
	w.lockTimer.Stop()

	deps := &mockWalletDeps{
		addrStore:      mockAddrStore,
		vault:          mockVault,
		store:          mockStore,
		txStore:        mockTxStore,
		syncer:         mockSyncer,
		chain:          mockChain,
		addr:           mockAddr,
		accountManager: mockAccountManager,
		pubKeyAddr:     mockPubKeyAddr,
		taprootAddr:    mockTaprootAddr,
	}

	t.Cleanup(func() {
		mockAddrStore.AssertExpectations(t)
		mockVault.AssertExpectations(t)
		mockStore.AssertExpectations(t)
		mockTxStore.AssertExpectations(t)
		mockSyncer.AssertExpectations(t)
		mockChain.AssertExpectations(t)
		mockAddr.AssertExpectations(t)
		mockVault.AssertExpectations(t)
		mockAccountManager.AssertExpectations(t)
		mockPubKeyAddr.AssertExpectations(t)
		mockTaprootAddr.AssertExpectations(t)
	})

	return w, deps
}

// createSQLWalletWithMocks returns an unstarted mock wallet configured for SQL
// operations.
func createSQLWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	w, deps := createTestWalletWithMocks(t)
	w.addrStore = nil

	return w, deps
}

// expectStopTeardown registers the one mock call Stop makes to clear in-memory
// secret material: it locks the key vault. The expectation is optional so a
// test that never stops the wallet is unaffected, and registered so a test that
// does call Stop does not trip the strict mocks. It must be called after any
// operation-specific Lock().Once() expectation so that expectation is matched
// first and this pass-through absorbs only the extra stop-time Lock.
func expectStopTeardown(deps *mockWalletDeps) {
	deps.vault.On("Lock").Return().Maybe()
}

// createStartedWalletWithMocks creates a fully started and unlocked Wallet
// instance with mocked dependencies.
func createStartedWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	return createStartedWalletWithID(t, 0)
}

// createStartedSQLWalletWithMocks returns a started mock wallet configured for
// SQL operations. Its mock syncer does not access addrStore.
func createStartedSQLWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	w, deps := createStartedWalletWithMocks(t)
	w.addrStore = nil

	return w, deps
}

// createUnlockedSQLWalletWithMocks returns a started and unlocked SQL mock
// wallet.
func createUnlockedSQLWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	w, deps := createStartedSQLWalletWithMocks(t)
	w.state.toUnlocked()

	return w, deps
}

// createStartedWalletWithID creates a fully started Wallet instance whose
// runtime wallet ID is set before startup.
func createStartedWalletWithID(t *testing.T, walletID uint32) (*Wallet,
	*mockWalletDeps) {

	t.Helper()

	w, deps := createTestWalletWithMocks(t)
	w.id = walletID

	// Mock the wallet metadata read — verifyBirthday calls
	// store.GetWallet on startup. Returning a non-nil
	// BirthdayBlock makes verifyBirthday take the verified
	// short-circuit branch.
	deps.store.On("GetWallet", mock.Anything, mock.Anything).
		Return(&db.WalletInfo{
			BirthdayBlock: &db.Block{},
		}, nil).
		Once()

	// Allow SyncedTo to be called any number of times (background sync).
	deps.addrStore.On("SyncedTo").
		Return(waddrmgr.BlockStamp{Height: 1}).
		Maybe()
	deps.addrStore.On("WatchOnly").Return(false).Maybe()

	// Mock account loading through the store (runtime startup).
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).
		Once()

	// Mock expired-lease cleanup (runtime startup).
	deps.store.On("DeleteExpiredLeases", mock.Anything, mock.Anything).
		Return(nil).
		Once()

	// Mock the syncer run.
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	expectStopTeardown(deps)

	// Start the wallet.
	require.NoError(t, w.start(t.Context()))

	t.Cleanup(func() {
		require.NoError(t, w.stop())
	})

	return w, deps
}

// createUnlockedWalletWithMocks creates a fully started and unlocked Wallet
// instance with mocked dependencies.
func createUnlockedWalletWithMocks(t *testing.T) (*Wallet, *mockWalletDeps) {
	t.Helper()

	w, deps := createStartedWalletWithMocks(t)

	// Transition to Unlocked.
	w.state.toUnlocked()

	return w, deps
}

// init configures package-level test defaults before tests run.
func init() {
	// Use fast scrypt options for tests to avoid CPU exhaustion and
	// timeouts, especially when running with -race.
	waddrmgr.DefaultScryptOptions = waddrmgr.FastScryptOptions
}
