package bwtest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/stretchr/testify/require"
)

const (
	// sqliteHeaderLen is the length of SQLite's fixed file header string.
	sqliteHeaderLen = 16

	// sqliteHeaderMagic is the header string every SQLite database starts
	// with.
	sqliteHeaderMagic = "SQLite format 3\x00"

	// bboltMagicOffset is the offset of bbolt's magic within the first page
	// header, bboltMagicLen is its width, and bboltMagic is the value
	// stored there.
	bboltMagicOffset = 16
	bboltMagicLen    = 4
	bboltMagic       = 0xED0CDAED

	// defaultChainReconnectAttempts is the number of times the chain RPC client
	// will attempt to reconnect before failing.
	defaultChainReconnectAttempts = 5

	// sqliteTemplateFileMode sets owner read/write permissions for cloned
	// SQLite test database files.
	sqliteTemplateFileMode = 0o600
)

// walletRegistration tracks every wallet owned by one Manager.
type walletRegistration map[*wallet.Wallet]struct{}

// HarnessTest is the integration test harness.
type HarnessTest struct {
	*testing.T

	// logDir is the per-run root log directory.
	logDir string

	// miner is the shared mining node used to generate blocks.
	miner *minerHarness

	// Backend is the chain backend under test.
	Backend ChainBackend

	// ChainClient is an RPC chain client connected to the active chain backend.
	//
	// This client is created for each subtest harness and is intended to be
	// passed to wallets under test.
	ChainClient chain.Interface

	// WalletDBSource is the database path or DSN created for the current
	// subtest.
	WalletDBSource string

	// SyncMethod selects the synchronization strategy passed to Managers
	// created by this subtest harness. The zero value keeps SyncMethodAuto.
	SyncMethod wallet.SyncMethod

	// dbType is the configured wallet database backend.
	dbType string

	// postgresServer is the process-scoped PostgreSQL server shared by the
	// parent harness and its subtests.
	postgresServer *postgresTestServer

	// wallets owns the wallet registrations for each Manager.
	wallets map[*wallet.Manager]walletRegistration

	// mu protects harness state that can be accessed across the main test and
	// subtests. This includes the wallet registry and idempotent shutdown.
	mu sync.Mutex

	// stopped prevents stopping shared infrastructure more than once.
	stopped bool

	// cleaned indicates the subtest cleanup has already run.
	cleaned bool
}

// SetupHarness creates a new HarnessTest.
func SetupHarness(t *testing.T, chainBackendType, dbType string) *HarnessTest {
	t.Helper()

	logDir := createTestLogDir(t, chainBackendType, dbType)

	// 1. Start Miner (always btcd).
	minerLogDir := createOrEnsureLogSubDir(t, logDir, "miner")
	miner := newMiner(t, minerLogDir)
	miner.SetUp()
	require.NoError(t, waitForTCPListener(miner.P2PAddress(),
		defaultTestTimeout), "miner p2p listener not ready")

	// 2. Start Chain Backend.
	backendLogDir := ""

	// Neutrino runs in-process and has no separate daemon log directory. The
	// external daemon backends (btcd/bitcoind) each get a dedicated backend log
	// sub-directory.
	if chainBackendType != backendNeutrino {
		backendLogDir = createOrEnsureLogSubDir(t, logDir, "chain-backend")
	}

	backend := NewBackend(t, chainBackendType, backendLogDir)
	require.NoError(t, backend.ConnectMiner(miner.P2PAddress()))
	require.NoError(t, backend.Start(), "failed to start chain backend")

	ht := &HarnessTest{
		T:       t,
		logDir:  logDir,
		miner:   miner,
		Backend: backend,
		dbType:  dbType,
	}

	// Ensure the harness is cleaned up if PostgreSQL startup fails and when
	// the test finishes normally.
	t.Cleanup(ht.Stop)

	if dbType == dbNamePostgres {
		server, err := newPostgresTestServer(t.Context())
		require.NoError(t, err, "failed to start postgres test server")

		ht.postgresServer = server
	}

	return ht
}

// Subtest creates a child harness that shares the miner and chain backend.
//
// The returned harness has its own wallet registry and per-test resources.
// Callers should not call Stop on the returned harness as it would stop shared
// infrastructure.
func (h *HarnessTest) Subtest(t *testing.T) *HarnessTest {
	h.Helper()

	st := &HarnessTest{
		T:              t,
		logDir:         h.logDir,
		miner:          h.miner,
		Backend:        h.Backend,
		dbType:         h.dbType,
		postgresServer: h.postgresServer,
	}

	// Use the subtest's testing context for miner assertions.
	//
	// The miner is shared across test cases, but we want failures to be
	// attributed to the active subtest.
	//
	// NOTE: The miner is shared across the whole suite and this assignment
	// mutates that shared state.
	//
	// This is safe because the integration test suite runs subtests serially
	// (no t.Parallel()). Do not enable parallel integration cases unless this
	// is refactored.
	st.miner.T = st.T

	walletLogCleanup := setUpWalletLogging(
		t, filepath.Join(st.logDir, walletLogFileName(t)),
	)
	st.Cleanup(walletLogCleanup)

	st.setUpChainClient()
	st.setUpWalletDB()

	st.Cleanup(func() {
		// Managers register shutdown when acquired, so this earlier cleanup
		// checks shared postconditions only after their resources have joined.
		if st.Failed() || st.cleaned {
			return
		}

		mempool, err := st.getRawMempool()
		require.NoError(st, err, "failed to query miner mempool")
		require.Empty(st, mempool, "mempool not cleaned")

		st.cleaned = true
		h.cleaned = true
	})

	return st
}

// NewWalletManager builds a Manager for the backend the harness was started
// with and registers it for teardown.
//
// The Manager is registered before it is started, so cleanup owns it even if
// startup or wallet creation fails.
func (h *HarnessTest) NewWalletManager() *wallet.Manager {
	h.Helper()

	return h.newWalletManager(0)
}

// newWalletManager builds and registers a Manager like NewWalletManager. A
// positive maxConnections bounds the SQL connection pool; zero keeps the store
// default, and kvdb ignores it.
func (h *HarnessTest) newWalletManager(maxConnections int) *wallet.Manager {
	h.Helper()

	// Switch explicitly so every -db value exercises the selected Manager.
	var backend wallet.DBBackend

	switch h.dbType {
	case dbNameKvdb:
		//nolint:staticcheck // This case intentionally exercises legacy kvdb.
		backend = wallet.DBBackendKVDB

	case dbNameSQLite:
		backend = wallet.DBBackendSQLite

	case dbNamePostgres:
		backend = wallet.DBBackendPostgres

	default:
		h.Fatalf("unsupported -db value %q: the wallet Manager serves "+
			"kvdb, sqlite, and postgres", h.dbType)
	}

	// The Manager owns one immutable runtime policy. Harness scenarios share
	// their existing chain client with every Wallet assembled by that Manager.
	managerCfg := wallet.ManagerConfig{
		Backend:                 backend,
		DataSource:              h.WalletDBSource,
		ChainParams:             *h.NetParams(),
		ChainSource:             h.ChainClient,
		SyncMethod:              h.SyncMethod,
		RecoveryWindow:          defaultWalletRecoveryWindow,
		WalletSyncRetryInterval: defaultWalletSyncRetryInterval,
		KVDBPubPassphrase:       []byte(defaultPubPass),
		MaxConnections:          maxConnections,
	}

	manager, err := wallet.NewManager(h.Context(), managerCfg)
	require.NoError(h, err, "failed to create wallet manager")

	h.mu.Lock()

	if h.wallets == nil {
		h.wallets = make(map[*wallet.Manager]walletRegistration)
	}

	h.wallets[manager] = make(walletRegistration)
	h.mu.Unlock()

	// Register after acquisition so even a replacement client's earlier
	// cleanup runs only after the Managers borrowing it have joined.
	h.Cleanup(func() {
		err := h.teardownWallets()
		if h.Failed() {
			if err != nil {
				h.Logf("failed to stop wallets during failed-test cleanup: %v",
					err)
			}

			return
		}

		require.NoError(h, err, "failed to stop wallets")
	})

	// Verify the Manager opened the backend requested by the -db flag without
	// adding a production accessor solely for the test.
	h.Cleanup(h.assertBackendArtifact)

	return manager
}

// teardownWallets stops every harness-owned Manager and its Wallets.
func (h *HarnessTest) teardownWallets() error {
	h.mu.Lock()

	managers := make([]*wallet.Manager, 0, len(h.wallets))
	for manager := range h.wallets {
		managers = append(managers, manager)
	}

	h.mu.Unlock()

	var stopErr error
	for _, manager := range managers {
		stopErr = errors.Join(stopErr, manager.Stop())
	}

	h.mu.Lock()
	h.wallets = nil
	h.mu.Unlock()

	return stopErr
}

// assertBackendArtifact verifies the Manager created the requested database.
func (h *HarnessTest) assertBackendArtifact() {
	h.Helper()

	err := validateBackendArtifact(h.dbType, h.WalletDBSource)
	require.NoError(h, err)
}

// validateBackendArtifact verifies that the data source uses the requested
// backend and has an initialized wallet schema.
func validateBackendArtifact(dbType, dbSource string) error {
	switch dbType {
	case dbNameKvdb, dbNameSQLite:
		return validateFileBackendArtifact(dbType, dbSource)

	case dbNamePostgres:
		return validatePostgresSchema(dbSource)

	default:
		return fmt.Errorf("%w: %s", ErrUnknownDBBackend, dbType)
	}
}

// validateFileBackendArtifact verifies that a database file has the requested
// backend's header.
func validateFileBackendArtifact(dbType, dbPath string) error {
	// The path is created and owned by the test harness.
	f, err := os.Open(dbPath) //nolint:gosec
	if err != nil {
		return fmt.Errorf("open wallet database artifact: %w", err)
	}

	defer func() { _ = f.Close() }()

	// Read enough for both signatures: SQLite's header string, and bbolt's
	// magic at offset 16 of the first page.
	header := make([]byte, bboltMagicOffset+bboltMagicLen)

	_, err = io.ReadFull(f, header)
	if err != nil {
		return fmt.Errorf("read wallet database header: %w", err)
	}

	sqlite := string(header[:sqliteHeaderLen]) == sqliteHeaderMagic
	bbolt := binary.LittleEndian.Uint32(
		header[bboltMagicOffset:bboltMagicOffset+bboltMagicLen],
	) == bboltMagic

	var detected string
	switch {
	case sqlite:
		detected = dbNameSQLite

	case bbolt:
		detected = dbNameKvdb

	default:
		return fmt.Errorf("unrecognized wallet database artifact: %s",
			dbPath)
	}

	if detected != dbType {
		return fmt.Errorf("db=%s requested but %s is a %s database",
			dbType, dbPath, detected)
	}

	return nil
}

// RegisterWallet registers a wallet with its harness-owned manager.
//
// Registered wallets are automatically included in harness-level assertions,
// such as MineBlocks.
func (h *HarnessTest) RegisterWallet(manager *wallet.Manager,
	w *wallet.Wallet) {

	h.Helper()

	h.mu.Lock()
	defer h.mu.Unlock()

	registration, ok := h.wallets[manager]
	require.True(h, ok, "manager is not owned by this harness")
	require.NotNil(h, w, "cannot register nil wallet")

	for _, registered := range h.wallets {
		_, exists := registered[w]
		require.False(
			h, exists,
			"wallet is already registered with this harness",
		)
	}

	registration[w] = struct{}{}
}

// DeregisterWallet releases a wallet from harness ownership.
//
// It returns false when the wallet is nil or was not registered.
func (h *HarnessTest) DeregisterWallet(w *wallet.Wallet) bool {
	h.Helper()

	if w == nil {
		return false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	for _, registration := range h.wallets {
		if _, ok := registration[w]; !ok {
			continue
		}

		delete(registration, w)

		return true
	}

	return false
}

// ReleaseManager releases a Manager from harness teardown ownership.
//
// It returns false when the Manager is nil, was not registered, or has any
// registered wallets.
func (h *HarnessTest) ReleaseManager(manager *wallet.Manager) bool {
	h.Helper()

	if manager == nil {
		return false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	registration, ok := h.wallets[manager]
	if !ok || len(registration) != 0 {
		return false
	}

	delete(h.wallets, manager)

	return true
}

// ActiveWallets returns a snapshot of wallets registered with this harness.
// The order is unspecified.
func (h *HarnessTest) ActiveWallets() []*wallet.Wallet {
	h.Helper()

	h.mu.Lock()

	var wallets []*wallet.Wallet
	for _, registration := range h.wallets {
		for w := range registration {
			wallets = append(wallets, w)
		}
	}

	h.mu.Unlock()

	return wallets
}

// RunTestCase executes a harness test case.
//
// Any panic from the test function is converted into a fatal test failure with
// a stack trace.
func (h *HarnessTest) RunTestCase(name string,
	testFunc func(t *HarnessTest)) {

	h.Helper()

	defer func() {
		r := recover()
		if r == nil {
			return
		}

		stack := debug.Stack()
		h.Fatalf("failed (%s): panic=%v\n%s", name, r, stack)
	}()

	if testFunc == nil {
		h.Fatalf("nil test func for %s", name)
	}

	// Execute the case.
	testFunc(h)
}

// NetParams returns the chain parameters used by the harness.
func (h *HarnessTest) NetParams() *chaincfg.Params {
	h.Helper()

	return harnessNetParams
}

// Stop shuts down all resources owned by the harness.
func (h *HarnessTest) Stop() {
	h.Helper()

	h.mu.Lock()

	if h.stopped {
		h.mu.Unlock()
		return
	}

	h.stopped = true
	h.mu.Unlock()

	// Stop the chain backend first to avoid it attempting to reconnect while
	// the miner is being torn down. Collect shutdown errors so every shared
	// process is still released.
	var shutdownErr error

	err := h.Backend.Stop()
	if err != nil {
		shutdownErr = fmt.Errorf("stop chain backend: %w", err)
	}

	// Stop PostgreSQL before the miner because miner teardown reports failures
	// with FailNow and could otherwise skip container termination.
	if h.postgresServer != nil {
		err := h.postgresServer.close(context.Background())
		if err != nil {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf(
				"stop postgres test server: %w", err,
			))
		}
	}

	// Stop the miner after its chain backend.
	h.miner.Stop()

	// Flatten logs into the per-run log dir.
	h.finalizeLogs()

	require.NoError(h, shutdownErr, "failed to stop harness")
}

// setUpChainClient creates and starts a chain client for the active harness
// backend.
func (h *HarnessTest) setUpChainClient() {
	h.Helper()

	chainClient, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "unable to create chain client")

	h.Cleanup(cleanup)
	h.ChainClient = chainClient

	// External full-node backends (btcd and bitcoind) attach to a pre-mined
	// regtest chain. Wait until initial sync reaches the miner tip before
	// returning; Neutrino's shared ChainService syncs asynchronously from
	// suite startup without guaranteeing an unsynced subtest, while each
	// wallet still performs its own sync on startup.
	if h.Backend.Name() == backendNeutrino {
		return
	}

	minerTip, _ := h.GetBestBlock()
	require.Eventually(h, func() bool {
		tip, _, err := chainClient.GetBestBlock()

		return err == nil && minerTip.IsEqual(tip) &&
			chainClient.IsCurrent()
	}, defaultTestTimeout, wait.PollInterval)
}

// ScanHold pauses one historical block-hash fetch made through the harness
// chain client, so a case can act while a Wallet's scan is in flight.
//
// Live blocks reach a Wallet through its chain event subscription, while
// historical scans fetch block hashes by height range. Holding the fetch for
// one exact start height therefore pauses only the scan that requested it.
type ScanHold struct {
	h *HarnessTest

	// mu protects used, pending and startHeight.
	mu sync.Mutex

	// used reports whether HoldAt was called. It stays set after the held
	// fetch clears pending, so HoldAt cannot be called again.
	used bool

	// pending reports whether the next fetch from startHeight is held.
	pending bool

	// startHeight is the first height of the fetch to hold.
	startHeight int64

	// entered closes once the held fetch arrives.
	entered chan struct{}

	// release closes to let the held fetch continue.
	release chan struct{}

	// releaseOnce makes Release idempotent.
	releaseOnce sync.Once
}

// scanHoldChain is the chain client a ScanHold installs. It forwards every
// call except GetBlockHashes to the wrapped client.
type scanHoldChain struct {
	chain.Interface

	hold *ScanHold
}

// HoldChainScan wraps the harness chain client so a case can later hold one
// historical scan with HoldAt. Call it before NewWalletManager, which hands the
// client to every Wallet it assembles.
//
// The wrapper hides the concrete client type, so Wallet startup does not set a
// Neutrino client's birthday start time.
func (h *HarnessTest) HoldChainScan() *ScanHold {
	h.Helper()

	hold := &ScanHold{
		h:       h,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	h.ChainClient = &scanHoldChain{
		Interface: h.ChainClient,
		hold:      hold,
	}

	return hold
}

// HoldAt holds the next block-hash fetch that starts at startHeight. It can be
// called once.
func (s *ScanHold) HoldAt(startHeight uint32) {
	s.h.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	require.False(s.h, s.used, "scan hold already used")

	s.used, s.pending, s.startHeight = true, true, int64(startHeight)
}

// AssertEntered waits until the fetch set by HoldAt arrives and is held.
func (s *ScanHold) AssertEntered() {
	s.h.Helper()

	select {
	case <-s.entered:

	case <-time.After(defaultTestTimeout):
		s.h.Fatalf("no scan fetched block hashes from height %d",
			s.startHeight)
	}
}

// Release lets the held fetch continue.
func (s *ScanHold) Release() {
	s.releaseOnce.Do(func() {
		close(s.release)
	})
}

// take reports whether a fetch from startHeight is the one to hold, and clears
// pending if so.
func (s *ScanHold) take(startHeight int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.pending || startHeight != s.startHeight {
		return false
	}

	s.pending = false

	return true
}

// GetBlockHashes holds the fetch set by HoldAt until Release. The chain
// interface takes no context, so the test context also ends the hold: it is
// canceled before cleanup runs, letting Wallet shutdown join a scan held by a
// failed case.
func (c *scanHoldChain) GetBlockHashes(startHeight,
	endHeight int64) ([]chainhash.Hash, error) {

	if c.hold.take(startHeight) {
		close(c.hold.entered)

		select {
		case <-c.hold.release:

		case <-c.hold.h.Context().Done():
			return nil, fmt.Errorf("scan hold: %w",
				c.hold.h.Context().Err())
		}
	}

	return c.Interface.GetBlockHashes(startHeight, endHeight)
}

var (
	sqliteTemplateOnce  sync.Once
	sqliteTemplateBytes []byte
	errSQLiteTemplate   error
)

// getSQLiteHarnessTemplate migrates one temporary SQLite wallet database once
// per process and reads its standalone file after Manager Stop closes its pool.
func getSQLiteHarnessTemplate() ([]byte, error) {
	sqliteTemplateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "bwtest-sqlite-template-")
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		defer func() { _ = os.RemoveAll(dir) }()

		dbPath := filepath.Join(dir, wallet.WalletDBName)
		ctx := context.Background()

		mgr, err := wallet.NewManager(ctx, wallet.ManagerConfig{
			Backend:     wallet.DBBackendSQLite,
			DataSource:  dbPath,
			ChainParams: *harnessNetParams,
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

		root, err := os.OpenRoot(dir)
		if err != nil {
			errSQLiteTemplate = err
			return
		}

		sqliteTemplateBytes, errSQLiteTemplate = root.ReadFile(
			wallet.WalletDBName,
		)
		errSQLiteTemplate = errors.Join(
			errSQLiteTemplate, root.Close(),
		)
	})

	return sqliteTemplateBytes, errSQLiteTemplate
}

// setUpWalletDB prepares an isolated wallet data source for the configured
// test backend.
func (h *HarnessTest) setUpWalletDB() {
	h.Helper()

	switch h.dbType {
	case dbNameKvdb:
		dbDir := h.TempDir()
		h.WalletDBSource = filepath.Join(dbDir, wallet.WalletDBName)

	case dbNameSQLite:
		templateBytes, err := getSQLiteHarnessTemplate()
		require.NoError(h, err, "failed to prepare sqlite template")

		dbDir := h.TempDir()
		h.WalletDBSource = filepath.Join(dbDir, wallet.WalletDBName)
		require.NoError(
			h, os.WriteFile(
				h.WalletDBSource, templateBytes,
				sqliteTemplateFileMode,
			),
			"failed to clone sqlite template",
		)

	case dbNamePostgres:
		require.NotNil(h, h.postgresServer, "postgres server not started")

		database, err := h.postgresServer.newDatabase(
			h.Context(), h.Name(),
		)
		require.NoError(h, err, "failed to create postgres test database")

		h.WalletDBSource = database.dsn
		h.Cleanup(func() {
			require.NoError(
				h, database.close(context.Background()),
				"failed to drop postgres test database",
			)
		})

	default:
		h.Fatalf("unsupported -db value %q", h.dbType)
	}
}
