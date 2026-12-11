package bench

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// prepareSQLSyncBenchmarkWallet saves native metadata at the common real base.
// Publish the closed target first so a cache hit needs no graph replay.
func prepareSQLSyncBenchmarkWallet(tb testing.TB,
	scenario bwtest.SyncBenchmarkCase) (*sqlBenchmarkFixture, string, string) {

	tb.Helper()

	ctx, cancel := context.WithTimeout(tb.Context(), 20*time.Minute)
	defer cancel()

	workload := scenario.Workload
	target := bwtest.PrepareSyncBenchmarkTarget(ctx, tb, scenario)
	native := newSQLBenchmarkFixture(tb)
	config := native.config
	config.SyncMethod = wallet.SyncMethodFullBlocks
	config.WalletSyncRetryInterval = 10 * time.Millisecond
	native.config = config
	fixture := filepath.Join(
		os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR"),
		string(config.Backend), scenario.ID+".db",
	)

	_, err := os.Stat(fixture)
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(tb, err)
		return native, fixture, target
	}

	// Load metadata at genesis. The real source supplies every later block.
	started := time.Now()
	base := bwtest.PrepareSyncBenchmarkBase(ctx, tb)
	tables := generateBenchmarkFixtureTables(
		tb, workload, "start-to-synced-benchmark", false,
	)
	// Close the schema Store before loading the fixture outside the Store.
	_, closeStore := native.openStore(tb)
	require.NoError(tb, closeStore())
	native.loadBenchmarkFixtureRows(tb, tables)

	_, node, _, stopNode := bwtest.RestoreSyncBenchmarkNode(ctx, tb, base)
	source, stopSource := bwtest.NewSyncBenchmarkClient(ctx, tb, node)
	config.ChainSource = source
	manager, wallets := startSQLBenchmarkManager(ctx, tb, config)
	w := wallets[0]

	// Observe the base through the public contract before draining every SQL
	// connection.
	hash, height, err := source.GetBestBlock()
	require.NoError(tb, err)

	for {
		info, err := w.SyncInfo(ctx)
		require.NoError(tb, err)

		if info.Synced && info.SyncedTo.Height == height &&
			info.SyncedTo.Hash.IsEqual(hash) {

			break
		}

		require.NoError(tb, ctx.Err())
		runtime.Gosched()
	}

	require.NoError(tb, manager.Stop())
	stopSource()

	// Confirm the committed inventory before publishing a reusable baseline.
	// This wallet must carry only keys and accounts at the shared base tip.
	baseline := workload
	baseline.NumTransactions = 0
	baseline.NumUTXOs = 0
	func() {
		store, closeStore := native.openStore(tb)
		defer func() { require.NoError(tb, closeStore()) }()

		bwtest.AssertNodeBenchmarkWallet(tb, store, w.ID(), baseline)
	}()

	stopNode()
	saveSQLBenchmarkFixture(tb, native, fixture)
	tb.Logf("fixture preparation: %s; base=%d:%s",
		time.Since(started), height, hash)

	return native, fixture, target
}

// setupSQLBenchmarkWallet restores private storage before Wallet startup and
// unlock. A missing snapshot uses the common node seed; every run follows the
// same restore/reopen path outside measurement.
func setupSQLBenchmarkWallet(tb testing.TB,
	workload bwtest.NodeBenchmarkWorkload) *wallet.Wallet {

	tb.Helper()

	_, w := setupSQLBenchmarkWalletWithChain(tb, workload, nil)

	return w
}

// setupSQLBenchmarkWalletWithChain restores private storage and attaches
// chainSource after restoration when provided so cache-miss seed validation
// never consumes live readiness signals from chainSource.
func setupSQLBenchmarkWalletWithChain(tb testing.TB,
	workload bwtest.NodeBenchmarkWorkload,
	chainSource chain.Interface) (*sqlBenchmarkFixture, *wallet.Wallet) {

	tb.Helper()

	fixtureDir := os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR")
	if fixtureDir == "" {
		fixtureDir = tb.TempDir()
	}

	native := newSQLBenchmarkFixture(tb)
	config := native.config
	// Reads reopen a prepared database without a live chain daemon.
	config.ChainSource = bwmock.NewGenesisChain(tb, false)
	fixture := filepath.Join(
		fixtureDir, string(config.Backend), workload.ID+".db",
	)

	// Build and check a missing fixture before restoring the private database
	// used for measurement.
	_, err := os.Stat(filepath.Clean(fixture))
	if errors.Is(err, os.ErrNotExist) {
		preparationStarted := time.Now()
		tables := generateBenchmarkFixtureTables(
			tb, workload, "list-unspent-benchmark", true,
		)

		// Release the schema owner before the raw load. The Manager and
		// census Store each hydrate from the completed fixture in turn.
		_, closeStore := native.openStore(tb)
		require.NoError(tb, closeStore())

		native.loadBenchmarkFixtureRows(tb, tables)
		manager, wallets := startSQLBenchmarkManager(tb.Context(), tb, config)
		walletID := wallets[0].ID()

		require.NoError(tb, manager.Stop())

		func() {
			store, closeStore := native.openStore(tb)
			defer func() { require.NoError(tb, closeStore()) }()

			bwtest.AssertNodeBenchmarkWallet(
				tb, store, walletID, workload,
			)
		}()

		saveSQLBenchmarkFixture(tb, native, fixture)
		tb.Logf("fixture preparation: %s", time.Since(preparationStarted))
	} else {
		require.NoError(tb, err)
	}

	// Even the first run restores private storage to avoid seeding caches in
	// the measured Wallet. PostgreSQL uses its fresh container; SQLite opens
	// a temporary copy. Log restoration separately from untimed provisioning
	// and runtime startup so the receipt distinguishes their costs.
	restoreStarted := time.Now()

	native.restore(tb, fixture)
	tb.Logf("fixture restoration: %s", time.Since(restoreStarted))

	// Bind the measured write chain source only after fixture restoration so
	// cache-miss seed startup cannot consume its live readiness signal.
	if chainSource != nil {
		config.ChainSource = chainSource
	}

	_, wallets := startSQLBenchmarkManager(tb.Context(), tb, config)

	w := wallets[0]
	require.NoError(tb, w.Unlock(tb.Context(), wallet.UnlockRequest{
		Passphrase: []byte("private"),
		Timeout:    -1,
	}))

	return native, w
}

// startSQLBenchmarkManager registers shutdown before startup can fail. Stop
// joins workers before the chain source and storage are released.
func startSQLBenchmarkManager(ctx context.Context, tb testing.TB,
	config wallet.ManagerConfig) (*wallet.Manager, []*wallet.Wallet) {

	tb.Helper()

	manager, err := wallet.NewManager(ctx, config)
	require.NoError(tb, err)
	tb.Cleanup(func() {
		// Seed preparation closes this Manager before saving its snapshot.
		// Its later cleanup may observe that completed, successful shutdown.
		err := manager.Stop()
		if errors.Is(err, wallet.ErrManagerStopped) {
			return
		}

		require.NoError(tb, err)
	})

	wallets, err := manager.Start(ctx)
	require.NoError(tb, err)

	return manager, wallets
}

// saveSQLBenchmarkFixture publishes complete snapshots for serial reuse. The
// caller closes all SQL pools first: SQLite's final close checkpoints WAL, and
// PostgreSQL's archive captures the database without active Wallet workers.
func saveSQLBenchmarkFixture(tb testing.TB,
	native *sqlBenchmarkFixture, fixture string) {

	tb.Helper()

	source := native.snapshot(tb)

	defer func() { require.NoError(tb, source.Close()) }()

	// Publish only a fully written, closed sibling. Cleanup removes partial
	// writes without touching the previous fixture.
	require.NoError(tb, os.MkdirAll(filepath.Dir(fixture), 0o700))

	pending := fixture + ".partial"
	defer func() { _ = os.Remove(pending) }()

	func() {
		file, err := os.OpenFile(
			filepath.Clean(pending), os.O_WRONLY|os.O_CREATE|os.O_TRUNC,
			0o600,
		)

		require.NoError(tb, err)
		defer func() { require.NoError(tb, file.Close()) }()

		_, err = io.Copy(file, source)
		require.NoError(tb, err)
	}()
	require.NoError(tb, os.Rename(pending, fixture))
}

// sqlDerivedBranchBaseline and sqlAccountScopeBaseline live in the backend
// fixture files so each SQL driver owns its single reset connection directly.

// RunSQLBenchmark restores each shared case using the build-selected backend:
// SQLite by default, or PostgreSQL with test_db_postgres. Callers prepare the
// request outside measurement and return only the native read operation.
// SQL lifecycle and saved node data stay independent of the kvdb suite.
func RunSQLBenchmark(b *testing.B,
	prepare func(*testing.B, *wallet.Wallet,
		bwtest.NodeBenchmarkWorkload) func() error) {

	b.Helper()

	for _, workload := range bwtest.NodeBenchmarkCases() {
		b.Run(workload.ID, func(b *testing.B) {
			w := setupSQLBenchmarkWallet(b, workload)
			read := prepare(b, w, workload)

			bwtest.BenchmarkRead(b, read)
		})
	}
}

// RunSQLWriteBenchmark restores each shared case with a live-synced benchmark
// chain source, waits until startup rebroadcast reaches live event wait, and
// executes the caller's write workload through BenchmarkWrite.
func RunSQLWriteBenchmark(b *testing.B,
	prepare func(*testing.B, *sqlBenchmarkFixture, *wallet.Wallet,
		*bwtest.NodeBenchmarkChain,
		bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps) {

	b.Helper()

	for _, workload := range bwtest.NodeBenchmarkCases() {
		b.Run(workload.ID, func(b *testing.B) {
			chainSource := bwtest.NewNodeBenchmarkChain(workload)
			fixture, w := setupSQLBenchmarkWalletWithChain(
				b, workload, chainSource,
			)

			// Wait for the syncer's first live block-event poll so
			// startup rollback checks and rebroadcast finish
			// before workload preparation touches mempool or DB.
			waitTimeout := bwtest.NodeBenchmarkLiveWaitTimeout

			waitCtx, cancel := context.WithTimeout(
				b.Context(), waitTimeout,
			)
			defer cancel()

			require.NoError(b, chainSource.WaitLive(waitCtx))
			ops := prepare(b, fixture, w, chainSource, workload)
			bwtest.BenchmarkWrite(b, ops)
		})
	}
}

// runSQLPointReads prepares distinct keys for the first untimed call and
// every measured call. Each native callback keeps its result type.
func runSQLPointReads(b *testing.B, missing bool, notFound error,
	prepare func(*testing.B, *wallet.Wallet,
		bwtest.NodeBenchmarkWorkload, int, bool) func(int) error) {

	b.Helper()

	RunSQLBenchmark(b, func(b *testing.B, w *wallet.Wallet,
		workload bwtest.NodeBenchmarkWorkload) func() error {

		b.Helper()

		lookup := prepare(b, w, workload,
			bwtest.BenchmarkReadCount(b)+1, missing)
		index := 0

		// Consume one prepared key per call. Only the native not-found
		// error counts as a completed miss.
		return func() error {
			key := index
			index++

			err := lookup(key)
			if !missing {
				return err
			}

			if errors.Is(err, notFound) {
				return nil
			}

			return errors.Join(
				errors.New("expected not-found response"), err,
			)
		}
	})
}

// benchmarkReadTargets selects the prepared UTXO keys for the three
// SQL point reads that use a cooperative return or its missing counterpart.
func benchmarkReadTargets(b *testing.B, w *wallet.Wallet, count int,
	missing bool) []*wallet.Utxo {

	b.Helper()

	if missing {
		return benchmarkMissingReadTargets(b, count)
	}

	return benchmarkPointReadTargets(b, w, count)
}

// SQLBenchmarkTarget returns the first cooperative output for a repeated
// read so it uses the same selection as different-item reads.
func SQLBenchmarkTarget(tb testing.TB, w *wallet.Wallet) *wallet.Utxo {
	tb.Helper()

	return benchmarkPointReadTargets(tb, w, 1)[0]
}

// benchmarkPointReadTargets prepares one or more cooperative returns.
// Shared selection keeps their order equal across the native backends.
func benchmarkPointReadTargets(tb testing.TB, w *wallet.Wallet,
	count int) []*wallet.Utxo {

	tb.Helper()

	utxos, err := w.ListUnspent(tb.Context(), wallet.UtxoQuery{
		MaxConfs: math.MaxInt32,
	})
	require.NoError(tb, err)

	// Use native fields with the shared ordering rule before timing.
	return bwtest.SelectNodeBenchmarkTargets(
		tb, utxos, count,
		func(utxo *wallet.Utxo) (btcutil.Amount, string, uint32) {
			return utxo.Amount, utxo.OutPoint.Hash.String(),
				utxo.OutPoint.Index
		},
	)
}

// benchmarkMissingReadTargets prepares valid identifiers from a domain outside
// the saved Wallet model. All suites use this sequence without inserting rows.
func benchmarkMissingReadTargets(tb testing.TB, count int) []*wallet.Utxo {
	tb.Helper()

	// The shared generator owns keys and order; this adapter retains the
	// native request shape used by the three point APIs in this suite.
	return bwtest.NodeBenchmarkMissingReadTargets(
		tb, count,
		func(point wire.OutPoint, addr address.Address) *wallet.Utxo {
			return &wallet.Utxo{
				OutPoint: point,
				Address:  addr,
			}
		},
	)
}
