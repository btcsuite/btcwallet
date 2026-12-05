package bench

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// setupSQLBenchmarkWallet restores private storage before Wallet startup and
// unlock. A missing snapshot uses the common node seed; every run follows the
// same restore/reopen path outside measurement.
func setupSQLBenchmarkWallet(tb testing.TB,
	workload bwtest.NodeBenchmarkWorkload) *wallet.Wallet {

	tb.Helper()

	fixtureDir := os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR")
	if fixtureDir == "" {
		fixtureDir = tb.TempDir()
	}

	native := newSQLBenchmarkFixture(tb)
	config := native.config
	fixture := filepath.Join(
		fixtureDir, string(config.Backend), workload.ID+".db",
	)

	// Build and check a missing fixture before restoring the private database
	// used for measurement.
	_, err := os.Stat(filepath.Clean(fixture))
	if errors.Is(err, os.ErrNotExist) {
		preparationStarted := time.Now()
		tables := generateBenchmarkFixtureTables(tb, workload)

		// Close the native Store and Manager before taking the snapshot.
		func() {
			store, closeStore := native.openStore(tb)
			defer func() { require.NoError(tb, closeStore()) }()

			native.loadBenchmarkFixtureRows(tb, tables)
			manager, wallets := startSQLBenchmarkManager(tb, config)
			bwtest.AssertNodeBenchmarkWallet(
				tb, store, wallets[0].ID(), workload,
			)
			require.NoError(tb, manager.Stop())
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
	_, wallets := startSQLBenchmarkManager(tb, config)

	w := wallets[0]
	require.NoError(tb, w.Unlock(tb.Context(), wallet.UnlockRequest{
		Passphrase: []byte("private"),
		Timeout:    -1,
	}))

	return w
}

// startSQLBenchmarkManager registers shutdown before startup can fail. Stop
// joins workers before the earlier chain mock and container cleanup run.
func startSQLBenchmarkManager(tb testing.TB,
	config wallet.ManagerConfig) (*wallet.Manager, []*wallet.Wallet) {

	tb.Helper()

	manager, err := wallet.NewManager(tb.Context(), config)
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
	wallets, err := manager.Start(tb.Context())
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
