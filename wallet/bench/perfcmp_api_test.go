package bench

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/require"
)

// The operation set mirrors the calls lnd 0.22 makes into btcwallet v0.19 for
// the lnd WalletController methods measured against v0.18.1. The v0.18.1
// counterpart lives on the perf-compare-v0181 branch and uses the same
// request values and target selection rules.
const (
	// perfFeeSatPerKVB is 2,500 sat/kw, the fee rate of the reference node.
	perfFeeSatPerKVB = 10_000

	// perfSendValue is the single output paid by the authored transaction.
	perfSendValue = 50_000

	// perfPrivPass is the private passphrase of every read fixture.
	perfPrivPass = "private"
)

// perfSendScript is a foreign P2WPKH output script.
var perfSendScript = append(
	[]byte{0x00, 0x14}, make([]byte, 20)...,
)

// perfAPICases are the read fixture sizes measured at the lnd API level.
var perfAPICases = []string{"small-node", "medium-node", "large-node"}

// perfUseKVDB selects the kvdb read fixture instead of the SQL backend this
// package was built for.
func perfUseKVDB() bool {
	return os.Getenv("PERFCMP_KVDB") != ""
}

// perfKVDBTip reads the saved sync tip of a closed kvdb fixture through the
// address manager.
func perfKVDBTip(tb testing.TB, path string) (db.Block, []chainhash.Hash) {
	tb.Helper()

	dbConn, err := walletdb.Open("bdb", path, true, time.Minute, false)
	require.NoError(tb, err)

	defer func() { require.NoError(tb, dbConn.Close()) }()

	var (
		stamp  waddrmgr.BlockStamp
		recent []chainhash.Hash
	)

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket([]byte("waddrmgr"))

		mgr, err := waddrmgr.Open(
			ns, []byte(wallet.InsecurePubPassphrase), //nolint:staticcheck
			&chaincfg.RegressionNetParams,
		)
		if err != nil {
			return err
		}
		defer mgr.Close()

		stamp = mgr.SyncedTo()

		start := stamp.Height - bwtest.PerfRecentWindow + 1
		for height := start; height <= stamp.Height; height++ {
			hash, err := mgr.BlockHash(ns, height)
			if err != nil {
				return err
			}

			recent = append(recent, *hash)
		}

		return nil
	})
	require.NoError(tb, err)

	return db.Block{
		Hash:      stamp.Hash,
		Height:    uint32(stamp.Height),
		Timestamp: stamp.Timestamp,
	}, recent
}

// perfPrepareConfig restores a private copy of the selected fixture and
// returns the Manager configuration that opens it at its saved tip.
func perfPrepareConfig(tb testing.TB, id string) wallet.ManagerConfig {
	tb.Helper()

	fixtureDir := os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR")
	require.NotEmpty(tb, fixtureDir)

	if perfUseKVDB() {
		data, err := os.ReadFile(filepath.Join(
			fixtureDir, "kvdb", id+".db",
		))
		require.NoError(tb, err)

		path := filepath.Join(tb.TempDir(), "wallet.db")
		require.NoError(tb, os.WriteFile(path, data, 0o600))
		tip, recent := perfKVDBTip(tb, path)

		return wallet.ManagerConfig{
			Backend:     wallet.DBBackendKVDB, //nolint:staticcheck
			DataSource:  path,
			ChainParams: chaincfg.RegressionNetParams,
			ChainSource: bwtest.PerfTipChain(
				tb, tip, recent,
			),
			KVDBPubPassphrase: []byte(
				wallet.InsecurePubPassphrase, //nolint:staticcheck
			),
		}
	}

	native := newSQLBenchmarkFixture(tb)
	fixture := filepath.Join(
		fixtureDir, string(native.config.Backend), id+".db",
	)
	native.restore(tb, fixture)

	store, closeStore := native.openStore(tb)
	tip, recent := bwtest.PerfWalletTip(tb, store)
	require.NoError(tb, closeStore())

	config := native.config
	config.ChainSource = bwtest.PerfTipChain(tb, tip, recent)

	return config
}

// perfOpenWallet starts a Manager over a private fixture copy and unlocks its
// Wallet, which is synced at the fixture tip.
func perfOpenWallet(tb testing.TB, id string) *wallet.Wallet {
	tb.Helper()

	config := perfPrepareConfig(tb, id)
	_, wallets := startSQLBenchmarkManager(tb.Context(), tb, config)
	w := wallets[0]

	require.NoError(tb, w.Unlock(tb.Context(), wallet.UnlockRequest{
		Passphrase: []byte(perfPrivPass),
		Timeout:    -1,
	}))

	// Authoring requires the synced state, which the syncer reaches after
	// startup against the tip backend.
	ctx, cancel := context.WithTimeout(tb.Context(), time.Minute)
	defer cancel()

	require.NoError(tb, w.WaitForSync(ctx))

	return w
}

// perfEligible lists the default account's confirmed coins the way lnd 0.22
// does before authoring.
func perfEligible(ctx context.Context, w *wallet.Wallet) ([]wire.OutPoint,
	error) {

	utxos, err := w.ListUnspent(ctx, wallet.UtxoQuery{
		Account:  "default",
		MinConfs: 1,
		MaxConfs: math.MaxInt32,
	})
	if err != nil {
		return nil, err
	}

	eligible := make([]wire.OutPoint, 0, len(utxos))
	for _, u := range utxos {
		eligible = append(eligible, u.OutPoint)
	}

	return eligible, nil
}

// perfTargets returns the lowest confirmed txid and the lowest confirmed
// outpoint by string order, the shared target rule of both versions.
func perfTargets(tb testing.TB, w *wallet.Wallet) (chainhash.Hash,
	wire.OutPoint) {

	tb.Helper()

	txns, err := w.ListTxns(tb.Context(), wallet.TxQuery{
		StartHeight: 0, EndHeight: -1,
	})
	require.NoError(tb, err)

	var hashes []string
	for _, tx := range txns {
		if tx.Block != nil {
			hashes = append(hashes, tx.Hash.String())
		}
	}

	sort.Strings(hashes)
	require.NotEmpty(tb, hashes)

	hash, err := chainhash.NewHashFromStr(hashes[0])
	require.NoError(tb, err)

	utxos, err := w.ListUnspent(tb.Context(), wallet.UtxoQuery{
		MinConfs: 1, MaxConfs: math.MaxInt32,
	})
	require.NoError(tb, err)
	sort.Slice(utxos, func(i, j int) bool {
		a, b := utxos[i].OutPoint, utxos[j].OutPoint
		if a.Hash.String() != b.Hash.String() {
			return a.Hash.String() < b.Hash.String()
		}

		return a.Index < b.Index
	})
	require.NotEmpty(tb, utxos)

	return *hash, utxos[0].OutPoint
}

// perfOp is one measured lnd-level operation.
type perfOp struct {
	name    string
	prepare func(b *testing.B, w *wallet.Wallet) func() error
}

// perfOps returns the operations in a fixed order.
func perfOps() []perfOp {
	feeRate := btcunit.NewSatPerKVByte(btcutil.Amount(perfFeeSatPerKVB))
	send := wire.TxOut{Value: perfSendValue, PkScript: perfSendScript}

	return []perfOp{{
		name: "ListUnspent",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()

			return func() error {
				_, err := w.ListUnspent(ctx, wallet.UtxoQuery{
					MinConfs: 0, MaxConfs: math.MaxInt32,
				})

				return err
			}
		},
	}, {
		// lnd 0.22 CreateSimpleTx(dryRun): ListUnspent, then
		// CreateTransaction over the eligible coins.
		name: "CreateTxDryRun",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()

			return func() error {
				eligible, err := perfEligible(ctx, w)
				if err != nil {
					return err
				}

				_, err = w.CreateTransaction(ctx, &wallet.TxIntent{
					Outputs: []wire.TxOut{send},
					Inputs: &wallet.InputsPolicy{
						Strategy: wallet.CoinSelectionLargest,
						MinConfs: 1,
						Source: &wallet.CoinSourceUTXOs{
							UTXOs: eligible,
						},
					},
					ChangeSource: &wallet.ScopedAccount{
						KeyScope:    waddrmgr.KeyScopeBIP0086,
						AccountName: "default",
					},
					FeeRate: feeRate,
					DryRun:  true,
				})

				return err
			}
		},
	}, {
		// lnd 0.22 FundPsbt: ListUnspent, then FundPsbt with NoLease.
		name: "FundPsbt",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()

			return func() error {
				out := send
				packet, err := psbt.New(
					nil, []*wire.TxOut{&out}, 2, 0, nil,
				)
				if err != nil {
					return err
				}

				eligible, err := perfEligible(ctx, w)
				if err != nil {
					return err
				}

				_, err = w.FundPsbt(ctx, &wallet.FundIntent{
					Packet:  packet,
					FeeRate: feeRate,
					ChangeSource: &wallet.ScopedAccount{
						KeyScope:    waddrmgr.KeyScopeBIP0084,
						AccountName: "default",
					},
					NoLease: true,
					Policy: &wallet.InputsPolicy{
						Strategy: wallet.CoinSelectionLargest,
						MinConfs: 1,
						Source: &wallet.CoinSourceUTXOs{
							UTXOs: eligible,
						},
					},
				})

				return err
			}
		},
	}, {
		name: "NewAddress",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()
			selector := wallet.NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0086, "default",
			)

			return func() error {
				_, err := w.NewBulkAddresses(ctx, selector, false, 1)

				return err
			}
		},
	}, {
		name: "GetTx",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()
			hash, _ := perfTargets(b, w)

			return func() error {
				_, err := w.GetTx(ctx, hash)

				return err
			}
		},
	}, {
		name: "ListTxns",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()

			return func() error {
				_, err := w.ListTxns(ctx, wallet.TxQuery{
					StartHeight: 0, EndHeight: -1,
				})

				return err
			}
		},
	}, {
		name: "LeaseRelease",
		prepare: func(b *testing.B, w *wallet.Wallet) func() error {
			b.Helper()

			ctx := b.Context()
			_, op := perfTargets(b, w)
			id := wtxmgr.LockID{1}

			return func() error {
				_, err := w.LeaseOutput(ctx, id, op, time.Hour)
				if err != nil {
					return err
				}

				return w.ReleaseOutput(ctx, id, op)
			}
		},
	}}
}

// BenchmarkPerfAPI measures lnd-level operations on the shared read
// fixtures. Each operation gets its own private fixture copy.
func BenchmarkPerfAPI(b *testing.B) {
	for _, id := range perfAPICases {
		for _, op := range perfOps() {
			b.Run(id+"/"+op.name, func(b *testing.B) {
				w := perfOpenWallet(b, id)
				bwtest.BenchmarkRead(b, op.prepare(b, w))
			})
		}

		// Open covers storage open, Wallet load and Manager shutdown,
		// excluding unlock, which LockUnlock measures.
		b.Run(id+"/Open", func(b *testing.B) {
			config := perfPrepareConfig(b, id)
			ctx := b.Context()

			bwtest.BenchmarkRead(b, func() error {
				manager, err := wallet.NewManager(ctx, config)
				if err != nil {
					return err
				}

				_, err = manager.Start(ctx)

				return errors.Join(err, manager.Stop())
			})
		})
	}
}

// BenchmarkPerfUnlock measures Lock then Unlock on a freshly created Wallet
// that uses the production key-derivation parameters. The read fixtures can
// not serve here: the kvdb ones were created with the fast test parameters.
func BenchmarkPerfUnlock(b *testing.B) {
	ctx := b.Context()

	var config wallet.ManagerConfig
	if perfUseKVDB() {
		config = wallet.ManagerConfig{
			Backend: wallet.DBBackendKVDB, //nolint:staticcheck
			DataSource: filepath.Join(
				b.TempDir(), "wallet.db",
			),
			ChainParams: chaincfg.RegressionNetParams,
			KVDBPubPassphrase: []byte(
				wallet.InsecurePubPassphrase, //nolint:staticcheck
			),
		}
	} else {
		config = newSQLBenchmarkFixture(b).config
	}

	config.ChainSource = bwmock.NewGenesisChain(b, false)

	manager, _ := startSQLBenchmarkManager(ctx, b, config)

	seed := make([]byte, 32)
	seed[0] = 1
	w, err := manager.Create(wallet.CreateWalletParams{
		Name:     "unlock-benchmark",
		Mode:     wallet.ModeImportSeed,
		Seed:     seed,
		Birthday: time.Unix(1_700_000_000, 0),
		PubPassphrase: []byte(
			wallet.InsecurePubPassphrase, //nolint:staticcheck
		),
		PrivatePassphrase: []byte(perfPrivPass),
	})
	require.NoError(b, err)

	bwtest.BenchmarkRead(b, func() error {
		err := w.Unlock(ctx, wallet.UnlockRequest{
			Passphrase: []byte(perfPrivPass),
			Timeout:    -1,
		})
		if err != nil {
			return err
		}

		return w.Lock(ctx)
	})
}
