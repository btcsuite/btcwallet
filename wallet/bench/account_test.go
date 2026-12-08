package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkGetAccount selects one native SQL backend on shared node data.
func BenchmarkGetAccount(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()
			selector := wallet.NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0086, "default",
			)

			return func() error {
				result, err := w.GetAccount(ctx, selector)

				// Retain the complete result so the
				// call includes its construction.
				runtime.KeepAlive(result)

				return err
			}
		},
	)
}

// BenchmarkGetAccountDifferent reads a different existing item on each call.
func BenchmarkGetAccountDifferent(b *testing.B) {
	runSQLPointReads(b, false, wallet.ErrAccountNotFound, prepareGetAccount)
}

// BenchmarkGetAccountNotFound reads a different missing item on each call.
func BenchmarkGetAccountNotFound(b *testing.B) {
	runSQLPointReads(b, true, wallet.ErrAccountNotFound, prepareGetAccount)
}

// prepareGetAccount resolves all lookup inputs before timing.
func prepareGetAccount(b *testing.B, w *wallet.Wallet,
	workload bwtest.NodeBenchmarkWorkload, count int,
	missing bool) func(int) error {

	b.Helper()

	scopes, names := bwtest.NodeBenchmarkAccountReadTargets(
		b, workload, count, missing,
	)

	// Pre-build selectors before timing so the benchmark measures completed
	// native lookups rather than selector construction.
	selectors := make([]wallet.AccountSelector, len(scopes))
	for i := range scopes {
		selectors[i] = wallet.NewAccountSelectorByName(
			scopes[i], names[i],
		)
	}

	ctx := b.Context()

	// Retain the native result so its construction is part of the read.
	return func(i int) error {
		result, err := w.GetAccount(ctx, selectors[i])
		runtime.KeepAlive(result)

		return err
	}
}

// BenchmarkListAccounts selects one native SQL backend on shared node
// data.
func BenchmarkListAccounts(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()

			return func() error {
				_, err := w.ListAccounts(ctx)

				return err
			}
		},
	)
}

// BenchmarkNewAccount measures NewAccount creation on one native SQL backend
// with untimed account-scope resets and input preparation between iterations.
func BenchmarkNewAccount(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			// Snapshot the BIP84 key scope high-water state so each untimed
			// reset deletes the added account and restores next_account_number.
			scopeBaseline := fixture.captureAccountScope(
				b, w.ID(), waddrmgr.KeyScopeBIP0084,
			)
			nextID := 0

			var params wallet.NewAccountParams

			// Format a distinct account name outside timing and roll back the
			// inserted BIP84 account row after each measured NewAccount call.
			return bwtest.WriteBenchmarkOps{
				Prepare: func() error {
					nextID++
					name := bwtest.
						NodeBenchmarkNewAccountName(
							nextID,
						)
					params = wallet.NewAccountParams{
						Scope: waddrmgr.KeyScopeBIP0084,
						Name:  name,
					}

					return nil
				},
				Write: func() error {
					info, err := w.NewAccount(ctx, params)
					runtime.KeepAlive(info)

					return err
				},
				Reset: func() error {
					return scopeBaseline.reset(ctx)
				},
			}
		},
	)
}

// BenchmarkImportAccount measures ImportAccount persistence on one native SQL
// backend with untimed XPub key derivation and scope resets between calls.
func BenchmarkImportAccount(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			// Regtest BIP84 imports with WitnessPubKey resolve to
			// KeyScopeBIP0084, so capture that scope baseline.
			scopeBaseline := fixture.captureAccountScope(
				b, w.ID(), waddrmgr.KeyScopeBIP0084,
			)
			nextID := 0

			var params wallet.ImportAccountParams

			// Derive a unique neutered XPub outside timing and delete the
			// imported account row during each untimed reset.
			return bwtest.WriteBenchmarkOps{
				Prepare: func() error {
					nextID++
					xpub, fp, addrType := bwtest.
						NodeBenchmarkImportAccountKey(
							b, nextID,
						)
					masterFP := wallet.MasterFingerprint(
						fp,
					)
					name := bwtest.
						NodeBenchmarkImportAccountName(
							nextID,
						)
					params = wallet.ImportAccountParams{
						Name:                 name,
						XPub:                 xpub,
						AddrType:             addrType,
						MasterKeyFingerprint: &masterFP,
					}

					return nil
				},
				Write: func() error {
					info, err := w.ImportAccount(
						ctx, params, false,
					)
					runtime.KeepAlive(info)

					return err
				},
				Reset: func() error {
					return scopeBaseline.reset(ctx)
				},
			}
		},
	)
}
