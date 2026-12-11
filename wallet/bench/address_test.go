package bench

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkGetAddressInfo selects one native SQL backend on shared
// node data.
func BenchmarkGetAddressInfo(b *testing.B) {
	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			query := wallet.GetAddressInfoQuery{
				Addr:        SQLBenchmarkTarget(b, w).Address,
				SkipBalance: true,
			}
			ctx := b.Context()

			return func() error {
				_, err := w.GetAddressInfo(ctx, query)

				return err
			}
		},
	)
}

// BenchmarkGetAddressInfoDifferent reads a different existing item
// on each call.
func BenchmarkGetAddressInfoDifferent(b *testing.B) {
	runSQLPointReads(b, false, wallet.ErrAddressNotFound, prepareGetAddressInfo)
}

// BenchmarkGetAddressInfoNotFound reads a different missing item on each call.
func BenchmarkGetAddressInfoNotFound(b *testing.B) {
	runSQLPointReads(b, true, wallet.ErrAddressNotFound, prepareGetAddressInfo)
}

// prepareGetAddressInfo resolves all lookup inputs before timing.
func prepareGetAddressInfo(b *testing.B, w *wallet.Wallet,
	_ bwtest.NodeBenchmarkWorkload, count int, missing bool) func(int) error {

	b.Helper()

	targets := benchmarkReadTargets(b, w, count, missing)
	ctx := b.Context()

	// Retain the native result so its construction is part of the read.
	return func(i int) error {
		addr := targets[i].Address
		result, err := w.GetAddressInfo(
			ctx, wallet.GetAddressInfoQuery{Addr: addr, SkipBalance: true},
		)
		runtime.KeepAlive(result)

		return err
	}
}

// BenchmarkListAddresses selects one native SQL backend on shared node
// data.
func BenchmarkListAddresses(b *testing.B) {
	runListAddressesBenchmark(b, true)
}

// BenchmarkListAddressesNoDetails benchmarks address-only SQL listings without
// metadata joins or balance calculations on shared node data.
func BenchmarkListAddressesNoDetails(b *testing.B) {
	runListAddressesBenchmark(b, false)
}

// runListAddressesBenchmark measures ListAddresses across the shared node
// cases with optional detail and balance loading.
func runListAddressesBenchmark(b *testing.B, includeDetails bool) {
	b.Helper()

	RunSQLBenchmark(
		b,
		func(b *testing.B, w *wallet.Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			// Resolve request inputs before timing;
			// repeat only the native API operation.
			ctx := b.Context()
			taprootType := waddrmgr.TaprootPubKey
			listQuery := wallet.AddressQuery{
				AccountName:    "default",
				AddrType:       &taprootType,
				IncludeDetails: includeDetails,
			}

			return func() error {
				result, err := w.ListAddresses(ctx, listQuery)

				// Retain the slice so address-only listings
				// still measure slice assembly.
				runtime.KeepAlive(result)

				return err
			}
		},
	)
}

// BenchmarkNewAddress measures NewAddress derivation on one native SQL backend
// with untimed derived-branch resets between iterations.
func BenchmarkNewAddress(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			// Seeded BIP84 external addresses are all backed by UTXOs, so each
			// timed NewAddress call takes the derived-address allocation path;
			// resetting the branch outside timing keeps every run identical.
			branch := fixture.captureDerivedBranch(
				b, w.ID(), waddrmgr.KeyScopeBIP0084,
				waddrmgr.DefaultAccountNum, false,
			)
			selector := wallet.NewAccountSelectorByName(
				waddrmgr.KeyScopeBIP0084,
				waddrmgr.DefaultAccountName,
			)

			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					info, err := w.NewAddress(
						ctx, selector, false,
					)
					runtime.KeepAlive(info)

					return err
				},
				Reset: func() error {
					return branch.reset(ctx)
				},
			}
		},
	)
}

// BenchmarkAllocateNextKey measures AllocateNextKey derivation on one native
// SQL backend with untimed derived-branch resets between iterations.
func BenchmarkAllocateNextKey(b *testing.B) {
	RunSQLWriteBenchmark(
		b,
		func(b *testing.B, fixture *sqlBenchmarkFixture,
			w *wallet.Wallet, _ *bwtest.NodeBenchmarkChain,
			_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

			b.Helper()

			ctx := b.Context()
			scope := bwtest.NodeBenchmarkChannelScope()
			// Snapshot the external branch of channel key family 0 so each
			// untimed reset deletes the newly allocated channel key row.
			branch := fixture.captureDerivedBranch(
				b, w.ID(), scope, 0, false,
			)
			selector := wallet.NewAccountSelectorByNumber(scope, 0)

			return bwtest.WriteBenchmarkOps{
				Write: func() error {
					key, err := w.AllocateNextKey(
						ctx, selector, false,
					)
					runtime.KeepAlive(key)

					return err
				},
				Reset: func() error {
					return branch.reset(ctx)
				},
			}
		},
	)
}
