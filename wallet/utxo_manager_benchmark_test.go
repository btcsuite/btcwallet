package wallet

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/require"
)

// legacyBenchmarkChain supplies the prepared tip without recording each read.
// Unused chain methods retain the shared mock's unexpected-call checks.
type legacyBenchmarkChain struct {
	*bwmock.Chain

	tip waddrmgr.BlockStamp
}

// Keep the benchmark dependency aligned with the Wallet's existing contract.
var _ chain.Interface = (*legacyBenchmarkChain)(nil)

// GetBestBlock excludes RPC transport and mock bookkeeping from Wallet work.
func (c *legacyBenchmarkChain) GetBestBlock() (*chainhash.Hash, int32, error) {
	return &c.tip.Hash, c.tip.Height, nil
}

// attachLegacyBenchmarkChain lets successful legacy lookups use the saved
// block tip. Detach the worker-free client before Loader stops the wallet.
func attachLegacyBenchmarkChain(b *testing.B, w *Wallet) {
	b.Helper()

	client := &legacyBenchmarkChain{
		Chain: &bwmock.Chain{},
		tip:   w.addrStore.SyncedTo(),
	}
	attachLegacyBenchmarkChainClient(b, w, client)
}

// BenchmarkGetUtxoAPI benchmarks GetUtxo API and its deprecated variant
// FetchOutpointInfo using same key scope and identical test data across
// multiple dataset sizes. Test names start with dataset size to group API
// comparisons for benchstat analysis.
func BenchmarkGetUtxoAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 14
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := getUtxoDeprecated(
					bw.Wallet, testOutpoint,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.GetUtxo(
					b.Context(), testOutpoint,
				)
				require.NoError(b, err)
			}
		})
	}

	// Use shared node data alongside the original growth matrix.
	// Retain the legacy caller workflow and its confirmation semantics.
	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b,
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve the shared point and fixed tip before timing.
				// The original wrapper needs DB and chain dependencies.
				point := KVDBBenchmarkTarget(b, w, true).OutPoint
				attachLegacyBenchmarkChain(b, w)

				// Include all existing ownership and lock lookups.
				return func() error {
					result, err := getUtxoDeprecated(w, point)

					// Retain the result without inspecting its contents.
					runtime.KeepAlive(result)

					return err
				}
			},
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing;
				// repeat only the native API operation.
				point := KVDBBenchmarkTarget(b, w, false).OutPoint
				ctx := b.Context()

				return func() error {
					_, err := w.GetUtxo(ctx, point)

					return err
				}
			},
		)
	})
}

// BenchmarkListUnspentAPI benchmarks ListUnspent API and its deprecated
// variant ListUnspentDeprecated using same key scope and identical test data
// across multiple dataset sizes. Test names start with dataset size to group
// API comparisons for benchstat analysis.
func BenchmarkListUnspentAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 14
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		minConfs = 0

		maxConfs = math.MaxInt32
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, _ := generateAccountName(accountGrowth[i], scopes)

		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.ListUnspentDeprecated(
					int32(minConfs), int32(maxConfs),
					accountName,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.ListUnspent(
					b.Context(), UtxoQuery{
						Account:  accountName,
						MinConfs: int32(minConfs),
						MaxConfs: int32(maxConfs),
					},
				)
				require.NoError(b, err)
			}
		})
	}

	// Use shared node data alongside the original growth matrix.
	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b,
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing;
				// repeat only the native API operation.
				return func() error {
					_, err := w.ListUnspentDeprecated(
						workload.MinConfs, workload.MaxConfs, workload.Account,
					)

					return err
				}
			},
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing;
				// repeat only the native API operation.
				query := UtxoQuery{
					Account: workload.Account, MinConfs: workload.MinConfs,
					MaxConfs: workload.MaxConfs,
				}
				ctx := b.Context()

				return func() error {
					_, err := w.ListUnspent(ctx, query)

					return err
				}
			},
		)
	})
}

// BenchmarkLeaseOutputAPI benchmarks LeaseOutput API and its deprecated
// variant LeaseOutputDeprecated. Although LeaseOutput is an O(1) operation,
// testing across different dataset sizes helps identify any database bucket
// depth effects or positional bias as the UTXO set grows.
func BenchmarkLeaseOutputAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 14
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		lockID = wtxmgr.LockID{0x01, 0x02, 0x03, 0x04}

		duration = time.Hour
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.LeaseOutputDeprecated(
					lockID, testOutpoint, duration,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.LeaseOutput(
					b.Context(), lockID, testOutpoint,
					duration,
				)
				require.NoError(b, err)
			}
		})
	}

	// Measure shared node-scale output lease acquisition on legacy and
	// maintained KVDB stores while releasing each lease outside timing.
	b.Run("matched", func(b *testing.B) {
		lockID := bwtest.NodeBenchmarkLeaseLockID
		leaseDuration := bwtest.NodeBenchmarkLeaseDuration

		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				point := KVDBBenchmarkTarget(b, w, true).OutPoint

				// Release the lease outside timing so every
				// LeaseOutputDeprecated call acquires anew.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						exp, err := w.LeaseOutputDeprecated(
							lockID, point,
							leaseDuration,
						)
						runtime.KeepAlive(exp)

						return err
					},
					Reset: func() error {
						return w.ReleaseOutputDeprecated(
							lockID, point,
						)
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				point := KVDBBenchmarkTarget(b, w, false).OutPoint

				// Release the lease outside timing so each
				// maintained LeaseOutput inserts cleanly.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						exp, err := w.LeaseOutput(
							ctx, lockID, point,
							leaseDuration,
						)
						runtime.KeepAlive(exp)

						return err
					},
					Reset: func() error {
						return w.ReleaseOutput(
							ctx, lockID, point,
						)
					},
				}
			},
		)
	})
}

// BenchmarkReleaseOutputAPI benchmarks ReleaseOutput API and its deprecated
// variant ReleaseOutputDeprecated. Although ReleaseOutput is an O(1) operation,
// testing across different dataset sizes helps identify any database bucket
// depth effects or positional bias as the UTXO set grows. Outputs must be
// leased before they can be released.
func BenchmarkReleaseOutputAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 14
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		lockID = wtxmgr.LockID{0x01, 0x02, 0x03, 0x04}

		duration = time.Hour
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.LeaseOutputDeprecated(
					lockID, testOutpoint, duration,
				)
				require.NoError(b, err)

				err = bw.ReleaseOutputDeprecated(
					lockID, testOutpoint,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			outpoints := txsToOutpoints(bw.confirmedTxs)
			testOutpoint := getTestUtxoOutpoint(outpoints)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.LeaseOutput(
					b.Context(), lockID, testOutpoint,
					duration,
				)
				require.NoError(b, err)

				err = bw.ReleaseOutput(
					b.Context(), lockID, testOutpoint,
				)
				require.NoError(b, err)
			}
		})
	}

	// Measure shared node-scale output lease release on legacy and
	// maintained KVDB stores while leasing the output outside timing.
	b.Run("matched", func(b *testing.B) {
		lockID := bwtest.NodeBenchmarkLeaseLockID
		leaseDuration := bwtest.NodeBenchmarkLeaseDuration

		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				point := KVDBBenchmarkTarget(b, w, true).OutPoint

				// Acquire the lease outside timing so only
				// ReleaseOutputDeprecated is measured.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						exp, err := w.LeaseOutputDeprecated(
							lockID, point,
							leaseDuration,
						)
						runtime.KeepAlive(exp)

						return err
					},
					Write: func() error {
						return w.ReleaseOutputDeprecated(
							lockID, point,
						)
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				point := KVDBBenchmarkTarget(b, w, false).OutPoint

				// Acquire the lease outside timing so only
				// maintained ReleaseOutput is measured.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						exp, err := w.LeaseOutput(
							ctx, lockID, point,
							leaseDuration,
						)
						runtime.KeepAlive(exp)

						return err
					},
					Write: func() error {
						return w.ReleaseOutput(
							ctx, lockID, point,
						)
					},
				}
			},
		)
	})
}

// BenchmarkListLeasedOutputsAPI benchmarks ListLeasedOutputs API and its
// deprecated variant ListLeasedOutputsDeprecated. The deprecated API performs
// N+1 transaction lookups to enrich each leased output with value and pkScript,
// while the new API returns minimal lock metadata in a single scan. Performance
// difference scales with the number of leased outputs.
func BenchmarkListLeasedOutputsAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 14
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		duration = time.Hour
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			// Lease all outputs to maximize the N+1 query impact.
			leaseAllOutputs(
				b, bw.Wallet, txsToOutpoints(bw.confirmedTxs),
				duration,
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.ListLeasedOutputsDeprecated()
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			// Lease all outputs to maximize the N+1 query impact.
			leaseAllOutputs(
				b, bw.Wallet, txsToOutpoints(bw.confirmedTxs),
				duration,
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.ListLeasedOutputs(b.Context())
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkGetUtxoDifferentAPI reads a different existing item on
// each call.
func BenchmarkGetUtxoDifferentAPI(b *testing.B) {
	runKVDBPointReads(b, false, prepareGetUtxo)
}

// BenchmarkGetUtxoNotFoundAPI reads a different missing item on each call.
func BenchmarkGetUtxoNotFoundAPI(b *testing.B) {
	runKVDBPointReads(b, true, prepareGetUtxo)
}

// prepareGetUtxo chooses the native lookup and prepares its input keys
// before timing. Each callback retains the concrete result type.
func prepareGetUtxo(b *testing.B, w *Wallet,
	_ bwtest.NodeBenchmarkWorkload, count int, legacy,
	missing bool) (func(int) error, func(error) bool) {

	b.Helper()

	targets := benchmarkReadTargets(b, w, count, legacy, missing)

	if legacy {
		// Successful legacy reads need the saved tip. The missing
		// transaction exits before consulting the chain.
		if !missing {
			attachLegacyBenchmarkChain(b, w)
		}

		return func(i int) error {
				result, err := getUtxoDeprecated(w, targets[i].OutPoint)
				runtime.KeepAlive(result)

				return err
			}, func(err error) bool {
				return errors.Is(err, ErrNotMine)
			}
	}

	ctx := b.Context()

	// Use the maintained API with its native context and miss sentinel.
	return func(i int) error {
			result, err := w.GetUtxo(ctx, targets[i].OutPoint)
			runtime.KeepAlive(result)

			return err
		}, func(err error) bool {
			return errors.Is(err, ErrUnknownOutput)
		}
}
