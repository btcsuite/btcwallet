package wallet

import (
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// BenchmarkListAccountsByScopeAPI benchmarks ListAccountsByScope API and a
// deprecated variant of it using same key scope and identical test data across
// multiple dataset sizes. Test names start with dataset size to group API
// comparisons for benchstat analysis.
func BenchmarkListAccountsByScopeAPI(b *testing.B) {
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
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
			utxoGrowthPadding, utxoGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			w := setupBenchmarkWallet(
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
				_, err := w.Accounts(scopes[0])
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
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
				_, err := w.ListAccountsByScope(
					b.Context(), scopes[0],
				)
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkListAccountsAPI benchmarks ListAccounts API and a deprecated variant
// of it using same key scopes and identical test data across multiple dataset
// sizes. Test names start with dataset size to group API comparisons for
// benchstat analysis.
func BenchmarkListAccountsAPI(b *testing.B) {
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
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = waddrmgr.DefaultKeyScopes
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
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
				_, err := listAccountsDeprecated(bw.Wallet)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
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
				_, err := w.ListAccounts(b.Context())
				require.NoError(b, err)
			}
		})
	}

	// Use shared node data alongside the original growth matrix.
	// Preserve native workflows; the report states scope/balance differences.
	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b,
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Include every scoped Accounts call and its existing mapping.
				return func() error {
					result, err := listAccountsDeprecated(w)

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
				ctx := b.Context()

				return func() error {
					_, err := w.ListAccounts(ctx)

					return err
				}
			},
		)
	})
}

// BenchmarkListAccountsByNameAPI benchmarks ListAccountsByName API and a
// deprecated variant of it using same key scopes and identical test data across
// multiple dataset sizes. Test names start with dataset size to group API
// comparisons for benchstat analysis.
func BenchmarkListAccountsByNameAPI(b *testing.B) {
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
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = waddrmgr.DefaultKeyScopes
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, _ := generateAccountName(accountGrowth[i], scopes)

		name := fmt.Sprintf("%0*d-Accounts-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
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
				_, err := listAccountsByNameDeprecated(
					bw.Wallet, accountName,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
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
				_, err := w.ListAccountsByName(
					b.Context(), accountName,
				)
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkNewAccountAPI benchmarks NewAccount API and NextAccount API using
// identical account creation operations across multiple dataset sizes. Test
// names start with dataset size to group API comparisons for benchstat
// analysis.
func BenchmarkNewAccountAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 10
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts", accountGrowthPadding,
			accountGrowth[i])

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

			count := 0
			for b.Loop() {
				// Generate a unique account name for each
				// iteration to ensure the idempotent nature of
				// the benchmark.
				accountName := fmt.Sprintf("new-account-%d",
					count)

				_, err := bw.NextAccount(
					scopes[0], accountName,
				)
				require.NoError(b, err)

				count++
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			count := 0
			for b.Loop() {
				// Generate a unique account name for each
				// iteration to ensure the idempotent nature of
				// the benchmark.
				accountName := fmt.Sprintf("new-account-%d",
					count)

				_, err := w.NewAccount(b.Context(), NewAccountParams{
					Scope: scopes[0],
					Name:  accountName,
				})
				require.NoError(b, err)

				count++
			}
		})
	}

	// Measure shared node-scale BIP84 account creation across legacy and
	// maintained KVDB stores with untimed account-name preparation.
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				nextID := 0

				newName := bwtest.NodeBenchmarkNewAccountName

				var name string

				// Prepare unique account names outside timing;
				// KVDB has no account delete API to roll back.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						nextID++
						name = newName(nextID)

						return nil
					},
					Write: func() error {
						acctNum, err := w.NextAccount(
							waddrmgr.KeyScopeBIP0084,
							name,
						)
						runtime.KeepAlive(acctNum)

						return err
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				nextID := 0

				newName := bwtest.NodeBenchmarkNewAccountName

				var params NewAccountParams

				// Build unique BIP84 NewAccount inputs outside
				// timing; KVDB allocates sequentially.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						nextID++
						params = NewAccountParams{
							Scope: waddrmgr.
								KeyScopeBIP0084,
							Name: newName(nextID),
						}

						return nil
					},
					Write: func() error {
						info, err := w.NewAccount(
							ctx, params,
						)
						runtime.KeepAlive(info)

						return err
					},
				}
			},
		)
	})
}

// BenchmarkGetAccountAPI benchmarks GetAccount API and a deprecated wrapper API
// using identical account lookups across multiple dataset sizes. Test names
// start with dataset size to group API comparisons for benchstat analysis.
func BenchmarkGetAccountAPI(b *testing.B) {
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
			exponentialGrowth,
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

		utxoGrowthPadding = decimalWidth(
			utxoGrowth[len(utxoGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, _ := generateAccountName(accountGrowth[i], scopes)

		name := fmt.Sprintf("%0*d-Accounts-%0*d-UTXOs",
			accountGrowthPadding, accountGrowth[i],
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
				_, err := getAccountDeprecated(
					bw.Wallet, scopes[0], accountName,
				)
				require.NoError(b, err)
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			selector := NewAccountSelectorByName(
				scopes[0], accountName,
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := w.GetAccount(b.Context(), selector)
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

				// Keep full legacy account result construction
				// inside each measured call.
				return func() error {
					result, err := getAccountDeprecated(
						w, waddrmgr.KeyScopeBIP0086,
						"default",
					)

					// Retain the complete result so the
					// call includes its construction.
					runtime.KeepAlive(result)

					return err
				}
			},
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing;
				// repeat only the native API operation.
				ctx := b.Context()
				selector := NewAccountSelectorByName(
					waddrmgr.KeyScopeBIP0086, "default",
				)

				return func() error {
					result, err := w.GetAccount(
						ctx, selector,
					)

					// Retain the complete result so the
					// call includes its construction.
					runtime.KeepAlive(result)

					return err
				}
			},
		)
	})
}

// BenchmarkRenameAccountAPI benchmarks RenameAccount API and
// RenameAccountDeprecated API using identical rename operations across multiple
// dataset sizes. Test names start with dataset size to group API comparisons
// for benchstat analysis.
func BenchmarkRenameAccountAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 11
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, accountNumber := generateAccountName(
			accountGrowth[i], scopes,
		)
		newAccountName := accountName + "-renamed"

		name := fmt.Sprintf("%0*d-Accounts", accountGrowthPadding,
			accountGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			count := 0
			for b.Loop() {
				newAccountName2 := fmt.Sprintf("%s-%d",
					newAccountName, count)

				err := w.RenameAccountDeprecated(
					scopes[0], accountNumber,
					newAccountName2,
				)
				require.NoError(b, err)

				// Rename back to original to keep the benchmark
				// idempotent.
				err = w.RenameAccountDeprecated(
					scopes[0], accountNumber, accountName,
				)
				require.NoError(b, err)

				count++
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			newAccountName := accountName + "-renamed"

			b.ReportAllocs()
			b.ResetTimer()

			count := 0
			for b.Loop() {
				newAccountName2 := fmt.Sprintf("%s-%d",
					newAccountName, count)

				err := w.RenameAccount(
					b.Context(), scopes[0], accountName,
					newAccountName2,
				)
				require.NoError(b, err)

				// Rename back to original to keep the benchmark
				// idempotent.
				err = w.RenameAccount(
					b.Context(), scopes[0], newAccountName2,
					accountName,
				)
				require.NoError(b, err)

				count++
			}
		})
	}
}

// BenchmarkImportAccountAPI benchmarks ImportAccount API and
// ImportAccountDeprecated API using identical account import operations
// across multiple dataset sizes. Test names start with dataset size to group
// API comparisons for benchstat analysis.
func BenchmarkImportAccountAPI(b *testing.B) {
	const (
		// startGrowthIteration is the starting iteration index for the
		// growth sequence.
		startGrowthIteration = 0

		// maxGrowthIteration is the maximum iteration index for the
		// growth sequence.
		maxGrowthIteration = 10
	)

	var (
		accountGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			linearGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		dryRun = false
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountKey, masterFingerprint, addrT := generateTestExtendedKey(
			b, accountGrowth[i],
		)
		inputFingerprint := MasterFingerprint(masterFingerprint)

		name := fmt.Sprintf("%0*d-Accounts", accountGrowthPadding,
			accountGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			count := 0
			for b.Loop() {
				// Generate a unique account name for each
				// iteration to ensure the idempotent nature of
				// the benchmark.
				accountName := fmt.Sprintf("import-account-%d",
					count)

				_, err := w.ImportAccountDeprecated(
					accountName, accountKey,
					masterFingerprint, &addrT,
				)
				require.NoError(b, err)

				count++
			}
		})

		b.Run(name+"/1-After", func(b *testing.B) {
			w := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			b.ReportAllocs()
			b.ResetTimer()

			count := 0
			for b.Loop() {
				// Generate a unique account name for each
				// iteration to ensure the idempotent nature of
				// the benchmark.
				accountName := fmt.Sprintf("import-account-%d",
					count)

				_, err := w.ImportAccount(
					b.Context(), ImportAccountParams{
						Name:                 accountName,
						XPub:                 accountKey,
						AddrType:             addrT,
						MasterKeyFingerprint: &inputFingerprint,
					}, dryRun,
				)
				require.NoError(b, err)

				count++
			}
		})
	}

	// Measure shared node-scale regtest BIP84 account import across legacy
	// and maintained KVDB stores with untimed key preparation.
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				nextID := 0

				var (
					name     string
					xpub     *hdkeychain.ExtendedKey
					fp       uint32
					addrType waddrmgr.AddressType
				)

				importName := bwtest.
					NodeBenchmarkImportAccountName

				// Derive a unique XPub and account name before
				// each ImportAccountDeprecated call.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						nextID++
						name = importName(nextID)
						xpub, fp, addrType = bwtest.
							NodeBenchmarkImportAccountKey(
								b, nextID,
							)

						return nil
					},
					Write: func() error {
						acct, err := w.
							ImportAccountDeprecated(
								name, xpub, fp,
								&addrType,
							)
						runtime.KeepAlive(acct)

						return err
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				nextID := 0

				var params ImportAccountParams

				importName := bwtest.
					NodeBenchmarkImportAccountName

				// Derive a unique XPub and params before each
				// maintained ImportAccount call.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						nextID++
						xpub, fp, addrType := bwtest.
							NodeBenchmarkImportAccountKey(
								b, nextID,
							)
						masterFP := MasterFingerprint(
							fp,
						)
						params = ImportAccountParams{
							Name: importName(
								nextID,
							),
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
				}
			},
		)
	})
}

// BenchmarkGetAccountDifferentAPI reads a different existing item on
// each call.
func BenchmarkGetAccountDifferentAPI(b *testing.B) {
	runKVDBPointReads(b, false, prepareGetAccount)
}

// BenchmarkGetAccountNotFoundAPI reads a different missing item on each call.
func BenchmarkGetAccountNotFoundAPI(b *testing.B) {
	runKVDBPointReads(b, true, prepareGetAccount)
}

// prepareGetAccount chooses the native lookup and prepares its input keys
// before timing. Each callback retains the concrete result type.
func prepareGetAccount(b *testing.B, w *Wallet,
	workload bwtest.NodeBenchmarkWorkload, count int, legacy,
	missing bool) (func(int) error, func(error) bool) {

	b.Helper()

	scopes, names := bwtest.NodeBenchmarkAccountReadTargets(
		b, workload, count, missing,
	)

	if legacy {
		return func(i int) error {
				result, err := getAccountDeprecated(w, scopes[i], names[i])
				runtime.KeepAlive(result)

				return err
			}, func(err error) bool {
				return errors.Is(err, errAccountNotFound)
			}
	}

	ctx := b.Context()

	// Pre-build selectors before timing so the benchmark measures completed
	// native lookups rather than selector construction.
	selectors := make([]AccountSelector, len(scopes))
	for i := range scopes {
		selectors[i] = NewAccountSelectorByName(scopes[i], names[i])
	}

	// Use the maintained API with its native context and miss sentinel.
	return func(i int) error {
			result, err := w.GetAccount(ctx, selectors[i])
			runtime.KeepAlive(result)

			return err
		}, func(err error) bool {
			return errors.Is(err, ErrAccountNotFound)
		}
}

// batch256AccountSpecs builds the 256 derived-account descriptors (0..255)
// used to benchmark purpose-1017 batch provisioning.
func batch256AccountSpecs() []BatchAccount {
	const batchCount = 256

	accounts := make([]BatchAccount, batchCount)

	accounts[0] = BatchAccount{
		Name:          "default",
		AccountNumber: 0,
	}

	for i := 1; i < batchCount; i++ {
		accounts[i] = BatchAccount{
			Name:          fmt.Sprintf("act:%d", i),
			AccountNumber: AccountNumber(i),
		}
	}

	return accounts
}

// BenchmarkNewBatchAccounts256 compares creating 256 purpose-1017 accounts
// sequentially via NewAccount against a single NewBatchAccounts call on fresh
// unlocked wallets.
func BenchmarkNewBatchAccounts256(b *testing.B) {
	scope := waddrmgr.KeyScope{
		Purpose: 1017,
	}
	schema := waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.WitnessPubKey,
		InternalAddrType: waddrmgr.WitnessPubKey,
	}
	accounts := batch256AccountSpecs()
	baseScopes := []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

	b.Run("0-Before", func(b *testing.B) {
		b.ReportAllocs()

		for range b.N {
			b.StopTimer()
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes: baseScopes,
				},
			)
			b.StartTimer()

			for i := range accounts {
				num := accounts[i].AccountNumber
				_, err := bw.NewAccount(
					b.Context(), NewAccountParams{
						Scope:         scope,
						Name:          accounts[i].Name,
						AccountNumber: &num,
						AddrSchema:    &schema,
						NoChainSync:   true,
					},
				)
				require.NoError(b, err)
			}

			b.StopTimer()
			bw.cancel()
			bw.StopDeprecated()
			bw.WaitForShutdown()
		}
	})

	b.Run("1-After", func(b *testing.B) {
		b.ReportAllocs()

		params := NewBatchAccountsParams{
			Scope:       scope,
			AddrSchema:  &schema,
			Accounts:    accounts,
			NoChainSync: true,
		}

		for range b.N {
			b.StopTimer()
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes: baseScopes,
				},
			)
			b.StartTimer()

			infos, err := bw.NewBatchAccounts(
				b.Context(), params,
			)
			require.NoError(b, err)
			require.Len(b, infos, len(accounts))

			b.StopTimer()
			bw.cancel()
			bw.StopDeprecated()
			bw.WaitForShutdown()
		}
	})
}
