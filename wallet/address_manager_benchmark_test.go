package wallet

import (
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/stretchr/testify/require"
)

// BenchmarkListAddressesAPI benchmarks ListAddresses API and a deprecated
// variant of it using same key scope and identical test data across multiple
// dataset sizes. Test names start with dataset size to group API comparisons
// for benchstat analysis.
func BenchmarkListAddressesAPI(b *testing.B) {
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
			exponentialGrowth,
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

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}

		addrType = waddrmgr.PubKeyHash
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, accountNumber := generateAccountName(
			accountGrowth[i], scopes,
		)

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
				result, err := listAddressesDeprecated(
					bw.Wallet, scopes[0], accountNumber,
				)
				// Retain the result without inspecting its contents.
				runtime.KeepAlive(result)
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

			listQuery := AddressQuery{
				AccountName:    accountName,
				AddrType:       &addrType,
				IncludeDetails: true,
			}

			for b.Loop() {
				_, err := w.ListAddresses(
					b.Context(), listQuery,
				)
				require.NoError(b, err)
			}
		})
	}

	// Use the shared node data and select the same BIP86/default account
	// on the legacy and maintained wallet paths.
	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b,
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Keep the batched balance lookup inside the timed wallet read.
				return func() error {
					result, err := listAddressesDeprecated(
						w, waddrmgr.KeyScopeBIP0086,
						waddrmgr.DefaultAccountNum,
					)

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
				taprootType := waddrmgr.TaprootPubKey
				listQuery := AddressQuery{
					AccountName:    "default",
					AddrType:       &taprootType,
					IncludeDetails: true,
				}

				return func() error {
					_, err := w.ListAddresses(
						ctx, listQuery,
					)

					return err
				}
			},
		)
	})
}

// BenchmarkListAddressesNoDetailsAPI benchmarks the maintained ListAddresses
// API without address metadata or balances on the shared node datasets.
func BenchmarkListAddressesNoDetailsAPI(b *testing.B) {
	// Skip the legacy baseline because the deprecated wallet has no
	// script-only equivalent to IncludeDetails=false.
	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b,
			nil,
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing so only
				// the script-only listing runs in b.Loop.
				ctx := b.Context()
				taprootType := waddrmgr.TaprootPubKey
				listQuery := AddressQuery{
					AccountName:    "default",
					AddrType:       &taprootType,
					IncludeDetails: false,
				}

				return func() error {
					result, err := w.ListAddresses(
						ctx, listQuery,
					)

					// Retain the returned slice across
					// compiler dead-code elimination.
					runtime.KeepAlive(result)

					return err
				}
			},
		)
	})
}

// BenchmarkGetAddressInfoAPI benchmarks GetAddressInfo API and its deprecated
// variant using same key scope and identical test data across multiple
// dataset sizes. Test names start with dataset size to group API comparisons
// for benchstat analysis.
func BenchmarkGetAddressInfoAPI(b *testing.B) {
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
			exponentialGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i])

		b.Run(name+"/0-Before", func(b *testing.B) {
			bw := setupBenchmarkWallet(
				b, benchmarkWalletConfig{
					scopes:       scopes,
					numAccounts:  accountGrowth[i],
					numAddresses: addressGrowth[i],
					numWalletTxs: utxoGrowth[i],
				},
			)

			testAddr := getTestAddress(
				b, bw.Wallet, accountGrowth[i],
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.AddressInfoDeprecated(testAddr)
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

			testAddr := getTestAddress(
				b, bw.Wallet, accountGrowth[i],
			)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.GetAddressInfo(
					b.Context(), GetAddressInfoQuery{
						Addr:        testAddr,
						SkipBalance: true,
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
				addr := KVDBBenchmarkTarget(b, w, true).Address

				return func() error {
					_, err := w.AddressInfoDeprecated(addr)

					return err
				}
			},
			func(b *testing.B, w *Wallet,
				workload bwtest.NodeBenchmarkWorkload) func() error {

				b.Helper()

				// Resolve request inputs before timing;
				// repeat only the native API operation.
				addr := KVDBBenchmarkTarget(b, w, false).Address
				ctx := b.Context()

				return func() error {
					_, err := w.GetAddressInfo(
						ctx, GetAddressInfoQuery{Addr: addr, SkipBalance: true},
					)

					return err
				}
			},
		)
	})
}

// BenchmarkNewAddressUsedRotationAPI benchmarks NewAddress, marking each
// returned address used so the next call must rotate, against its deprecated
// variant NewAddressDeprecated using same key scope and identical address
// datasets across multiple dataset sizes. Test names start with dataset
// size to group API comparisons for benchstat analysis. The benchmark
// demonstrates the trade-off between performance (O(1) vs O(n)) and safety
// (preventing address reuse and BIP44 gap limit violations).
func BenchmarkNewAddressUsedRotationAPI(b *testing.B) {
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
			exponentialGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, accountNumber := generateAccountName(
			accountGrowth[i], scopes,
		)

		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i])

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
				addr, err := bw.NewAddressDeprecated(
					accountNumber, scopes[0],
				)
				require.NoError(b, err)

				// Mark the address as used to make the
				// benchmark iteration idempotent.
				markAddressAsUsed(b, bw.Wallet, addr)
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
				info, err := bw.NewAddress(
					b.Context(), NewAccountSelectorByName(
						scopes[0], accountName,
					), false,
				)
				require.NoError(b, err)

				// Mark the address as used to make the
				// benchmark iteration idempotent.
				markAddressAsUsed(b, bw.Wallet, info.Addr)
			}
		})
	}
}

// BenchmarkNewAddressAPI benchmarks NewAddress API and its deprecated variant
// NewAddressDeprecated using same key scope and identical address datasets
// across multiple dataset sizes. Test names start with dataset size to group
// API comparisons for benchstat analysis. The benchmark demonstrates that the
// new API maintains performance parity with the deprecated API.
func BenchmarkNewAddressAPI(b *testing.B) {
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
			exponentialGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0044}
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		accountName, accountNumber := generateAccountName(
			accountGrowth[i], scopes,
		)

		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i])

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
				_, err := bw.NewAddressDeprecated(
					accountNumber, scopes[0],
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
				_, err := w.NewAddress(
					b.Context(), NewAccountSelectorByName(
						scopes[0], accountName,
					), false,
				)
				require.NoError(b, err)
			}
		})
	}

	// Measure shared node-scale external address derivation on unlocked
	// legacy and maintained KVDB stores.
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				// Derive sequential BIP84 external addresses on
				// the unlocked legacy store without database reset.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						addr, err := w.NewAddressDeprecated(
							waddrmgr.DefaultAccountNum,
							waddrmgr.KeyScopeBIP0084,
						)
						runtime.KeepAlive(addr)

						return err
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				selector := NewAccountSelectorByName(
					waddrmgr.KeyScopeBIP0084,
					waddrmgr.DefaultAccountName,
				)

				// Derive BIP84 external addresses sequentially
				// because KVDB waddrmgr has no delete API.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						info, err := w.NewAddress(
							ctx, selector, false,
						)
						runtime.KeepAlive(info)

						return err
					},
				}
			},
		)
	})
}

// BenchmarkAllocateNextKeyAPI measures AllocateNextKey on the maintained KVDB
// backend across shared node-scale fixtures.
func BenchmarkAllocateNextKeyAPI(b *testing.B) {
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b, nil,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				selector := NewAccountSelectorByNumber(
					bwtest.NodeBenchmarkChannelScope(), 0,
				)

				// Derive sequential keys on channel family 0;
				// KVDB has no rollback API for derived keys.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						key, err := w.AllocateNextKey(
							ctx, selector, false,
						)
						runtime.KeepAlive(key)

						return err
					},
				}
			},
		)
	})
}

// BenchmarkImportPublicKeyAPI benchmarks ImportPublicKey API and its deprecated
// variant ImportPublicKeyDeprecated using identical public key datasets across
// multiple dataset sizes. Test names start with dataset size to group API
// comparisons for benchstat analysis. The benchmark demonstrates that the new
// API maintains performance parity with the deprecated API.
func BenchmarkImportPublicKeyAPI(b *testing.B) {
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
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0084}

		addrType = waddrmgr.WitnessPubKey
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i])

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

			iterCount := 0
			for b.Loop() {
				// Generate a unique key for each iteration to
				// avoid in-memory cache collision and for an
				// idempotent benchmark iteration test.
				seedIndex := accountGrowth[i] + iterCount
				key, _, _ := generateTestExtendedKey(
					b, seedIndex,
				)
				pubKey, err := key.ECPubKey()
				require.NoError(b, err)

				err = w.ImportPublicKeyDeprecated(
					pubKey, addrType,
				)
				require.NoError(b, err)

				iterCount++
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

			iterCount := 0
			for b.Loop() {
				// Generate a unique key for each iteration to
				// avoid in-memory cache collision and for an
				// idempotent benchmark iteration test.
				seedIndex := accountGrowth[i] + iterCount
				key, _, _ := generateTestExtendedKey(
					b, seedIndex,
				)
				pubKey, err := key.ECPubKey()
				require.NoError(b, err)

				err = w.ImportPublicKey(
					b.Context(), pubKey, addrType,
				)
				require.NoError(b, err)

				iterCount++
			}
		})
	}
}

// BenchmarkImportTaprootScriptAPI benchmarks ImportTaprootScript API and its
// deprecated variant ImportTaprootScriptDeprecated using identical tapscript
// datasets across multiple dataset sizes. Test names start with dataset size
// to group API comparisons for benchstat analysis. The benchmark demonstrates
// that the new API maintains performance parity with the deprecated API.
func BenchmarkImportTaprootScriptAPI(b *testing.B) {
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
			linearGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
		)

		accountGrowthPadding = decimalWidth(
			accountGrowth[len(accountGrowth)-1],
		)

		addressGrowthPadding = decimalWidth(
			addressGrowth[len(addressGrowth)-1],
		)

		scopes = []waddrmgr.KeyScope{waddrmgr.KeyScopeBIP0086}

		witnessVersion = 1

		isSecretScript = false
	)

	for i := 0; i <= maxGrowthIteration; i++ {
		name := fmt.Sprintf("%0*d-Accounts-%0*d-Addresses",
			accountGrowthPadding, accountGrowth[i],
			addressGrowthPadding, addressGrowth[i])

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

			iterCount := 0
			for b.Loop() {
				// Generate a unique tapscript for each
				// iteration to avoid in-memory cache collision
				// and for an idempotent benchmark iteration
				// test.
				seedIndex := accountGrowth[i] + iterCount
				key, _, _ := generateTestExtendedKey(
					b, seedIndex,
				)
				pubKey, err := key.ECPubKey()
				require.NoError(b, err)

				tapscript := generateTestTapscript(b, pubKey)

				syncedTo := w.addrStore.SyncedTo()
				_, err = w.ImportTaprootScriptDeprecated(
					scopes[0], &tapscript, &syncedTo,
					byte(witnessVersion), isSecretScript,
				)
				require.NoError(b, err)

				iterCount++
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

			iterCount := 0
			for b.Loop() {
				// Generate a unique tapscript for each
				// iteration to avoid in-memory cache collision
				// and for an idempotent benchmark iteration
				// test.
				seedIndex := accountGrowth[i] + iterCount
				key, _, _ := generateTestExtendedKey(
					b, seedIndex,
				)
				pubKey, err := key.ECPubKey()
				require.NoError(b, err)

				tapscript := generateTestTapscript(b, pubKey)

				_, err = w.ImportTaprootScript(
					b.Context(), tapscript,
				)
				require.NoError(b, err)

				iterCount++
			}
		})
	}
}

// BenchmarkScriptForOutputAPI benchmarks ScriptForOutput API and its deprecated
// variant ScriptForOutputDeprecated using identical TxOut datasets across
// multiple dataset sizes. Test names start with dataset size to group API
// comparisons for benchstat analysis. The benchmark demonstrates that the new
// API maintains performance parity with the deprecated API.
func BenchmarkScriptForOutputAPI(b *testing.B) {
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
			constantGrowth,
		)

		addressGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			exponentialGrowth,
		)

		utxoGrowth = mapRange(
			startGrowthIteration, maxGrowthIteration,
			constantGrowth,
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

			testAddr := getTestAddress(
				b, bw.Wallet, accountGrowth[i],
			)
			testTxOut := generateTestTxOut(b, testAddr)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, _, _, err := bw.ScriptForOutputDeprecated(
					&testTxOut,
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

			testAddr := getTestAddress(
				b, bw.Wallet, accountGrowth[i],
			)
			testTxOut := generateTestTxOut(b, testAddr)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				_, err := bw.ScriptForOutput(
					b.Context(), testTxOut,
				)
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkGetAddressInfoDifferentAPI reads a different existing item on
// each call.
func BenchmarkGetAddressInfoDifferentAPI(b *testing.B) {
	runKVDBPointReads(b, false, prepareGetAddressInfo)
}

// BenchmarkGetAddressInfoNotFoundAPI reads a different missing item
// on each call.
func BenchmarkGetAddressInfoNotFoundAPI(b *testing.B) {
	runKVDBPointReads(b, true, prepareGetAddressInfo)
}

// prepareGetAddressInfo chooses the native lookup and prepares its input keys
// before timing. Each callback retains the concrete result type.
func prepareGetAddressInfo(b *testing.B, w *Wallet,
	_ bwtest.NodeBenchmarkWorkload, count int, legacy,
	missing bool) (func(int) error, func(error) bool) {

	b.Helper()

	targets := benchmarkReadTargets(b, w, count, legacy, missing)

	if legacy {
		return func(i int) error {
				result, err := w.AddressInfoDeprecated(targets[i].Address)
				runtime.KeepAlive(result)

				return err
			}, func(err error) bool {
				return isAddrMgrErr(err, waddrmgr.ErrAddressNotFound)
			}
	}

	ctx := b.Context()

	// Use the maintained API with its native context and miss sentinel.
	return func(i int) error {
			result, err := w.GetAddressInfo(
				ctx, GetAddressInfoQuery{
					Addr:        targets[i].Address,
					SkipBalance: true,
				},
			)
			runtime.KeepAlive(result)

			return err
		}, func(err error) bool {
			return errors.Is(err, ErrAddressNotFound)
		}
}
