package wallet

import (
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
)

// BenchmarkCreateTransactionAPI measures persistent CreateSimpleTx and
// CreateTransaction write latency on shared node-scale KVDB fixtures.
func BenchmarkCreateTransactionAPI(b *testing.B) {
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				scope := waddrmgr.KeyScopeBIP0086
				extScript := bwtest.NodeBenchmarkExternalScript(b)
				outputs := []*wire.TxOut{
					wire.NewTxOut(
						bwtest.NodeBenchmarkSpendAmount,
						extScript,
					),
				}
				feeRate := btcutil.Amount(
					bwtest.
						NodeBenchmarkSpendFeeRateSatPerKVByte,
				)

				// Measure persistent legacy authoring on the
				// BIP86 default account without spending UTXOs.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						tx, err := w.CreateSimpleTx(
							&scope,
							waddrmgr.
								DefaultAccountNum,
							outputs,
							bwtest.
								NodeBenchmarkSpendMinConfs,
							feeRate,
							CoinSelectionLargest,
							false,
						)
						runtime.KeepAlive(tx)

						return err
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				scopedAccount := ScopedAccount{
					AccountName: waddrmgr.DefaultAccountName,
					KeyScope:    waddrmgr.KeyScopeBIP0086,
				}
				extScript := bwtest.NodeBenchmarkExternalScript(b)
				intent := &TxIntent{
					Outputs: []wire.TxOut{
						*wire.NewTxOut(
							bwtest.
								NodeBenchmarkSpendAmount,
							extScript,
						),
					},
					Inputs: &InputsPolicy{
						Strategy: CoinSelectionLargest,
						MinConfs: bwtest.
							NodeBenchmarkSpendMinConfs,
						Source: &scopedAccount,
					},
					ChangeSource: &scopedAccount,
					FeeRate: btcunit.NewSatPerKVByte(
						bwtest.
							NodeBenchmarkSpendFeeRateSatPerKVByte,
					),
					DryRun: false,
				}

				// Measure persistent maintained authoring
				// with matching recipient, policy, and fee.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						tx, err := w.CreateTransaction(
							ctx, intent,
						)
						runtime.KeepAlive(tx)

						return err
					},
				}
			},
		)
	})
}

// BenchmarkFundPsbtAPI measures persistent FundPsbtDeprecated and FundPsbt
// write latency on shared node-scale KVDB fixtures.
func BenchmarkFundPsbtAPI(b *testing.B) {
	b.Run("matched", func(b *testing.B) {
		RunKVDBWriteBenchmark(
			b,
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				scope := waddrmgr.KeyScopeBIP0086
				extScript := bwtest.NodeBenchmarkExternalScript(b)
				feeRate := btcutil.Amount(
					bwtest.
						NodeBenchmarkSpendFeeRateSatPerKVByte,
				)

				var packet *psbt.Packet

				newPacket := bwtest.NewNodeBenchmarkPsbtPacket

				// FundPsbtDeprecated mutates the packet in
				// place and takes no input leases, so build a
				// fresh bare PSBT outside timing for each call.
				return bwtest.WriteBenchmarkOps{
					Prepare: func() error {
						packet = newPacket(
							b, extScript,
						)

						return nil
					},
					Write: func() error {
						idx, err := w.FundPsbtDeprecated(
							packet, &scope,
							bwtest.
								NodeBenchmarkSpendMinConfs,
							waddrmgr.
								DefaultAccountNum,
							feeRate,
							CoinSelectionLargest,
						)
						runtime.KeepAlive(idx)

						return err
					},
				}
			},
			func(b *testing.B, w *Wallet,
				_ *bwtest.NodeBenchmarkChain,
				_ bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps {

				b.Helper()

				ctx := b.Context()
				scopedAccount := ScopedAccount{
					AccountName: waddrmgr.DefaultAccountName,
					KeyScope:    waddrmgr.KeyScopeBIP0086,
				}
				packet := bwtest.NewNodeBenchmarkPsbtPacket(
					b, bwtest.NodeBenchmarkExternalScript(b),
				)
				intent := &FundIntent{
					Packet: packet,
					Policy: &InputsPolicy{
						Strategy: CoinSelectionLargest,
						MinConfs: bwtest.
							NodeBenchmarkSpendMinConfs,
						Source: &scopedAccount,
					},
					FeeRate: btcunit.NewSatPerKVByte(
						bwtest.
							NodeBenchmarkSpendFeeRateSatPerKVByte,
					),
					ChangeSource: &scopedAccount,
					NoLease:      false,
				}

				var funded *FundResult

				// Release every leased UTXO outside timing so
				// subsequent coin selection keeps seeing the
				// same spendable set; FundPsbt clones packet.
				return bwtest.WriteBenchmarkOps{
					Write: func() error {
						res, err := w.FundPsbt(
							ctx, intent,
						)
						funded = res

						return err
					},
					Reset: func() error {
						ins := funded.Packet.
							UnsignedTx.TxIn
						for _, txIn := range ins {
							op := txIn.
								PreviousOutPoint
							err := w.ReleaseOutput(
								ctx,
								funded.LeaseID,
								op,
							)
							if err != nil {
								return err
							}
						}

						return nil
					},
				}
			},
		)
	})
}
