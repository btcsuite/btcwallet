package wallet

import (
	"bytes"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/btcutil/v2/gcs/builder"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// taprootSpend describes how a payer's P2TR coin is spent: the coin's output
// script and the witness that a spend of it carries.
type taprootSpend struct {
	// name is the subtest name.
	name string

	// pkScript is the script of the payer's coin.
	pkScript []byte

	// witness returns the witness of a spend of the coin, signed with a
	// signature filled with sigByte so two spends differ.
	witness func(sigByte byte) wire.TxWitness
}

// taprootSpends returns a key-path and a script-path spend of a payer's P2TR
// coin.
func taprootSpends(t *testing.T) []taprootSpend {
	t.Helper()

	payerKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x31}, 32))
	internalKey := payerKey.PubKey()

	keyPathScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(internalKey),
	)
	require.NoError(t, err)

	leaf := []byte{txscript.OP_TRUE}
	tree := txscript.AssembleTaprootScriptTree(txscript.NewBaseTapLeaf(leaf))
	rootHash := tree.RootNode.TapHash()
	scriptPathScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(internalKey, rootHash[:]),
	)
	require.NoError(t, err)

	block := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	controlBlock, err := block.ToBytes()
	require.NoError(t, err)

	return []taprootSpend{{
		name:     "key path",
		pkScript: keyPathScript,
		witness: func(sigByte byte) wire.TxWitness {
			return wire.TxWitness{bytes.Repeat([]byte{sigByte}, 64)}
		},
	}, {
		name:     "script path",
		pkScript: scriptPathScript,
		witness: func(sigByte byte) wire.TxWitness {
			return wire.TxWitness{
				{sigByte}, leaf, controlBlock,
			}
		},
	}}
}

// TestCFilterCatchUpSeesForeignTaprootCompetitor checks that a compact filter
// catch-up finds a competitor that spends a foreign P2TR input of an unmined
// wallet transaction. A payer pays the wallet from a P2TR coin, then replaces
// the payment with a transaction that pays only the payer, and the
// replacement confirms while the wallet is down. The replacement touches no
// wallet script, so only the watched foreign input can select its block. The
// test exists because the watch carried a script derived by
// txscript.ComputePkScript, which is wrong for both taproot spend paths, so
// the filter never matched and the wallet kept the dead payment as unmined.
func TestCFilterCatchUpSeesForeignTaprootCompetitor(t *testing.T) {
	t.Parallel()

	for _, spend := range taprootSpends(t) {
		t.Run(spend.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: A real SQLite wallet synced to height 1 that
			// scans with compact filters.
			w := createSQLiteWallet(t, createTestChain(t))
			backend := &bwmock.Chain{}
			cfg := w.cfg
			cfg.Chain = backend
			cfg.RecoveryWindow = 1
			cfg.SyncMethod = SyncMethodCFilters
			s := newTestSyncer(cfg, nil, nil, w, w.store, w.id)

			account, _, err := w.resolveChangeAccount(
				t.Context(), &ScopedAccount{
					KeyScope:    waddrmgr.KeyScopeBIP0084,
					AccountName: "funding",
				},
			)
			require.NoError(t, err)
			walletAddr, err := w.allocateChangeAddress(
				t.Context(), waddrmgr.KeyScopeBIP0084, account,
			)
			require.NoError(t, err)

			walletScript := walletAddr.ScriptPubKey

			block1 := wire.NewMsgBlock(&wire.BlockHeader{
				PrevBlock: *chainParams.GenesisHash,
				Timestamp: time.Unix(1, 0).UTC(),
			})
			hash1 := block1.BlockHash()
			err = s.store.ApplyScanBatch(
				t.Context(), db.ScanBatchParams{
					WalletID: w.id,
					SyncedBlocks: []db.Block{{
						Height:    1,
						Hash:      hash1,
						Timestamp: block1.Header.Timestamp,
					}},
				},
			)
			require.NoError(t, err)

			// The payment spends the payer's coin and is recorded
			// as unmined.
			coin := wire.OutPoint{Hash: chainhash.Hash{0xf0}}
			payment := wire.NewMsgTx(wire.TxVersion)
			payment.AddTxIn(wire.NewTxIn(&coin, nil, spend.witness(1)))
			payment.AddTxOut(wire.NewTxOut(50_000, walletScript))
			err = w.store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: w.id,
				Tx:       payment,
				Received: time.Unix(1, 0),
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			})
			require.NoError(t, err)

			// The replacement confirms in block 2. Its filter
			// covers the payer's coin script and the replacement's
			// output, as BIP 158 requires.
			replacement := wire.NewMsgTx(wire.TxVersion)
			replacement.AddTxIn(
				wire.NewTxIn(&coin, nil, spend.witness(2)),
			)
			replacement.AddTxOut(wire.NewTxOut(49_000, spend.pkScript))

			block2 := wire.NewMsgBlock(&wire.BlockHeader{
				PrevBlock: hash1,
				Timestamp: time.Unix(2, 0).UTC(),
			})
			require.NoError(t, block2.AddTransaction(replacement))
			hash2 := block2.BlockHash()
			hashes := []chainhash.Hash{hash2}

			filter, err := builder.BuildBasicFilter(
				block2, [][]byte{spend.pkScript},
			)
			require.NoError(t, err)

			backend.On("GetBlockHashes", int64(2), int64(2)).
				Return(hashes, nil).Once()
			backend.On("GetCFilters", hashes,
				wire.GCSFilterRegular).
				Return([]*gcs.Filter{filter}, nil).Once()
			backend.On("GetBlockHeaders", hashes).
				Return([]*wire.BlockHeader{&block2.Header}, nil).
				Once()
			backend.On("GetBlocks", hashes).
				Return([]*wire.MsgBlock{block2}, nil).Once()

			// Act: Catch up from height 1 to height 2.
			err = s.scanBatch(t.Context(), waddrmgr.BlockStamp{
				Height: 1, Hash: hash1,
			}, 2)
			require.NoError(t, err)

			// Assert: The replacement is recorded in block 2, and
			// the payment it conflicts with is Replaced.
			got, err := w.store.GetTxDetail(
				t.Context(), db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     replacement.TxHash(),
				},
			)
			require.NoError(t, err)
			require.NotNil(t, got.Block)
			require.Equal(t, uint32(2), got.Block.Height)

			got, err = w.store.GetTxDetail(
				t.Context(), db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     payment.TxHash(),
				},
			)
			require.NoError(t, err)
			require.Equal(t, db.TxStatusReplaced, got.Status)
			backend.AssertExpectations(t)
		})
	}
}
