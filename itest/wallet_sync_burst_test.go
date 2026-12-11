//go:build itest

package itest

import (
	"bytes"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/bwtest"
	"github.com/stretchr/testify/require"
)

// syncBurstBlocks is how many blocks a reconnecting peer hands the chain
// backend at once. It is several times the wallet's 100-event subscription
// buffer, so a syncer that falls behind the backend's delivery rate would
// overflow it.
const syncBurstBlocks = 500

// testWalletSyncBlockBurst verifies that a live wallet survives its backend
// connecting a large backlog of blocks at once, recovers a payment confirmed
// inside the burst (whose buffered block event is discarded if the live
// subscription overflows), and keeps receiving subsequent live blocks instead
// of stopping on a chain event buffer overflow.
func testWalletSyncBlockBurst(h *bwtest.HarnessTest) {
	// Arrange: fund the wallet so it is synced in live mode at the current
	// tip, derive a receiving address, and have an isolated miner mature
	// its coinbases, pay that address, and bury the payment under the rest
	// of a 500-block burst.
	w, _ := h.NewWallet(bwtest.WalletFixture{
		Amounts: []btcutil.Amount{oneBTC},
	})
	addr := h.NewWalletAddress(w)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(h, err)

	peer := h.SpawnTempMiner()
	_, startHeight := h.GetBestBlock()

	const matureBlocks = 110
	peer.MineEmptyBlocks(matureBlocks)

	const amount = btcutil.Amount(2_500_000)

	txid := peer.SendOutput(
		&wire.TxOut{Value: int64(amount), PkScript: pkScript},
		bwtest.MinerFeeRate,
	)
	payBlock := peer.MineBlocksAndAssertNumTxns(1, 1)[0]
	require.Equal(h, *txid, payBlock.Transactions[1].TxHash())

	blocks := peer.MineEmptyBlocks(syncBurstBlocks - matureBlocks - 1)
	tip := blocks[len(blocks)-1].BlockHash()

	var coin wire.OutPoint
	for i, out := range payBlock.Transactions[1].TxOut {
		if bytes.Equal(out.PkScript, pkScript) {
			coin = wire.OutPoint{Hash: *txid, Index: uint32(i)}
		}
	}

	require.Equal(h, *txid, coin.Hash)

	// Act: reconnect, so the backlog and in-burst payment arrive as one
	// burst.
	h.ConnectToMiner(peer)
	h.WaitForMinerTip(tip, startHeight+syncBurstBlocks)

	// Assert: the wallet catches up, holds the in-burst coin at its exact
	// depth, and continues following new blocks on its live subscription.
	h.AssertWalletSynced(w)

	utxo, err := w.GetUtxo(h.Context(), coin)
	require.NoError(h, err)
	require.Equal(h, amount, utxo.Amount)
	require.Equal(h, int32(syncBurstBlocks-matureBlocks), utxo.Confirmations)

	h.MineBlocksAndAssertNumTxns(1, 0)

	afterLive, err := w.GetUtxo(h.Context(), coin)
	require.NoError(h, err)
	require.Equal(h, coin, afterLive.OutPoint)
	require.Equal(
		h, int32(syncBurstBlocks-matureBlocks+1),
		afterLive.Confirmations,
	)
}

// testWalletSyncDeepReorgBurst verifies that a live wallet survives a reorg
// that disconnects a block holding its funding and connects a much longer
// competing branch in one burst. The wallet must follow the new branch, see
// the funding reconfirmed in the next block mined on that branch, and keep
// serving calls. Whether the burst overflows the block event buffer depends on
// how fast the backend delivers it, so this covers reorg plus burst handling
// rather than the overflow itself.
func testWalletSyncDeepReorgBurst(h *bwtest.HarnessTest) {
	// Arrange: spawn an isolated miner before funding the wallet, then
	// build a longer competing branch without the funding block.
	w, _ := h.NewWallet(bwtest.WalletFixture{})
	_, forkHeight := h.GetBestBlock()
	peer := h.SpawnTempMiner()

	funding := h.FundWallet(w, oneBTC)
	require.Len(h, funding.WalletOutpoints, 1)
	losingBlock := funding.Block.BlockHash()

	blocks := peer.MineEmptyBlocks(syncBurstBlocks)
	tip := blocks[len(blocks)-1].BlockHash()

	// Act: reconnect, so the reorg and the backlog arrive as one burst.
	h.ConnectToMiner(peer)
	h.WaitForMinerTip(tip, forkHeight+syncBurstBlocks)

	// Assert: the wallet follows the new branch, sees the reorged funding
	// reconfirmed in the next block mined on the winning branch, and keeps
	// serving calls.
	h.AssertWalletSynced(w)

	reconfirmedBlocks := h.MineBlocksAndAssertNumTxns(1, 1)
	reconfirmedHash := reconfirmedBlocks[0].BlockHash()
	require.NotEqual(h, losingBlock, reconfirmedHash)

	tx, err := w.GetTx(h.Context(), funding.Tx.TxHash())
	require.NoError(h, err)
	require.NotNil(h, tx.Block)
	require.Equal(h, reconfirmedHash, tx.Block.Hash)
	require.Equal(h, int32(1), tx.Confirmations)

	utxo, err := w.GetUtxo(h.Context(), funding.WalletOutpoints[0])
	require.NoError(h, err)
	require.Equal(h, funding.WalletOutpoints[0], utxo.OutPoint)
	require.Equal(h, int32(1), utxo.Confirmations)
}
