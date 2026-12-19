//go:build itest

package itest

import (
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/bwtest"
	"github.com/stretchr/testify/require"
)

// testWalletSyncBackendRestart checks that a running wallet catches up after
// its bitcoind was killed and started again, without waiting for another block
// to be mined. A restarted backend fetches the blocks it missed from its peer
// within its first moments, before the wallet's subscription is back, so they
// are never announced. Unlike a network outage, the wallet also meets a node
// that answers nothing while it loads.
func testWalletSyncBackendRestart(h *bwtest.HarnessTest) {
	// Only the bitcoind itest jobs install Core, and the btcd backend is a
	// harness that cannot restart.
	if _, ok := h.Backend.(*bwtest.BitcoindBackend); !ok {
		h.Skip("backend restart requires bitcoind")
	}

	// Arrange: funding returns once the wallet follows the tip on its live
	// subscription. The deposit address is derived while the backend is up,
	// so the wallet already watches it.
	backend := h.UseRestartableBitcoind()
	w, _ := h.NewWallet(bwtest.WalletFixture{
		Amounts: []btcutil.Amount{oneBTC},
	})
	pkScript, err := txscript.PayToAddrScript(h.NewWalletAddress(w))
	require.NoError(h, err)

	// With the backend down, pay the wallet and bury the payment. The
	// mining helpers that wait for registered wallets would fail here, as
	// the wallet cannot read a tip from a dead backend.
	backend.Kill()

	txid := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: pkScript,
	}, bwtest.MinerFeeRate)
	h.AssertTxInMempool(*txid)
	depositBlock := h.GenerateBlocks(3)[0]

	// Act: bring the backend back. Whether a restarted daemon connects
	// the missed blocks before or after the wallet resubscribes is a race.
	// Fetching them with the publishers off settles it: no block mined
	// during the outage is ever announced, whichever start the wallet
	// notices first.
	backend.StartWithoutZMQ()
	backend.Kill()
	backend.Start()

	// Assert: with no further block mined, the wallet reaches the tip and
	// holds the deposit in the block that confirmed it.
	h.AssertWalletSynced(w)

	deposit, err := w.GetTx(h.Context(), *txid)
	require.NoError(h, err)
	require.Equal(h, btcutil.Amount(oneBTC), deposit.Value)
	require.NotNil(h, deposit.Block)
	require.Equal(h, *depositBlock, deposit.Block.Hash)
}

// testWalletSyncBackendOutage checks that a running wallet catches up with
// blocks mined while it could not reach its chain backend, without waiting for
// another block to be mined. On the full-node backends those blocks are
// connected while the wallet's notification channel is down, so none of them
// is announced to it.
func testWalletSyncBackendOutage(h *bwtest.HarnessTest) {
	// Arrange: funding returns once the wallet follows the tip on its live
	// subscription. The deposit address is derived while the backend is
	// reachable, so the wallet already watches it.
	link := h.UseBackendLink()
	w, _ := h.NewWallet(bwtest.WalletFixture{
		Amounts: []btcutil.Amount{oneBTC},
	})
	pkScript, err := txscript.PayToAddrScript(h.NewWalletAddress(w))
	require.NoError(h, err)

	// Act: with the backend unreachable, pay the wallet and bury the
	// payment, then make the backend reachable again. The mining helpers
	// that wait for registered wallets would fail during the outage.
	link.Cut()

	txid := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: pkScript,
	}, bwtest.MinerFeeRate)
	h.AssertTxInMempool(*txid)
	depositBlock := h.GenerateBlocks(3)[0]

	link.Restore()

	// Assert: with no further block mined, the wallet reaches the tip and
	// holds the deposit in the block that confirmed it.
	h.AssertWalletSynced(w)

	deposit, err := w.GetTx(h.Context(), *txid)
	require.NoError(h, err)
	require.Equal(h, btcutil.Amount(oneBTC), deposit.Value)
	require.NotNil(h, deposit.Block)
	require.Equal(h, *depositBlock, deposit.Block.Hash)
}

// testWalletSyncBackendReconnect checks that a running wallet still receives
// payments after the connection to its chain backend was lost and restored
// with the chain unchanged. A backend that filters transactions for the wallet
// holds the filter per connection, so a new connection without it reports
// every block with none of the wallet's transactions. Where notifications
// come back later than requests, the payment's block is instead one that was
// connected while they were down.
func testWalletSyncBackendReconnect(h *bwtest.HarnessTest) {
	// Arrange: funding returns once the wallet follows the tip on its live
	// subscription, with its watches installed over the first connection.
	link := h.UseBackendLink()
	w, _ := h.NewWallet(bwtest.WalletFixture{
		Amounts: []btcutil.Amount{oneBTC},
	})
	pkScript, err := txscript.PayToAddrScript(h.NewWalletAddress(w))
	require.NoError(h, err)

	// Act: lose the connection and restore it. On btcd the tip read in
	// Restore goes over the new websocket, so what follows is reported
	// through the filter of the new connection. bitcoind's ZMQ sockets and
	// a Neutrino peer may still be reconnecting when Restore returns, and
	// the block below is then one the wallet has to catch up with.
	link.Cut()
	link.Restore()

	// Assert: a payment confirmed afterwards reaches the wallet. Mining
	// it waits for the wallet to follow the new block.
	txid := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: pkScript,
	}, bwtest.MinerFeeRate)
	depositBlock := h.MineBlockWithTx(h.AssertTxInMempool(*txid)).BlockHash()

	deposit, err := w.GetTx(h.Context(), *txid)
	require.NoError(h, err)
	require.Equal(h, btcutil.Amount(oneBTC), deposit.Value)
	require.NotNil(h, deposit.Block)
	require.Equal(h, depositBlock, deposit.Block.Hash)
}
