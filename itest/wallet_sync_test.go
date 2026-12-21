//go:build itest

package itest

import (
	"bytes"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/bwtest"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/stretchr/testify/require"
)

// testWalletSyncRollback verifies that the public tip, transaction and UTXO
// views agree after a real shallow reorg, reconfirmation and Manager reload.
// Each stable state is read once after the exact synchronization boundary;
// retrying a wallet read here would conceal incomplete rollback publication.
func testWalletSyncRollback(h *bwtest.HarnessTest) {
	// Arrange: isolate a second miner before the payment exists, so its
	// winning branch cannot accidentally confirm the payment being detached.
	w, _ := h.NewWallet(bwtest.WalletFixture{})
	_, forkHeight := h.GetBestBlock()
	competitor := h.SpawnTempMiner()

	funding := h.FundWallet(w, oneBTC)
	require.Len(h, funding.WalletOutpoints, 1)
	outpoint := funding.WalletOutpoints[0]
	txid := funding.Tx.TxHash()
	losingHash := funding.Block.BlockHash()
	require.Equal(h, forkHeight+1, funding.BlockHeight)

	var rawTx bytes.Buffer
	require.NoError(h, funding.Tx.Serialize(&rawTx))

	allCoins := wallet.UtxoQuery{MaxConfs: maxConfsLimit}
	confirmedCoins := wallet.UtxoQuery{MinConfs: 1, MaxConfs: maxConfsLimit}

	// The funding helper has crossed the Wallet boundary. Establish a
	// non-empty baseline tied to the actual payment, rather than comparing
	// snapshots that could all agree while omitting it.
	info, err := w.SyncInfo(h.Context())
	require.NoError(h, err)
	require.True(h, info.Synced)
	require.Equal(h, losingHash, info.SyncedTo.Hash)
	require.Equal(h, funding.BlockHeight, info.SyncedTo.Height)

	mined, err := w.GetTx(h.Context(), txid)
	require.NoError(h, err)
	require.Equal(h, txid, mined.Hash)
	require.Equal(h, rawTx.Bytes(), mined.RawTx)
	require.Equal(h, btcutil.Amount(oneBTC), mined.Value)
	require.Equal(h, wallet.TxStatusPublished, mined.Status)
	require.Equal(h, &wallet.BlockDetails{
		Hash:      losingHash,
		Height:    funding.BlockHeight,
		Timestamp: funding.Block.Header.Timestamp.Unix(),
	}, mined.Block)
	require.Equal(h, int32(1), mined.Confirmations)

	allTxns := wallet.TxQuery{EndHeight: unminedHeight}

	history, err := w.ListTxns(h.Context(), allTxns)
	require.NoError(h, err)
	require.Equal(h, []*wallet.TxDetail{mined}, history)

	coin, err := w.GetUtxo(h.Context(), outpoint)
	require.NoError(h, err)
	require.Equal(h, outpoint, coin.OutPoint)
	require.Equal(h, btcutil.Amount(oneBTC), coin.Amount)
	require.Equal(h, funding.Tx.TxOut[outpoint.Index].PkScript, coin.PkScript)
	require.Equal(h, int32(1), coin.Confirmations)

	coins, err := w.ListUnspent(h.Context(), allCoins)
	require.NoError(h, err)
	require.Equal(h, []*wallet.Utxo{coin}, coins)

	confirmed, err := w.ListUnspent(h.Context(), confirmedCoins)
	require.NoError(h, err)
	require.Equal(h, coins, confirmed)

	// Act: two empty blocks beat the one-block payment branch. Wait for the
	// miner's known winning hash before asking the Wallet to catch up;
	// otherwise synchronization could still succeed at the losing tip.
	winningBlocks := competitor.MineEmptyBlocks(2)
	winningTip := winningBlocks[len(winningBlocks)-1].BlockHash()

	h.ConnectToMiner(competitor)
	h.WaitForMinerTip(winningTip, forkHeight+2)
	h.AssertWalletSynced(w)

	// Assert: rollback detaches an ordinary payment without invalidating it.
	// Its output remains unconfirmed, but must disappear from confirmed-only
	// queries. No mempool delivery to the Wallet is required, including SPV.
	info, err = w.SyncInfo(h.Context())
	require.NoError(h, err)
	require.True(h, info.Synced)
	require.Equal(h, winningTip, info.SyncedTo.Hash)
	require.Equal(h, forkHeight+2, info.SyncedTo.Height)

	unmined, err := w.GetTx(h.Context(), txid)
	require.NoError(h, err)
	require.Equal(h, wallet.TxStatusPublished, unmined.Status)
	require.Nil(h, unmined.Block)
	require.Zero(h, unmined.Confirmations)

	wantUnmined := *mined
	wantUnmined.Block = nil
	wantUnmined.Confirmations = 0
	require.Equal(h, &wantUnmined, unmined)

	history, err = w.ListTxns(h.Context(), allTxns)
	require.NoError(h, err)
	require.Equal(h, []*wallet.TxDetail{unmined}, history)

	unconfirmedCoin, err := w.GetUtxo(h.Context(), outpoint)
	require.NoError(h, err)

	wantUnconfirmedCoin := *coin
	wantUnconfirmedCoin.Confirmations = 0
	require.Equal(h, &wantUnconfirmedCoin, unconfirmedCoin)

	coins, err = w.ListUnspent(h.Context(), allCoins)
	require.NoError(h, err)
	require.Equal(h, []*wallet.Utxo{unconfirmedCoin}, coins)

	confirmed, err = w.ListUnspent(h.Context(), confirmedCoins)
	require.NoError(h, err)
	require.Empty(h, confirmed)

	// Act: extend the winning branch with the same payment. The miner's
	// mempool wait is an external event; MineBlockWithTx then supplies the
	// exact Wallet synchronization boundary and empties the miner mempool.
	newBlock := h.MineBlockWithTx(funding.Tx)
	newHash := newBlock.BlockHash()

	// Assert: the new block, never the losing block at the same transaction
	// hash, owns confirmation. Transaction receipt times can be refreshed on
	// confirmation by kvdb, so only that transition allows a changed time.
	require.NotEqual(h, losingHash, newHash)
	require.Equal(h, winningTip, newBlock.Header.PrevBlock)
	info, err = w.SyncInfo(h.Context())
	require.NoError(h, err)
	require.True(h, info.Synced)
	require.Equal(h, newHash, info.SyncedTo.Hash)
	require.Equal(h, forkHeight+3, info.SyncedTo.Height)

	reconfirmed, err := w.GetTx(h.Context(), txid)
	require.NoError(h, err)
	require.Equal(h, &wallet.BlockDetails{
		Hash:      newHash,
		Height:    forkHeight + 3,
		Timestamp: newBlock.Header.Timestamp.Unix(),
	}, reconfirmed.Block)
	require.Equal(h, int32(1), reconfirmed.Confirmations)
	require.False(h, reconfirmed.ReceivedTime.IsZero())

	wantReconfirmed := *mined
	wantReconfirmed.Block = reconfirmed.Block
	wantReconfirmed.ReceivedTime = reconfirmed.ReceivedTime
	require.Equal(h, &wantReconfirmed, reconfirmed)

	history, err = w.ListTxns(h.Context(), allTxns)
	require.NoError(h, err)
	require.Equal(h, []*wallet.TxDetail{reconfirmed}, history)

	reconfirmedCoin, err := w.GetUtxo(h.Context(), outpoint)
	require.NoError(h, err)
	require.Equal(h, coin, reconfirmedCoin)

	coins, err = w.ListUnspent(h.Context(), allCoins)
	require.NoError(h, err)
	require.Equal(h, []*wallet.Utxo{reconfirmedCoin}, coins)

	confirmed, err = w.ListUnspent(h.Context(), confirmedCoins)
	require.NoError(h, err)
	require.Equal(h, coins, confirmed)

	// Act: ReloadWallet stops the old Manager and starts a fresh one over
	// the same database. Only the returned Wallet may serve the final reads.
	id := w.ID()
	w = h.ReloadWallet(w)
	h.AssertWalletSynced(w)

	// Assert: every final public view survives the full durable lifecycle,
	// including metadata that was not allowed to change across reload.
	require.Equal(h, id, w.ID())
	reopenedInfo, err := w.SyncInfo(h.Context())
	require.NoError(h, err)
	require.True(h, reopenedInfo.Synced)
	require.Equal(h, info.SyncedTo, reopenedInfo.SyncedTo)

	reopenedTx, err := w.GetTx(h.Context(), txid)
	require.NoError(h, err)
	require.Equal(h, reconfirmed, reopenedTx)

	reopenedHistory, err := w.ListTxns(h.Context(), allTxns)
	require.NoError(h, err)
	require.Equal(h, history, reopenedHistory)

	reopenedCoin, err := w.GetUtxo(h.Context(), outpoint)
	require.NoError(h, err)
	require.Equal(h, reconfirmedCoin, reopenedCoin)

	reopenedCoins, err := w.ListUnspent(h.Context(), allCoins)
	require.NoError(h, err)
	require.Equal(h, coins, reopenedCoins)

	reopenedConfirmed, err := w.ListUnspent(h.Context(), confirmedCoins)
	require.NoError(h, err)
	require.Equal(h, confirmed, reopenedConfirmed)
}

// testWalletSyncCoinbasePayments verifies that consecutive blocks whose
// coinbase pays the Wallet keep it synced to the tip with each coinbase
// confirmed. A Wallet that mines to itself must not need sync retries, whose
// growing backoff would leave it further behind with every block.
func testWalletSyncCoinbasePayments(h *bwtest.HarnessTest) {
	// Arrange: one Wallet address receives every coinbase. A regression
	// still records each coinbase through its block, so it shows only as
	// sync-loop restarts whose retry delay doubles per block. Eight blocks
	// push that delay past the harness sync timeout, so a regression fails
	// here rather than passing slowly. The deterministic guard for the
	// mempool coinbase drop is TestSyncerProcessMempoolTxDropsCoinbase.
	w, _ := h.NewWallet(bwtest.WalletFixture{})
	addr := h.NewWalletAddress(w)

	for range 8 {
		// Act: mining joins the Wallet's sync to the new block.
		block := h.MineBlockToAddress(addr)

		// Assert: the coinbase is confirmed in that block at once.
		coinbase, err := w.GetTx(h.Context(), block.Transactions[0].TxHash())
		require.NoError(h, err)
		require.NotNil(h, coinbase.Block)
		require.Equal(h, block.BlockHash(), coinbase.Block.Hash)
	}
}

// replacedPaymentFixture holds an incoming payment from a key the wallet does
// not own, and the payer's replacement that spends the same coin and pays only
// the payer.
type replacedPaymentFixture struct {
	// payment pays the wallet from the payer's coin.
	payment *wire.MsgTx

	// replacement spends the payer's coin again at a higher fee and pays
	// only the payer.
	replacement *wire.MsgTx
}

// newReplacedPaymentFixture confirms a coin for a fresh payer key and signs
// both spends of it, paying walletScript in the payment. Both spends signal
// BIP125, so either backend accepts the higher-fee replacement. Mining the
// coin leaves every registered wallet synced.
func newReplacedPaymentFixture(h *bwtest.HarnessTest,
	walletScript []byte) replacedPaymentFixture {

	h.Helper()

	payerKey, err := btcec.NewPrivateKey()
	require.NoError(h, err)

	payerAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(payerKey.PubKey().SerializeCompressed()),
		h.NetParams(),
	)
	require.NoError(h, err)

	payerScript, err := txscript.PayToAddrScript(payerAddr)
	require.NoError(h, err)

	fundingTxid := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: payerScript,
	}, bwtest.MinerFeeRate)
	fundingTx := h.AssertTxInMempool(*fundingTxid)
	h.MineBlockWithTx(fundingTx)

	coin := wire.OutPoint{Hash: *fundingTxid}
	for i, txOut := range fundingTx.TxOut {
		if bytes.Equal(txOut.PkScript, payerScript) {
			coin.Index = uint32(i)
		}
	}

	spend := func(output *wire.TxOut) *wire.MsgTx {
		tx := wire.NewMsgTx(2)
		tx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: coin,
			Sequence:         wire.MaxTxInSequenceNum - 2,
		})
		tx.AddTxOut(output)

		fetcher := txscript.NewCannedPrevOutputFetcher(
			payerScript, oneBTC,
		)
		witness, err := txscript.WitnessSignature(
			tx, txscript.NewTxSigHashes(tx, fetcher), 0, oneBTC,
			payerScript, txscript.SigHashAll, payerKey, true,
		)
		require.NoError(h, err)

		tx.TxIn[0].Witness = witness

		return tx
	}

	return replacedPaymentFixture{
		payment: spend(&wire.TxOut{
			Value:    oneBTC - 1_000,
			PkScript: walletScript,
		}),
		replacement: spend(&wire.TxOut{
			Value:    oneBTC - 10_000,
			PkScript: payerScript,
		}),
	}
}

// assertPaymentReplaced checks that a replaced payment's output is no longer a
// wallet coin. SQL keeps the payment as Replaced history, while kvdb deletes
// it.
func assertPaymentReplaced(h *bwtest.HarnessTest, w *wallet.Wallet,
	payment *wire.MsgTx) {

	h.Helper()

	_, err := w.GetUtxo(h.Context(), wire.OutPoint{Hash: payment.TxHash()})
	require.ErrorIs(h, err, wallet.ErrUnknownOutput)

	got, err := w.GetTx(h.Context(), payment.TxHash())
	if isSQLBackend() {
		require.NoError(h, err)
		require.Equal(h, wallet.TxStatusReplaced, got.Status)

		return
	}

	require.ErrorIs(h, err, wallet.ErrTxNotFound)
}

// deliverReplacedPayment prepares a replaceable incoming payment to w,
// broadcasts it, and waits until w tracks it as an unconfirmed UTXO.
func deliverReplacedPayment(h *bwtest.HarnessTest,
	w *wallet.Wallet) replacedPaymentFixture {

	h.Helper()

	walletScript, err := txscript.PayToAddrScript(h.NewWalletAddress(w))
	require.NoError(h, err)

	f := newReplacedPaymentFixture(h, walletScript)

	_, err = h.ChainClient.SendRawTransaction(f.payment, false)
	require.NoError(h, err)

	err = wait.NoError(func() error {
		_, err := w.GetUtxo(
			h.Context(), wire.OutPoint{Hash: f.payment.TxHash()},
		)

		return err
	}, pollTimeout)
	require.NoError(h, err)

	return f
}

// testWalletSyncReplacedPayment verifies that a live wallet drops an incoming
// unconfirmed payment once the payer confirms a replacement that spends the
// same coin and pays only the payer.
func testWalletSyncReplacedPayment(h *bwtest.HarnessTest) {
	// Neutrino delivers no mempool payments and has no outpoint watch to
	// carry the replacement, so this case requires a full node.
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("live replacement delivery requires a full node")
	}

	// Arrange: deliver the payment to the live wallet and wait until it is
	// a wallet coin, which is the phantom the replacement must end.
	w, _ := h.NewWallet(bwtest.WalletFixture{})
	f := deliverReplacedPayment(h, w)

	// Act: replace the payment and confirm the replacement while the wallet
	// stays live. Mining waits for the wallet to sync the block.
	_, err := h.ChainClient.SendRawTransaction(f.replacement, false)
	require.NoError(h, err)

	h.MineBlockWithTx(h.AssertTxInMempool(f.replacement.TxHash()))

	// Assert: the payment no longer leaves a wallet coin behind.
	assertPaymentReplaced(h, w, f.payment)
}

// testWalletSyncReplacedPaymentOffline verifies that catch-up drops an
// incoming unconfirmed payment whose replacement confirmed while the wallet
// was stopped.
func testWalletSyncReplacedPaymentOffline(h *bwtest.HarnessTest) {
	// Neutrino delivers no mempool payments, so the wallet never records
	// the payment this case replaces.
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("unmined payments require a full node")
	}

	// Arrange: deliver the payment to a live wallet whose Manager this case
	// owns, so the replacement can confirm while it is stopped.
	manager := h.NewWalletManager()
	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	f := deliverReplacedPayment(h, w)

	// Stop both consumers, so only the restarted catch-up scan can observe
	// the replacement, then confirm it through a fresh client.
	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	_, err = h.ChainClient.SendRawTransaction(f.replacement, false)
	require.NoError(h, err)

	h.MineBlockWithTx(h.AssertTxInMempool(f.replacement.TxHash()))

	// Act: restart the wallet and let catch-up scan the replacement block.
	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)

	// Assert: the payment no longer leaves a wallet coin behind.
	assertPaymentReplaced(h, w, f.payment)
}
