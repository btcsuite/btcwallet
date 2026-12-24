// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// subscriptionWallet reuses the existing SQLite Manager fixture and prepares
// an owned output script. The fixture remains the only lifecycle/mock owner.
func subscriptionWallet(t *testing.T) (*Wallet, *bwmock.Chain, []byte) {
	t.Helper()

	_, client, w := newLiveWatchManager(t)

	recv, err := w.NewAddress(t.Context(), NewAccountSelectorByName(
		waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
	), false)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(recv.Addr)
	require.NoError(t, err)

	return w, client, script
}

// subscriptionTx supplies distinct owned transactions without a second mining
// or signing fixture; the chain mock controls their publication outcome.
func subscriptionTx(script []byte, nonce uint32) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash:  chainhash.Hash{1},
		Index: nonce,
	}, nil, nil))
	tx.AddTxOut(&wire.TxOut{
		Value:    1000,
		PkScript: script,
	})

	return tx
}

// TestTxSubscriptionPublicationOwnership verifies fan-out gives each caller
// independent mutable data while retaining the same observation timestamp.
func TestTxSubscriptionPublicationOwnership(t *testing.T) {
	t.Parallel()

	// Arrange: Register two streams before publishing one owned transaction.
	// The fixture verifies these exact chain calls during its existing cleanup.
	w, client, script := subscriptionWallet(t)
	first, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	second, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)
	client.On("TestMempoolAccept", mock.Anything, float64(0)).
		Return(nil, chain.ErrUnimplemented).Once()
	client.On("SendRawTransaction", mock.Anything, false).
		Return(nil, nil).Once()

	tx := subscriptionTx(script, 1)
	before := time.Now()

	// Act: Publish through the public API and mutate one caller's result.
	// These mutations must not affect the sibling's buffered observation.
	require.NoError(t, w.Broadcast(t.Context(), tx, "subscription"))

	after := time.Now()
	changed := receiveTxSubscription(t, first)
	changed.Detail.Hash = chainhash.Hash{}
	changed.Detail.RawTx[0] ^= 1
	changed.Detail.Outputs[0].PkScript[0] ^= 1
	changed.Detail.Outputs[0].Addresses[0] = nil
	changed.Detail.PrevOuts[0].OutPoint.Hash = chainhash.Hash{}

	// Assert: The sibling retains the complete unconfirmed Wallet result and
	// a shared observation time bounded by publication, not its stored receipt.
	notification := receiveTxSubscription(t, second)
	detail := notification.Detail
	require.Equal(t, tx.TxHash(), detail.Hash)
	require.Equal(t, byte(2), detail.RawTx[0])
	require.Equal(t, script, detail.Outputs[0].PkScript)
	require.NotNil(t, detail.Outputs[0].Addresses[0])
	require.Equal(t, chainhash.Hash{1}, detail.PrevOuts[0].OutPoint.Hash)
	require.Nil(t, detail.Block)
	require.Equal(t, changed.Timestamp, notification.Timestamp)
	require.False(t, notification.Timestamp.Before(before))
	require.False(t, notification.Timestamp.After(after))
}

// TestTxSubscriptionSlowConsumer verifies drop-oldest FIFO buffering without
// blocking publication, its consuming sibling, or Wallet shutdown.
func TestTxSubscriptionSlowConsumer(t *testing.T) {
	t.Parallel()

	// Arrange: Use the mock-store Wallet fixture instead of real SQLite so
	// filling and overflowing TxSubscriptionQueueLimit exercises fan-out
	// buffering without 1,002 sequential database write transactions. Pre-
	// build and serialize every synthetic tx into immutable maps because the
	// mock Store expects static return pointers updated per sequential call.
	w, m := createStartedWalletWithMocks(t)
	addr := mustNewStandalonePubKeyAddr(t)
	script := mustPayToAddrScript(addr)

	slow, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	fast, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	count := TxSubscriptionQueueLimit + 1
	txns := make([]*wire.MsgTx, count+1)
	txByHash := make(map[chainhash.Hash]*wire.MsgTx, count+1)

	rawByHash := make(map[chainhash.Hash][]byte, count+1)
	for i := range count + 1 {
		tx := subscriptionTx(script, uint32(i))
		txns[i] = tx
		hash := tx.TxHash()
		txByHash[hash] = tx
		rawByHash[hash] = serializeTx(t, tx)
	}

	// Register exact call counts across chain, Store, and syncer mocks;
	// createStartedWalletWithMocks already verifies all expectations on
	// test cleanup.
	txInfo := &db.TxInfo{Status: db.TxStatusPublished}
	txDetail := &db.TxDetailInfo{Status: db.TxStatusPublished}

	m.chain.On("TestMempoolAccept", mock.Anything, float64(0)).
		Return(nil, chain.ErrUnimplemented).
		Times(count + 1)
	m.store.On(
		"ResolveOwnedAddresses", mock.Anything,
		matchResolveOwnedAddressesQuery(w.id, script),
	).
		Return(ownedAddrsResult(script), nil).
		Times(count + 1)
	m.store.On(
		"CreateTx", mock.Anything,
		mock.AnythingOfType("db.CreateTxParams"),
	).
		Return(nil).
		Times(count + 1)
	m.store.On(
		"GetTx", mock.Anything, mock.AnythingOfType("db.GetTxQuery"),
	).
		Run(func(args mock.Arguments) {
			// Broadcast processes sequentially, so updating the
			// shared TxInfo before Return is race-free.
			query, ok := args.Get(1).(db.GetTxQuery)
			require.True(t, ok)
			txInfo.SerializedTx = rawByHash[query.Txid]
		}).
		Return(txInfo, nil).
		Times(count + 1)
	m.syncer.On(
		"watchAddrs", context.WithoutCancel(w.lifetimeCtx),
		[]address.Address{addr},
	).
		Return(nil).
		Times(count + 1)
	m.chain.On("SendRawTransaction", mock.Anything, false).
		Return(nil, nil).
		Times(count + 1)
	m.syncer.On("syncedTo", mock.Anything).
		Return(waddrmgr.BlockStamp{}, nil).
		Times(count + 1)
	m.store.On(
		"GetTxDetail", mock.Anything,
		mock.AnythingOfType("db.GetTxDetailQuery"),
	).
		Run(func(args mock.Arguments) {
			// notifyTx clones the detail synchronously before
			// offering it to subscriber channels.
			query, ok := args.Get(1).(db.GetTxDetailQuery)
			require.True(t, ok)
			txDetail.Hash = query.Txid
			txDetail.SerializedTx = rawByHash[query.Txid]
			txDetail.MsgTx = txByHash[query.Txid]
		}).
		Return(txDetail, nil).
		Times(count + 1)

	// Act: Fill the queue and exceed it by one. Publication returns without
	// any help from the stalled consumer, and the healthy sibling keeps up.
	for i := range count {
		tx := txns[i]
		require.NoError(t, w.Broadcast(t.Context(), tx, ""))
		require.Equal(t, tx.TxHash(),
			receiveTxSubscription(t, fast).Detail.Hash)
	}

	// Assert: The oldest item alone was discarded; every retained item
	// arrives FIFO, including the newest. Overflow is not terminal.
	for i := 1; i < count; i++ {
		require.Equal(t, txns[i].TxHash(),
			receiveTxSubscription(t, slow).Detail.Hash)
	}

	// A subsequent publication still succeeds, and Stop discards its unread
	// notifications instead of requiring either consumer to drain them.
	require.NoError(t, w.Broadcast(t.Context(), txns[count], ""))
	require.NoError(t, w.stop())

	_, open := <-slow
	require.False(t, open)
}

// TestTxSubscriptionWalletIsolation verifies another Wallet cannot receive a
// transaction merely because it has registered its own subscription.
func TestTxSubscriptionWalletIsolation(t *testing.T) {
	t.Parallel()

	// Arrange: Only the publishing Wallet owns the transaction. Register the
	// unrelated Wallet too, so an accidentally shared registry would leak it.
	w, client, script := subscriptionWallet(t)
	other, _ := createStartedWalletWithMocks(t)
	own, _, err := w.SubscribeTxns(t.Context())
	require.NoError(t, err)

	unrelated, _, err := other.SubscribeTxns(t.Context())
	require.NoError(t, err)
	client.On("TestMempoolAccept", mock.Anything, float64(0)).
		Return(nil, chain.ErrUnimplemented).Once()
	client.On("SendRawTransaction", mock.Anything, false).
		Return(nil, nil).Once()

	tx := subscriptionTx(script, 2)

	// Act: Complete publication and its synchronous notification attempt.
	require.NoError(t, w.Broadcast(t.Context(), tx, ""))

	// Assert: Delivery reaches the owner, while the unrelated live stream has
	// no event. No sleep is needed after the producer operation has completed.
	require.Equal(t, tx.TxHash(), receiveTxSubscription(t, own).Detail.Hash)

	select {
	case event := <-unrelated:
		t.Fatalf("another Wallet received a notification: %v", event)
	default:
	}
}

// TestTxSubscriptionCancelDuringPublication verifies cancellation can finish
// while an admitted publication is still waiting on its chain operation.
func TestTxSubscriptionCancelDuringPublication(t *testing.T) {
	t.Parallel()

	// Arrange: Pause the single network send with a bounded-lifetime barrier.
	// Context cleanup releases it even if the owning test fails an assertion.
	w, client, script := subscriptionWallet(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	events, stop, err := w.SubscribeTxns(ctx)
	require.NoError(t, err)

	publishing := make(chan struct{})
	release := make(chan struct{})

	client.On("TestMempoolAccept", mock.Anything, float64(0)).
		Return(nil, chain.ErrUnimplemented).Once()
	client.On("SendRawTransaction", mock.Anything, false).
		Run(func(mock.Arguments) {
			close(publishing)

			select {
			case <-release:
			case <-ctx.Done():
			}
		}).Return(nil, nil).Once()

	result := make(chan error, 1)

	// Act: End the subscription while publication is held, then allow the
	// successful send to finish. Only the owning goroutine makes assertions.
	go func() {
		result <- w.Broadcast(ctx, subscriptionTx(script, 3), "")
	}()

	select {
	case <-publishing:
	case <-time.After(5 * time.Second):
		t.Fatal("publication did not reach the chain send")
	}

	stop()
	close(release)

	// Assert: Cancellation has closed the stream without delaying the send
	// or changing its successful result; the producer cannot send after close.
	_, open := <-events
	require.False(t, open)

	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("publication did not finish after cancellation")
	}
}
