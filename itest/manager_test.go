//go:build itest

package itest

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/bwtest"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/stretchr/testify/require"
)

// testManagerStartConcurrent verifies that every supported Manager backend
// admits one concurrent Start and rejects the others without rebuilding it.
func testManagerStartConcurrent(h *bwtest.HarnessTest) {
	// Arrange. The setup Manager creates durable state, then stops so the test
	// Manager opens the same backend with no runtime Wallets.
	firstParams := h.TestWalletParams()
	firstParams.Name += "-z"
	setupManager := h.NewWalletManager()
	loaded, err := setupManager.Start(h.Context())
	require.NoError(h, err, "failed to start setup manager")
	require.Empty(h, loaded, "empty store loaded wallets")

	firstWallet, err := setupManager.Create(h.Context(), firstParams)
	require.NoError(h, err, "failed to create wallet")

	expectedIDs := []uint32{firstWallet.ID()}

	// Legacy kvdb has a documented one-Wallet limit. SQL backends create a
	// second Wallet with a lexically earlier name but a later durable ID.
	if *dbBackend != "kvdb" {
		secondParams := h.TestWalletParams()
		secondParams.Name += "-a"
		secondWallet, err := setupManager.Create(h.Context(), secondParams)
		require.NoError(h, err, "failed to create second wallet")

		expectedIDs = append(expectedIDs, secondWallet.ID())
	}

	require.NoError(h, setupManager.Stop(), "failed to stop manager")
	require.True(
		h, h.ReleaseManager(setupManager),
		"failed to release setup manager",
	)

	manager := h.NewWalletManager()

	// Multiple callers contend for startup. The exact number is not
	// significant as long as it is greater than one.
	const numCallers = 8

	type result struct {
		// wallets is the exact ordered runtime set returned to one caller.
		wallets []*wallet.Wallet

		// err is the Start result returned with wallets.
		err error
	}

	results := make(chan result, numCallers)
	start := make(chan struct{})

	var ready sync.WaitGroup

	ready.Add(numCallers)

	for range numCallers {
		go func() {
			ready.Done()
			<-start

			wallets, err := manager.Start(h.Context())
			results <- result{
				wallets: wallets,
				err:     err,
			}
		}()
	}

	// Act. Release every caller into the empty Manager cache together.
	ready.Wait()
	close(start)

	var installed []*wallet.Wallet
	for range numCallers {
		result := <-results
		if result.err != nil {
			require.ErrorIs(h, result.err, wallet.ErrStateForbidden)
			require.Nil(h, result.wallets)

			continue
		}

		require.Nil(h, installed, "more than one Start succeeded")
		installed = result.wallets
	}

	require.Len(h, installed, len(expectedIDs),
		"unexpected startup wallet count")

	for i, w := range installed {
		require.Equal(h, expectedIDs[i], w.ID(),
			"wallets not returned in durable ID order")
		h.RegisterWallet(manager, w)
	}
}

// testCreateWallet verifies a created Wallet syncs independently of the
// context passed to Manager.Create.
func testCreateWallet(h *bwtest.HarnessTest) {
	// This is a manager-focused test, so drive the Manager API directly
	// rather than the harness's CreateEmptyWallet convenience helper.
	params := h.TestWalletParams()
	manager := h.NewWalletManager()
	loaded, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start wallet manager")
	require.Empty(h, loaded, "empty store loaded wallets")

	createCtx, cancel := context.WithCancel(h.Context())
	defer cancel()

	w, err := manager.Create(createCtx, params)
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)
	cancel()

	// Prove the independent Wallet runtime can catch up after the caller
	// cancels the context used for creation.
	h.AssertWalletSynced(w)

	// Mine a few blocks and require the wallet catches up.
	h.MineBlocks(5)
}

// testManagerCreateDuplicate verifies cached and durable duplicates share one
// public identity and preserve the original Wallet and credentials on reopen.
func testManagerCreateDuplicate(h *bwtest.HarnessTest) {
	// Arrange: Keep the original inputs while a rejected request supplies new
	// credentials. SQL also permits an empty peer Manager whose cache cannot
	// identify the winner once another Manager persists it.
	params := h.TestWalletParams()

	manager := h.NewWalletManager()
	loaded, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start wallet manager")
	require.Empty(h, loaded, "empty store loaded wallets")

	var peer *wallet.Manager

	if *dbBackend != "kvdb" {
		peer = h.NewWalletManager()
		peerWallets, err := peer.Start(h.Context())
		require.NoError(h, err)
		require.Empty(h, peerWallets)
	}

	w, err := manager.Create(h.Context(), params)
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	replacement := params
	replacement.PrivatePassphrase = []byte("rejected-private")

	// Act: Reject the occupied active name before any new runtime is assembled.
	duplicate, err := manager.Create(h.Context(), replacement)

	// Assert: The existing live Wallet still authenticates with its original
	// credential, and callers see the wallet-owned duplicate sentinel.
	require.ErrorIs(h, err, wallet.ErrWalletExists)
	require.Nil(h, duplicate, "duplicate create returned a wallet")
	h.UnlockWallet(w)

	// Only SQL can open a peer handle: kvdb exclusively owns its one database.
	// The public outcome is identical when the peer must consult durable state.
	if peer != nil {
		duplicate, err = peer.Create(h.Context(), replacement)
		require.ErrorIs(h, err, wallet.ErrWalletExists)
		require.Nil(h, duplicate)
		require.NoError(h, peer.Stop())
		require.True(h, h.ReleaseManager(peer))
	}

	// Stop the aggregate, then open a new Manager over the durable store.
	require.NoError(h, manager.Stop(), "failed to stop manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	manager = h.NewWalletManager()
	loaded, err = manager.Start(h.Context())
	require.NoError(h, err, "failed to start replacement manager")
	require.Len(h, loaded, 1, "replacement manager lost durable wallet")
	h.RegisterWallet(manager, loaded[0])

	// The reopened Wallet must retain the winner's identity and persisted
	// credential even after both cached and uncached rejection paths.
	require.Equal(h, w.ID(), loaded[0].ID())
	h.UnlockWallet(loaded[0])

	duplicate, err = manager.Create(h.Context(), replacement)
	require.ErrorIs(h, err, wallet.ErrWalletExists)
	require.Nil(h, duplicate, "duplicate create returned a wallet")
}

// testManagerStartReopen verifies durable startup and birthday metadata while
// preserving lifecycle ownership.
func testManagerStartReopen(h *bwtest.HarnessTest) {
	params := h.TestWalletParams()

	// Keep the effective birthday five days ahead of the chain after the
	// wallet's two-day safety margin. With every candidate too early, one real
	// mined block guarantees birthday reconstruction selects a different block.
	params.Birthday = time.Now().Add(7 * 24 * time.Hour)

	manager := h.NewWalletManager()
	loaded, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start wallet manager")
	require.Empty(h, loaded, "empty store loaded wallets")

	w, err := manager.Create(h.Context(), params)
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	firstInfo, err := w.Info(h.Context())
	require.NoError(h, err, "failed to query initial wallet info")
	require.Equal(
		h, params.Name, firstInfo.Name,
		"initial wallet info name mismatch",
	)

	birthdayBlock := firstInfo.BirthdayBlock
	require.NotEqual(
		h, waddrmgr.BlockStamp{}, birthdayBlock,
		"initial wallet did not initialize its birthday block",
	)

	// Mine through the real chain while the original wallet is active; the
	// harness waits for the wallet to synchronize to the new tip.
	h.MineBlocks(1)

	require.NoError(h, manager.Stop(), "failed to stop manager")
	_, err = w.Info(h.Context())
	require.ErrorIs(h, err, wallet.ErrWalletStopped,
		"stopped wallet accepted maintained access")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	manager = h.NewWalletManager()
	loaded, err = manager.Start(h.Context())
	require.NoError(h, err, "failed to reload wallet")
	require.Len(h, loaded, 1, "unexpected reloaded wallet count")
	reloaded := loaded[0]
	h.RegisterWallet(manager, reloaded)

	require.NotSame(h, w, reloaded, "reload returned the torn-down instance")
	// Legacy KVDB does not persist a wallet name across manager restarts.
	wantReloadedName := params.Name
	if *dbBackend != string(wallet.DBBackendSQLite) &&
		*dbBackend != string(wallet.DBBackendPostgres) {

		wantReloadedName = ""
	}

	reloadedInfo, err := reloaded.Info(h.Context())
	require.NoError(h, err, "failed to query reloaded wallet info")
	require.Equal(
		h, wantReloadedName, reloadedInfo.Name,
		"reloaded wallet info name mismatch",
	)
	require.Equal(
		h, birthdayBlock.Height, reloadedInfo.BirthdayBlock.Height,
		"reloaded wallet restored a different birthday block height",
	)
	require.Equal(
		h, birthdayBlock.Hash, reloadedInfo.BirthdayBlock.Hash,
		"reloaded wallet restored a different birthday block hash",
	)
	require.True(
		h, birthdayBlock.Timestamp.Equal(reloadedInfo.BirthdayBlock.Timestamp),
		"reloaded wallet restored the same birthday instant "+
			"with different timestamp location metadata",
	)
}

// testManagerCreateWatchOnly verifies that a watch-only wallet is created,
// starts, syncs like a spendable wallet, and stays watch-only across a reload
// from the durable store.
//
// The wallet is rootless: that is the one watch-only shape every backend can
// represent, and its keyspace arrives later as account-level xpub imports.
func testManagerCreateWatchOnly(h *bwtest.HarnessTest) {
	params := h.TestWalletParams()
	params.Mode = wallet.ModeShell
	params.WatchOnly = true

	manager := h.NewWalletManager()
	loaded, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start wallet manager")
	require.Empty(h, loaded, "empty store loaded wallets")

	w, err := manager.Create(h.Context(), params)
	require.NoError(h, err, "failed to create watch-only wallet")
	h.RegisterWallet(manager, w)

	h.AssertWalletSynced(w)

	require.True(h, w.IsWatchOnly(), "created wallet is not watch-only")

	// A watch-only wallet tracks the chain like any other wallet.
	h.MineBlocks(1)

	// Stop the aggregate, then reload from the durable store with a fresh
	// Manager.
	require.NoError(h, manager.Stop(), "failed to stop manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")

	manager = h.NewWalletManager()
	loaded, err = manager.Start(h.Context())
	require.NoError(h, err, "failed to reload watch-only wallet")
	require.Len(h, loaded, 1, "unexpected reloaded wallet count")
	reloaded := loaded[0]
	h.RegisterWallet(manager, reloaded)

	require.True(
		h, reloaded.IsWatchOnly(),
		"reloaded wallet lost its watch-only state",
	)
}

// testManagerLiveWatchReplay proves a fresh client restores both persisted
// address and outpoint watches for payments and external mempool spends.
func testManagerLiveWatchReplay(h *bwtest.HarnessTest) {
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("SPV does not deliver mempool transactions")
	}

	// Arrange: Persist an unused address and a funded output so reopening
	// must restore both kinds of watch from the store.
	manager := h.NewWalletManager()

	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	addr := h.NewWalletAddressOfType(w, waddrmgr.WitnessPubKey)

	// A key-path witness cannot reconstruct the receiving address, so
	// bitcoind must match this spend through its persisted outpoint watch.
	funding := h.FundWalletOfType(w, waddrmgr.TaprootPubKey, oneBTC)

	// Discard the source as well as the Manager: retained in-memory filters
	// would let this test pass without restoring persisted watches.
	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)
	h.UnlockWallet(w)

	// Keep outputs external as well, so only the outpoint watch can deliver
	// this spend. Sign locally, but broadcast outside the Wallet.
	external, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), h.NetParams(),
	)
	require.NoError(h, err, "failed to construct external address")

	script, err := txscript.PayToAddrScript(external)
	require.NoError(h, err, "failed to construct external script")

	tx := h.SignSpend(w, bwtest.SpendFixture{
		Inputs: funding.WalletOutpoints,
		Outputs: []wire.TxOut{
			{
				Value:    oneBTC - spendFee,
				PkScript: script,
			},
		},
	})

	paymentScript, err := txscript.PayToAddrScript(addr)
	require.NoError(h, err, "failed to construct payment script")

	// Act: Pay the persisted address and broadcast the external spend after
	// reopening. Neither transaction can be discovered by a mined block yet.
	payment := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: paymentScript,
	}, bwtest.MinerFeeRate)

	_, err = h.ChainClient.SendRawTransaction(tx, false)
	require.NoError(h, err, "failed to broadcast external spend")

	// Assert: Wait for asynchronous live delivery, then inspect the public
	// transaction state to prove both restored watches work before mining.
	err = wait.NoError(func() error {
		_, err := w.GetTx(h.Context(), *payment)
		return err
	}, pollTimeout)
	require.NoError(h, err, "persisted address missed unmined payment")

	received, err := w.GetTx(h.Context(), *payment)
	require.NoError(h, err, "failed to read received payment")
	require.Nil(h, received.Block, "payment was already confirmed")

	err = wait.NoError(func() error {
		_, err := w.GetTx(h.Context(), tx.TxHash())
		return err
	}, pollTimeout)
	require.NoError(h, err, "persisted outpoint missed unmined spend")

	spent, err := w.GetTx(h.Context(), tx.TxHash())
	require.NoError(h, err, "failed to read external spend")
	require.Nil(h, spent.Block, "spend was already confirmed")
	require.Negative(h, spent.Value, "external spend did not debit wallet")

	// Empty the shared miner's mempool so later cases start without these
	// transactions; confirmation behavior is covered by transaction tests.
	h.MineBlocksAndAssertNumTxns(1, 2)
}

// testManagerLiveWatchRecoveredSpend proves catch-up installs an outpoint
// absent from the startup snapshot before a future external mempool spend.
func testManagerLiveWatchRecoveredSpend(h *bwtest.HarnessTest) {
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("SPV does not deliver mempool transactions")
	}

	// Arrange: Persist only an address. Mining its payment while the Manager
	// is stopped makes its outpoint unavailable to initial watch restoration.
	manager := h.NewWalletManager()

	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	// Taproot prevents input-address matching from hiding a missing
	// outpoint watch when the recovered credit is spent by key path.
	addr := h.NewWalletAddressOfType(w, waddrmgr.TaprootPubKey)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(h, err, "failed to construct funding script")

	// Stop both consumers before mining, so only later block scanning can
	// discover the credit and install its outpoint watch.
	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	funding := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: script,
	}, bwtest.MinerFeeRate)
	fundingTx := h.AssertTxInMempool(*funding)
	fundingBlock := h.MineBlockWithTx(fundingTx)

	// A fresh source discards prior filters. Join catch-up before broadcasting
	// the spend so it exercises registration of the recovered credit.
	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	// The funding block must already exist at the source before watches
	// are installed; live block delivery would otherwise learn its outpoint.
	fundingHash := fundingBlock.BlockHash()
	err = wait.NoError(func() error {
		_, err := client.GetBlockHeader(&fundingHash)
		return err
	}, pollTimeout)
	require.NoError(h, err, "source did not receive funding block")

	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)
	h.UnlockWallet(w)

	// An external-only output prevents receiving-address matching from
	// compensating for a missing outpoint subscription.
	external, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), h.NetParams(),
	)
	require.NoError(h, err, "failed to construct external address")

	externalScript, err := txscript.PayToAddrScript(external)
	require.NoError(h, err, "failed to construct external script")

	// Select only the recovered output: another watched input could mask a
	// missing filter by independently causing the spend notification.
	var inputs []wire.OutPoint
	for i, output := range fundingTx.TxOut {
		if bytes.Equal(output.PkScript, script) {
			inputs = append(inputs, wire.OutPoint{
				Hash:  *funding,
				Index: uint32(i),
			})
		}
	}

	require.Len(h, inputs, 1, "expected exactly one recovered output")

	tx := h.SignSpend(w, bwtest.SpendFixture{
		Inputs: inputs,
		Outputs: []wire.TxOut{
			{
				Value:    oneBTC - spendFee,
				PkScript: externalScript,
			},
		},
	})

	// Act: Broadcast outside the Wallet so only native live delivery can
	// record this transaction; the sole input was discovered by catch-up.
	_, err = h.ChainClient.SendRawTransaction(tx, false)
	require.NoError(h, err, "failed to broadcast recovered-output spend")

	// Assert: Wait for asynchronous notification, then read the debit before
	// mining. This isolates the live watch installed by block catch-up.
	err = wait.NoError(func() error {
		_, err := w.GetTx(h.Context(), tx.TxHash())
		return err
	}, pollTimeout)
	require.NoError(h, err, "recovered outpoint missed unmined spend")

	spent, err := w.GetTx(h.Context(), tx.TxHash())
	require.NoError(h, err, "failed to read recovered-output spend")
	require.Nil(h, spent.Block, "spend was already confirmed")
	require.Negative(h, spent.Value, "external spend did not debit wallet")

	// Empty the shared miner's mempool so this spend cannot affect later
	// cases; the live-watch assertion above is complete before mining.
	h.MineBlockWithTx(tx)
}

// testManagerLiveWatchRecoveredAddress proves an unused child materialized
// during catch-up receives a future payment without a receiving API call.
func testManagerLiveWatchRecoveredAddress(h *bwtest.HarnessTest) {
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("SPV does not deliver mempool transactions")
	}

	// Arrange: Use the initial external child, then derive a higher child
	// solely from the public key so it is absent from persisted startup rows.
	manager := h.NewWalletManager()

	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)
	h.FundWalletOfType(w, waddrmgr.WitnessPubKey, oneBTC)

	// Derive without a receiving API: that API could register the child and
	// hide a missing registration after scan-time materialization.
	sel := wallet.NewAccountSelectorByName(
		waddrmgr.KeyScopeBIP0084, waddrmgr.DefaultAccountName,
	)
	account, err := w.GetAccount(h.Context(), sel)
	require.NoError(h, err, "failed to read account public key")

	xpub, err := hdkeychain.NewKeyFromString(string(account.PublicKey))
	require.NoError(h, err, "failed to parse account public key")

	branch, err := xpub.Derive(waddrmgr.ExternalBranch)
	require.NoError(h, err, "failed to derive external branch")

	// Child five lies within the harness recovery window. Its payment forces
	// the intervening unused child one to become a persisted receiving row.
	children := make([]address.Address, 0, 2)
	for _, index := range []uint32{1, 5} {
		child, err := branch.Derive(index)
		require.NoError(h, err, "failed to derive child %d", index)

		pubKey, err := child.ECPubKey()
		require.NoError(h, err, "failed to read child public key")

		addr, err := waddrmgr.WitnessPubKey.AddrFromPubKeyBytes(
			pubKey.SerializeCompressed(), h.NetParams(),
		)
		require.NoError(h, err, "failed to construct child address")

		children = append(children, addr)
	}

	script, err := txscript.PayToAddrScript(children[1])
	require.NoError(h, err, "failed to construct recovery payment script")

	// Mine while both consumers are stopped, then replace the source to
	// ensure materialization and registration come from subsequent scanning.
	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	downtime := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: script,
	}, bwtest.MinerFeeRate)
	h.MineBlockWithTx(h.AssertTxInMempool(*downtime))

	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)

	// Prepare the future payment only after catch-up has materialized its
	// address, without invoking any address API that could add its watch.
	script, err = txscript.PayToAddrScript(children[0])
	require.NoError(h, err, "failed to construct future payment script")

	// Act: Pay the unused child derived above; only the scan-time watch can
	// deliver this transaction before it is mined.
	future := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: script,
	}, bwtest.MinerFeeRate)

	// Assert: Wait for asynchronous delivery, then verify the recovered child
	// receives while the transaction is still unmined.
	err = wait.NoError(func() error {
		_, err := w.GetTx(h.Context(), *future)
		return err
	}, pollTimeout)
	require.NoError(h, err, "recovered address missed unmined payment")

	got, err := w.GetTx(h.Context(), *future)
	require.NoError(h, err, "failed to read future payment")
	require.Nil(h, got.Block, "payment was already confirmed")

	// Empty the shared miner's mempool so this payment cannot affect later
	// cases; the live-watch assertion above is complete before mining.
	h.MineBlockWithTx(h.AssertTxInMempool(*future))
}

// testManagerNeutrinoWatchReplay verifies that a fresh SPV notification client
// retains persisted address watches when processing new confirmed payments.
func testManagerNeutrinoWatchReplay(h *bwtest.HarnessTest) {
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); !ok {
		h.Skip("requires the SPV notification rescan")
	}

	// Arrange: Persist an unused address, then discard both consumers so
	// the reopened wallet cannot inherit an in-memory notification filter.
	manager := h.NewWalletManager()
	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	addr := h.NewWalletAddressOfType(w, waddrmgr.WitnessPubKey)

	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)

	// Join notification delivery for a new empty block as well as wallet
	// catch-up. Otherwise queued historical events could let catch-up find
	// the later payment and hide an empty notification filter.
	h.MineBlocks(1)
	tip, _ := h.GetBestBlock()
	source, ok := client.(*chain.NeutrinoClient)
	require.True(h, ok, "replacement client is not Neutrino")

	err = wait.NoError(func() error {
		stamp, err := source.BlockStamp()
		if err != nil {
			return err
		}

		if stamp.Hash != *tip {
			return fmt.Errorf("notification tip %v, want %v",
				stamp.Hash, tip)
		}

		return nil
	}, pollTimeout)
	require.NoError(h, err, "notification rescan missed preparation block")

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(h, err, "failed to construct payment script")

	// Act: Confirm a payment to the persisted address while the wallet is
	// already at the tip and relies on its normal block notification path.
	payment := h.SendOutput(&wire.TxOut{
		Value:    oneBTC,
		PkScript: script,
	}, bwtest.MinerFeeRate)
	h.MineBlockWithTx(h.AssertTxInMempool(*payment))

	// Assert: Mining joined wallet synchronization, so the confirmed payment
	// must already be visible; retrying this read could mask a skipped block.
	got, err := w.GetTx(h.Context(), *payment)
	require.NoError(h, err, "persisted address missed confirmed payment")
	require.NotNil(h, got.Block, "payment was not recorded as confirmed")
}

// testManagerConfirmedSpendAfterRestart proves a reopened wallet records the
// confirmed spend of a coin it held before the restart, when the spend pays
// nothing back to the wallet. Only the coin's outpoint can identify such a
// spend, so the chain source must be watching the outpoints the wallet held
// at startup, not only its addresses.
func testManagerConfirmedSpendAfterRestart(h *bwtest.HarnessTest) {
	// Arrange: Fund the wallet, then discard both consumers so the reopened
	// wallet cannot inherit an in-memory outpoint watch.
	manager := h.NewWalletManager()
	_, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to start manager")

	w, err := manager.Create(h.Context(), h.TestWalletParams())
	require.NoError(h, err, "failed to create wallet")
	h.RegisterWallet(manager, w)

	// Taproot key-path spends carry no public key in the witness, so input
	// address matching cannot stand in for the outpoint watch.
	funding := h.FundWalletOfType(w, waddrmgr.TaprootPubKey, oneBTC)

	require.NoError(h, manager.Stop(), "failed to stop initial manager")
	require.True(h, h.DeregisterWallet(w), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	h.ChainClient.Stop()

	client, cleanup, err := h.Backend.NewChainClient(h.Context())
	require.NoError(h, err, "failed to create fresh chain client")
	h.Cleanup(cleanup)
	h.ChainClient = client

	manager = h.NewWalletManager()
	wallets, err := manager.Start(h.Context())
	require.NoError(h, err, "failed to reopen manager")
	require.Len(h, wallets, 1, "unexpected reopened wallet count")

	w = wallets[0]
	h.RegisterWallet(manager, w)
	h.AssertWalletSynced(w)
	h.UnlockWallet(w)

	// Join live delivery with an empty block, so the spend below is seen
	// through the live path rather than through catch-up scanning.
	// MineBlocks already waits for every registered wallet to sync.
	h.MineBlocks(1)

	external, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), h.NetParams(),
	)
	require.NoError(h, err, "failed to construct external address")

	externalScript, err := txscript.PayToAddrScript(external)
	require.NoError(h, err, "failed to construct external script")

	tx := h.SignSpend(w, bwtest.SpendFixture{
		Inputs: funding.WalletOutpoints,
		Outputs: []wire.TxOut{
			{
				Value:    oneBTC - spendFee,
				PkScript: externalScript,
			},
		},
	})

	// Act: Broadcast outside the Wallet and confirm the spend, so only
	// block delivery of the watched outpoint can record it.
	// MineBlockWithTx already waits for the registered wallet to sync.
	_, err = h.ChainClient.SendRawTransaction(tx, false)
	require.NoError(h, err, "failed to broadcast external spend")
	h.MineBlockWithTx(h.AssertTxInMempool(tx.TxHash()))

	// Assert: The wallet recorded the spend as confirmed and no longer
	// offers the spent coin.
	spent, err := w.GetTx(h.Context(), tx.TxHash())
	require.NoError(h, err, "wallet missed confirmed external spend")
	require.NotNil(h, spent.Block, "spend was not recorded as confirmed")

	utxos, err := w.ListUnspent(h.Context(), wallet.UtxoQuery{
		MinConfs: 0, MaxConfs: math.MaxInt32,
	})
	require.NoError(h, err, "failed to list unspent outputs")

	for _, utxo := range utxos {
		for _, op := range funding.WalletOutpoints {
			require.NotEqual(h, op, utxo.OutPoint,
				"spent coin is still listed as unspent")
		}
	}
}

// testManagerMultiWalletIsolation verifies one Manager's Wallets share the
// chain tip but keep their own accounts, addresses, transactions and coins
// through an inter-Wallet payment and a fresh Manager over the same database.
// Every chain backend, including Neutrino, delivers the confirmed state it
// observes.
func testManagerMultiWalletIsolation(h *bwtest.HarnessTest) {
	//nolint:staticcheck // SA1019: kvdb remains a maintained test backend.
	if *dbBackend == string(wallet.DBBackendKVDB) {
		h.Skip("kvdb supports one Wallet per Manager")
	}

	// Arrange: Give two independently seeded Wallets one coin each through
	// the existing harness, which owns their cleanup and mined-tip readiness.
	ctx := h.Context()
	manager := h.NewWalletManager()
	_, err := manager.Start(ctx)
	require.NoError(h, err)
	firstParams := h.TestWalletParams()
	firstParams.Name += "-first"
	first, err := manager.Create(h.Context(), firstParams)
	require.NoError(h, err)
	h.RegisterWallet(manager, first)
	secondParams := h.TestWalletParams()
	secondParams.Name += "-second"
	second, err := manager.Create(h.Context(), secondParams)
	require.NoError(h, err)
	h.RegisterWallet(manager, second)

	addrType := waddrmgr.WitnessPubKey
	scope, err := addrType.KeyScope()
	require.NoError(h, err)
	firstFunding := h.FundWalletOfType(first, addrType, oneBTC)
	secondFunding := h.FundWalletOfType(second, addrType, oneBTC)
	_, firstFunded, _, err := txscript.ExtractPkScriptAddrs(
		firstFunding.Tx.TxOut[firstFunding.WalletOutpoints[0].Index].PkScript,
		h.NetParams(),
	)
	require.NoError(h, err)
	_, secondFunded, _, err := txscript.ExtractPkScriptAddrs(
		secondFunding.Tx.TxOut[secondFunding.WalletOutpoints[0].Index].PkScript,
		h.NetParams(),
	)
	require.NoError(h, err)
	receiving := h.NewWalletAddressOfType(second, addrType)
	script, err := txscript.PayToAddrScript(receiving)
	require.NoError(h, err)

	// Each Wallet also owns a named account with one address. Both Wallets
	// already hold an account named default, so equal names must still
	// resolve to each Wallet's own contents.
	h.UnlockWallet(first)
	h.UnlockWallet(second)

	_, err = first.NewAccount(
		ctx, wallet.NewAccountParams{Scope: scope, Name: "first savings"},
	)
	require.NoError(h, err)
	_, err = second.NewAccount(
		ctx, wallet.NewAccountParams{Scope: scope, Name: "second savings"},
	)
	require.NoError(h, err)
	firstSavings, err := first.NewAddress(
		ctx, wallet.NewAccountSelectorByName(scope, "first savings"), false,
	)
	require.NoError(h, err)
	secondSavings, err := second.NewAddress(
		ctx, wallet.NewAccountSelectorByName(scope, "second savings"), false,
	)
	require.NoError(h, err)

	// Spend the whole first coin less a known fee, so final ownership needs
	// no change/selection policy assertion and the second coin is a control.
	transfer := h.SignSpend(first, bwtest.SpendFixture{
		Inputs:  firstFunding.WalletOutpoints,
		Outputs: []wire.TxOut{{Value: oneBTC - spendFee, PkScript: script}},
	})

	// Act: Publish through the sender's public API, then let harness mining
	// synchronize both Wallets before querying their confirmed views directly.
	err = first.Broadcast(ctx, transfer, "")
	require.NoError(h, err)
	block := h.MineBlockWithTx(h.AssertTxInMempool(transfer.TxHash()))

	// Assert: Both Wallets place the transfer in the mined block.
	sent, err := first.GetTx(ctx, transfer.TxHash())
	require.NoError(h, err)
	require.Equal(h, block.BlockHash(), sent.Block.Hash)

	received, err := second.GetTx(ctx, transfer.TxHash())
	require.NoError(h, err)
	require.Equal(h, sent.Block, received.Block)

	// Each Wallet values the shared transfer from its own side, and its
	// history holds only its own funding.
	require.Equal(h, -btcutil.Amount(oneBTC), sent.Value)
	require.Equal(h, btcutil.Amount(oneBTC-spendFee), received.Value)

	txQuery := wallet.TxQuery{EndHeight: unminedHeight}
	firstHistory, err := first.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Len(h, firstHistory, 2)
	require.ElementsMatch(
		h, []chainhash.Hash{firstFunding.Tx.TxHash(), transfer.TxHash()},
		[]chainhash.Hash{firstHistory[0].Hash, firstHistory[1].Hash},
	)

	secondHistory, err := second.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Len(h, secondHistory, 2)
	require.ElementsMatch(
		h, []chainhash.Hash{secondFunding.Tx.TxHash(), transfer.TxHash()},
		[]chainhash.Hash{secondHistory[0].Hash, secondHistory[1].Hash},
	)

	// The first Wallet has no coin; the second keeps its funding and
	// receives the payment.
	query := wallet.UtxoQuery{
		MinConfs: 1,
		MaxConfs: maxConfsLimit,
	}
	firstCoins, err := first.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Empty(h, firstCoins)

	secondCoins, err := second.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Len(h, secondCoins, 2)
	require.ElementsMatch(
		h, []wire.OutPoint{
			secondFunding.WalletOutpoints[0], {Hash: transfer.TxHash()},
		},
		[]wire.OutPoint{secondCoins[0].OutPoint, secondCoins[1].OutPoint},
	)

	// Neither Wallet resolves the other's named-account address.
	_, err = getAddressMetadata(ctx, first, secondSavings.Addr)
	require.ErrorIs(h, err, wallet.ErrAddressNotFound)
	_, err = getAddressMetadata(ctx, second, firstSavings.Addr)
	require.ErrorIs(h, err, wallet.ErrAddressNotFound)

	// Each Wallet lists only its four canonical default accounts plus its
	// own named account.
	firstAccounts, err := first.ListAccounts(ctx)
	require.NoError(h, err)
	assertDefaultPlusNamedAccounts(h, firstAccounts, scope, "first savings")

	secondAccounts, err := second.ListAccounts(ctx)
	require.NoError(h, err)
	assertDefaultPlusNamedAccounts(
		h, secondAccounts, scope, "second savings",
	)

	// The shared default name lists exactly each Wallet's own addresses and
	// balances: the first Wallet's spent funding address, and the second
	// Wallet's funding and receiving addresses.
	defaultQuery := wallet.AddressQuery{
		AccountName:    waddrmgr.DefaultAccountName,
		AddrType:       &addrType,
		IncludeDetails: true,
	}

	firstInfo, err := getAddressMetadata(ctx, first, firstFunded[0])
	require.NoError(h, err)

	firstDefault, err := first.ListAddresses(ctx, defaultQuery)
	require.NoError(h, err)
	require.Equal(
		h, []wallet.AddressInfo{firstInfo}, firstDefault,
	)

	secondFundedInfo, err := getAddressMetadata(ctx, second, secondFunded[0])
	require.NoError(h, err)

	receivingInfo, err := getAddressMetadata(ctx, second, receiving)
	require.NoError(h, err)

	secondDefault, err := second.ListAddresses(ctx, defaultQuery)
	require.NoError(h, err)

	secondFundedInfo.Balance = oneBTC
	receivingInfo.Balance = oneBTC - spendFee
	require.ElementsMatch(h, []wallet.AddressInfo{
		secondFundedInfo, receivingInfo,
	}, secondDefault)

	// Act: Stop the Manager and start a fresh one over the same database.
	firstID, secondID := first.ID(), second.ID()

	require.NoError(h, manager.Stop())
	require.True(h, h.DeregisterWallet(first), "failed to deregister wallet")
	require.True(h, h.DeregisterWallet(second), "failed to deregister wallet")
	require.True(h, h.ReleaseManager(manager), "failed to release manager")
	manager = h.NewWalletManager()
	loaded, err := manager.Start(ctx)
	require.NoError(h, err)

	for _, w := range loaded {
		h.RegisterWallet(manager, w)
	}

	// Assert: Start returns both Wallets by durable identity, and each
	// reopened Wallet serves exactly the state it held before the stop.
	require.Len(h, loaded, 2)
	reopened := map[uint32]*wallet.Wallet{
		loaded[0].ID(): loaded[0],
		loaded[1].ID(): loaded[1],
	}
	require.ElementsMatch(
		h, []uint32{firstID, secondID},
		[]uint32{loaded[0].ID(), loaded[1].ID()},
	)
	first, second = reopened[firstID], reopened[secondID]

	reopenedHistory, err := first.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Equal(h, firstHistory, reopenedHistory)
	reopenedHistory, err = second.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Equal(h, secondHistory, reopenedHistory)

	reopenedCoins, err := first.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Equal(h, firstCoins, reopenedCoins)
	reopenedCoins, err = second.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Equal(h, secondCoins, reopenedCoins)

	reopenedAccounts, err := first.ListAccounts(ctx)
	require.NoError(h, err)
	require.Equal(h, firstAccounts, reopenedAccounts)
	reopenedAccounts, err = second.ListAccounts(ctx)
	require.NoError(h, err)
	require.Equal(h, secondAccounts, reopenedAccounts)

	reopenedAddresses, err := first.ListAddresses(ctx, defaultQuery)
	require.NoError(h, err)
	require.Equal(h, firstDefault, reopenedAddresses)
	reopenedAddresses, err = second.ListAddresses(ctx, defaultQuery)
	require.NoError(h, err)
	require.Equal(h, secondDefault, reopenedAddresses)

	// Each reopened Wallet still resolves its own named-account address, so
	// the other Wallet's refusal reflects isolation rather than a lost row.
	_, err = getAddressMetadata(ctx, first, firstSavings.Addr)
	require.NoError(h, err)
	_, err = getAddressMetadata(ctx, second, secondSavings.Addr)
	require.NoError(h, err)
	_, err = getAddressMetadata(ctx, first, secondSavings.Addr)
	require.ErrorIs(h, err, wallet.ErrAddressNotFound)
	_, err = getAddressMetadata(ctx, second, firstSavings.Addr)
	require.ErrorIs(h, err, wallet.ErrAddressNotFound)
}

// getAddressMetadata reads one address without using the balance calculation
// that the isolation case checks through ListAddresses.
func getAddressMetadata(ctx context.Context, w *wallet.Wallet,
	addr address.Address) (wallet.AddressInfo, error) {

	return w.GetAddressInfo(ctx, wallet.GetAddressInfoQuery{
		Addr:        addr,
		SkipBalance: true,
	})
}

// testManagerMultiWalletRescanIsolation verifies a historical Rescan in one
// Wallet leaves another Wallet under the same Manager live and isolated. While
// the scan is held, a live block reaches both Wallets; the scan itself never
// moves either Wallet's synced tip, and its recovered history stays with the
// Wallet that scanned it.
func testManagerMultiWalletRescanIsolation(h *bwtest.HarnessTest) {
	//nolint:staticcheck // SA1019: kvdb remains a maintained test backend.
	if *dbBackend == string(wallet.DBBackendKVDB) {
		h.Skip("kvdb supports one Wallet per Manager")
	}

	// Arrange: The hold wraps the chain client before the Manager hands it
	// to both Wallets. The scanner is a watch-only shell whose funded
	// account is imported only after its paying block, so only the Rescan
	// can credit it. The bystander owns an ordinary funded coin.
	ctx := h.Context()
	scanHold := h.HoldChainScan()
	manager := h.NewWalletManager()
	_, err := manager.Start(ctx)
	require.NoError(h, err)
	scannerParams := h.TestWalletParams()
	scannerParams.Name += "-scanner"
	scannerParams.Mode, scannerParams.WatchOnly = wallet.ModeShell, true
	scanner, err := manager.Create(h.Context(), scannerParams)
	require.NoError(h, err)
	h.RegisterWallet(manager, scanner)
	bystanderParams := h.TestWalletParams()
	bystanderParams.Name += "-bystander"
	bystander, err := manager.Create(h.Context(), bystanderParams)
	require.NoError(h, err)
	h.RegisterWallet(manager, bystander)

	addrType := waddrmgr.WitnessPubKey
	bystanderFunding := h.FundWalletOfType(bystander, addrType, oneBTC)
	target, history := h.FundUnimportedAccount(scanner, oneBTC)
	payment := history.WalletOutpoints[0]
	startHeight := uint32(history.BlockHeight - 1)

	// Capture each Wallet's live readiness and tip before historical work.
	scannerBefore, err := scanner.SyncInfo(ctx)
	require.NoError(h, err)
	bystanderBefore, err := bystander.SyncInfo(ctx)
	require.NoError(h, err)

	scannerEvents, cancelEvents, err := scanner.SubscribeTxns(ctx)
	require.NoError(h, err)

	defer cancelEvents()

	// Act: Start the scanner's Rescan and wait until its worker is held on
	// its first historical fetch, so the scan is provably in flight.
	scanHold.HoldAt(startHeight)
	err = scanner.Rescan(ctx, startHeight, []wallet.AccountSelector{target})
	require.NoError(h, err)
	scanHold.AssertEntered()

	// Assert: Entering historical work moves neither Wallet's public
	// synchronization state.
	scannerHeld, err := scanner.SyncInfo(ctx)
	require.NoError(h, err)
	require.Equal(h, scannerBefore, scannerHeld)

	bystanderHeld, err := bystander.SyncInfo(ctx)
	require.NoError(h, err)
	require.Equal(h, bystanderBefore, bystanderHeld)

	// Act: Mine a real live block paying the bystander while the scan is
	// still held. Mining returns once every registered Wallet, the held
	// scanner included, reports itself synced to that block.
	liveFunding := h.FundWalletOfType(bystander, addrType, twoBTC)

	// Assert: Both Wallets moved to the live block, and the bystander
	// recorded its payment there.
	bystanderLive, err := bystander.SyncInfo(ctx)
	require.NoError(h, err)
	require.True(h, bystanderLive.Synced)
	require.Equal(h, liveFunding.BlockHeight, bystanderLive.SyncedTo.Height)
	require.Equal(
		h, liveFunding.Block.BlockHash(), bystanderLive.SyncedTo.Hash,
	)

	scannerLive, err := scanner.SyncInfo(ctx)
	require.NoError(h, err)
	require.True(h, scannerLive.Synced)
	require.Equal(h, bystanderLive.SyncedTo, scannerLive.SyncedTo)

	received, err := bystander.GetTx(ctx, liveFunding.Tx.TxHash())
	require.NoError(h, err)
	require.Equal(h, liveFunding.BlockHeight, received.Block.Height)
	require.Equal(h, liveFunding.Block.BlockHash(), received.Block.Hash)

	// The held scan has committed nothing, and the bystander holds only
	// its own history and coins.
	_, err = scanner.GetTx(ctx, payment.Hash)
	require.ErrorIs(h, err, wallet.ErrTxNotFound)

	txQuery := wallet.TxQuery{EndHeight: unminedHeight}
	bystanderHistory, err := bystander.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Len(h, bystanderHistory, 2)
	require.ElementsMatch(h, []chainhash.Hash{
		bystanderFunding.Tx.TxHash(),
		liveFunding.Tx.TxHash(),
	}, []chainhash.Hash{
		bystanderHistory[0].Hash,
		bystanderHistory[1].Hash,
	})

	query := wallet.UtxoQuery{
		MinConfs: 1,
		MaxConfs: maxConfsLimit,
	}
	bystanderCoins, err := bystander.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Len(h, bystanderCoins, 2)
	require.ElementsMatch(h, []wire.OutPoint{
		bystanderFunding.WalletOutpoints[0],
		liveFunding.WalletOutpoints[0],
	}, []wire.OutPoint{
		bystanderCoins[0].OutPoint,
		bystanderCoins[1].OutPoint,
	})

	// Act: Release the scan. The scanner reports live readiness while it
	// rescans and its batches are readable before the scan ends, so wait
	// for the payment's confirmed event, which the Wallet sends only after
	// the whole scan, including its pass over the live block, completes.
	scanHold.Release()

	confirmed := h.ReceiveTxEvent(scannerEvents, payment.Hash, true)

	// Assert: The scanner recovered its payment in the historical block
	// and holds nothing else.
	require.Equal(h, history.BlockHeight, confirmed.Detail.Block.Height)
	require.Equal(h, history.Block.BlockHash(), confirmed.Detail.Block.Hash)

	scannerHistory, err := scanner.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Len(h, scannerHistory, 1)
	require.Equal(h, payment.Hash, scannerHistory[0].Hash)

	scannerCoins, err := scanner.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Len(h, scannerCoins, 1)
	require.Equal(h, payment, scannerCoins[0].OutPoint)
	require.Equal(h, btcutil.Amount(oneBTC), scannerCoins[0].Amount)

	// Finishing the scan moved neither Wallet past the live block, and the
	// bystander still holds exactly what it held before the release.
	scannerAfter, err := scanner.Info(ctx)
	require.NoError(h, err)
	require.Equal(h, bystanderLive.SyncedTo, scannerAfter.SyncedTo)

	// The bystander must stay ready at the same tip after the scan ends.
	bystanderAfter, err := bystander.SyncInfo(ctx)
	require.NoError(h, err)
	require.Equal(h, bystanderLive, bystanderAfter)

	_, err = bystander.GetTx(ctx, payment.Hash)
	require.ErrorIs(h, err, wallet.ErrTxNotFound)
	historyAfter, err := bystander.ListTxns(ctx, txQuery)
	require.NoError(h, err)
	require.Equal(h, bystanderHistory, historyAfter)

	coinsAfter, err := bystander.ListUnspent(ctx, query)
	require.NoError(h, err)
	require.Equal(h, bystanderCoins, coinsAfter)
}

// assertDefaultPlusNamedAccounts verifies that accounts holds the four
// canonical default accounts plus one named account in scope.
func assertDefaultPlusNamedAccounts(h *bwtest.HarnessTest,
	accounts []wallet.AccountInfo, scope waddrmgr.KeyScope, named string) {

	h.Helper()

	// Every default account shares the "default" name across key scopes,
	// so compare (KeyScope, AccountName) identities rather than bare names
	// to catch missing, duplicated, or leaked accounts independently of
	// row ordering and mutable fields.
	want := make(
		[]wallet.ScopedAccount, 0, len(waddrmgr.DefaultKeyScopes)+1,
	)
	for _, defaultScope := range waddrmgr.DefaultKeyScopes {
		want = append(want, wallet.ScopedAccount{
			KeyScope:    defaultScope,
			AccountName: waddrmgr.DefaultAccountName,
		})
	}

	want = append(want, wallet.ScopedAccount{
		KeyScope:    scope,
		AccountName: named,
	})

	got := make([]wallet.ScopedAccount, len(accounts))
	for i, acct := range accounts {
		got[i] = wallet.ScopedAccount{
			KeyScope:    acct.KeyScope,
			AccountName: acct.AccountName,
		}
	}

	require.ElementsMatch(h, want, got)
}
