// Wallet models one wallet process after a restart: the persisted Store
// (which survives the restart) plus the syncer's volatile state.
//
// File:line references for V0190 / VFIX are to wallet/wallet_syncer.go in
// the neutrino-spend-watch worktree (master has the same control flow; the
// fix only changes refreshLiveWatches 472-489 and chain/*). V0181 references
// are to .worktrees/old-v0181.
machine Wallet {
    var cs: machine;
    var version: Version;
    var threshold: int;
    var mutation: int;

    // Persisted Store.
    var stTx: map[int, int];          // tx id -> block height, -1 unmined
    var stBody: map[int, Tx];
    var stCredits: map[int, int];     // wallet outpoint -> creating tx
    var stClaims: map[int, set[int]]; // wallet outpoint -> spending txs
    var stBlocks: map[int, int];      // synced block hashes by height
    var syncedH: int;
    var syncedHash: int;

    // Volatile syncer state.
    var subOpen: bool;
    var subGen: int;
    var buf: seq[SubEv];
    var inLiveMode: bool;
    var waiting: bool;

    // Recovery-state outpoints during one catch-up batch (recovery.go).
    var scanWatch: set[int];

    start state Init {
        entry (cfg: WalletCfg) {
            cs = cfg.cs;
            version = cfg.version;
            threshold = cfg.threshold;
            mutation = cfg.mutation;
            send cs, eSetWallet, this;

            // Pre-restart Store: genesis (h0) and block 1 whose tx 1 paid
            // c0 (op 100) to W; SyncedTo = block 1.
            stBlocks[0] = 0;
            stBlocks[1] = 1;
            syncedH = 1;
            syncedHash = 1;
            ApplyTx(Tx1(), 1);
            if (cfg.preSpent) {
                // Block 2 (tx 2, spending c0) confirmed before the restart
                // and the wallet recorded it; SyncedTo = block 2.
                stBlocks[2] = 2;
                syncedH = 2;
                syncedHash = 2;
                ApplyTx(Tx2(), 2);
            }
            if (cfg.preUnminedSweep) {
                // A wallet-published sweep of c0 paying nothing back to
                // the wallet, still unconfirmed at shutdown.
                ApplyTx(Tx7(), -1);
            }

            if (version == V0181) {
                OldStart();
                goto Old;
            }

            // syncer.run -> initChainSync -> checkRollback (565-583).
            CheckRollback();
            send this, eStep;
            goto New;
        }
    }

    // ---------------------------------------------------------------
    // v0.19.0 / fix syncer.
    // ---------------------------------------------------------------
    state New {
        on eStep do {
            RunSyncStep();
        }

        // Subscription buffer. A retired subscription's events are dropped
        // (closeSubscription 360-372 swaps sub to nil and cancels it).
        on eSubEvent do (e: SubEv) {
            if (subOpen && e.gen == subGen) {
                buf += (sizeof(buf), e);
                if (waiting) {
                    waiting = false;
                    send this, eStep;
                }
            }
        }

        // Broadcast: the Store records the unmined tx, then publishTx
        // calls watchAddrs(ourAddrs) on the active subscription
        // (tx_publisher.go:963-975, wallet_syncer.go:418-439). W is the
        // only address and is already watched, so this is an Update that
        // adds nothing new; modeled for its interleaving.
        on eWalletPublish do (p: (d: machine, tx: Tx)) {
            ApplyTx(p.tx, -1);
            if (subOpen) {
                NotifyRescan(true, default(set[int]));
            }
            send p.d, ePublished;
        }

        on eQueryWallet do (d: machine) {
            send d, eWalletStatus, (idle = inLiveMode && waiting &&
                sizeof(buf) == 0, h = syncedH, hash = syncedHash,
                view = GetView(), version = version);
        }
    }

    // runSyncStep (950-984): catch up while not live, then serve one live
    // event per step.
    fun RunSyncStep() {
        var fin: bool;
        var e: SubEv;
        if (!inLiveMode) {
            fin = AdvanceChainSync();
            if (!fin) {
                send this, eStep;
                return;
            }
            inLiveMode = true;
        }
        if (sizeof(buf) > 0) {
            e = buf[0];
            buf -= (0);
            ProcessBlockEvent(e);
            send this, eStep;
            return;
        }
        // waitForEvent (2750-2765) blocks for the next event.
        waiting = true;
    }

    // advanceChainSync (2192-2241) and ensureSyncedAtTip (2247-2292).
    fun AdvanceChainSync(): bool {
        var best: Stamp;
        var gap: int;
        best = GetBest();
        if (syncedH >= best.h) {
            if (syncedH != best.h || syncedHash != best.hash) {
                // ErrStateChanged -> run returns an error -> runSyncLoop
                // (controller.go:261-312) reruns run: deferred
                // closeSubscription, then initChainSync -> checkRollback.
                Restart();
                return false;
            }
            if (!subOpen) {
                // Open the subscription, install watches, and return false
                // so one more tip check closes the handover window
                // (2257-2265).
                OpenSubscription();
                if (mutation == 1) {
                    return true;
                }
                return false;
            }
            return true;
        }
        gap = best.h - syncedH;
        if (gap > threshold) {
            // 2222-2225: retire the subscription for a large gap.
            CloseSub();
        }
        ScanBatch(best.h);
        return false;
    }

    // scanBatch (2316-2384) with scanBatchWithCFilters (1981-2063) and the
    // recovery filter (recovery.go:767-845).
    fun ScanBatch(bestH: int) {
        var blks: seq[Block];
        var rels: seq[seq[Tx]];
        var b: Block;
        var prev: int;
        // loadFullScanState: addresses + storeScanUnspent ->
        // ListOutputsToWatch (3187-3207).
        scanWatch = OutputsToWatch();
        blks = GetBlocks(syncedH + 1, bestH);
        if (sizeof(blks) == 0) {
            // ErrScanBatchEmpty (2352) -> run error -> rerun.
            Restart();
            return;
        }
        // verifyScanBatchContinuity -> checkRollback (2358-2360).
        prev = syncedHash;
        foreach (b in blks) {
            if (b.prev != prev) {
                CheckRollback();
                return;
            }
            prev = b.hash;
        }
        // A cfilter match is a superset of the scripts in the watch list;
        // full blocks are then filtered exactly, so model the exact filter.
        foreach (b in blks) {
            rels += (sizeof(rels), RecoveryFilter(b));
        }
        PutSyncBatch(blks, rels);
    }

    // RecoveryState.filterTx (recovery.go:798-845): spends of watched
    // outpoints (deleted), outputs paying watched addresses (added for
    // intra-block and intra-batch spends).
    fun RecoveryFilter(b: Block): seq[Tx] {
        var rel: seq[Tx];
        var tx: Tx;
        var op: int;
        var o: Out;
        var relevant: bool;
        foreach (tx in b.txs) {
            relevant = false;
            foreach (op in tx.spends) {
                if (op in scanWatch) {
                    relevant = true;
                    scanWatch -= (op);
                }
            }
            foreach (o in tx.outs) {
                if (o.wallet) {
                    relevant = true;
                    if (!(o.op in scanWatch)) {
                        scanWatch += (o.op);
                    }
                }
            }
            if (relevant) {
                rel += (sizeof(rel), tx);
            }
        }
        return rel;
    }

    // putSyncBatch (1353-1413).
    fun PutSyncBatch(blks: seq[Block], rels: seq[seq[Tx]]) {
        var e: SubEv;
        var pending: SubEv;
        var hasPending: bool;
        var anyTx: bool;
        var i: int;
        // checkForRollbackBeforeCommit (2704-2747): read at most one
        // buffered event. A disconnect is processed and the batch is
        // abandoned with ErrStateChanged (-> run error -> rerun).
        if (subOpen && sizeof(buf) > 0) {
            e = buf[0];
            buf -= (0);
            if (e.kind == 1) {
                ProcessBlockEvent(e);
                Restart();
                return;
            }
            pending = e;
            hasPending = true;
        }
        // ApplyScanBatch (1394): commit txs and advance SyncedTo.
        i = 0;
        while (i < sizeof(blks)) {
            ApplyTxs(rels[i], blks[i].height);
            stBlocks[blks[i].height] = blks[i].hash;
            if (sizeof(rels[i]) > 0) {
                anyTx = true;
            }
            i = i + 1;
        }
        syncedH = blks[sizeof(blks) - 1].height;
        syncedHash = blks[sizeof(blks) - 1].hash;
        // refreshWatches (1380-1388, 1407-1409): only with an open sub and
        // only when the batch committed horizons or transactions. In this
        // model horizons never change (one address).
        if (subOpen && anyTx && mutation != 2) {
            RefreshLiveWatches();
        }
        // Deferred processBlockEventBeforeSync (1366-1373, 2556-2588).
        if (hasPending) {
            BeforeSync(pending);
        }
    }

    // processBlockEventBeforeSync (2556-2588).
    fun BeforeSync(e: SubEv) {
        if (sizeof(e.relevant) == 0) {
            return;
        }
        if (e.blk.height > syncedH) {
            // Left for advanceChainSync (2572-2577): dropped.
            return;
        }
        Supplemental(e);
    }

    // processBlockEvent (2591-2616).
    fun ProcessBlockEvent(e: SubEv) {
        if (e.kind == 1) {
            // disconnectBlock (3698-3722): exit live mode and rewind any
            // non-canonical recorded history (reconcileDisconnect ->
            // findDisconnectFork -> applyDisconnect 3727-3796), abstracted
            // as checkRollback against the current main chain.
            inLiveMode = false;
            CheckRollback();
            return;
        }
        PutBlockNotifications(e);
    }

    // putBlockNotifications (1128-1181).
    fun PutBlockNotifications(e: SubEv) {
        if (e.blk.height > syncedH + 1) {
            inLiveMode = false;
            return;
        }
        if (e.blk.height == syncedH + 1) {
            if (e.blk.prev != syncedHash) {
                inLiveMode = false;
                return;
            }
            // applyStoreTxBatch with SyncedTo = block (1167): only the
            // client's RelevantTxs are recorded.
            ApplyTxs(e.relevant, e.blk.height);
            stBlocks[e.blk.height] = e.blk.hash;
            syncedH = e.blk.height;
            syncedHash = e.blk.hash;
            return;
        }
        if (e.blk.height == syncedH && e.blk.hash != syncedHash) {
            inLiveMode = false;
            return;
        }
        Supplemental(e);
    }

    // putSupplementalBlockMatches (1184-1203) + blockMatchesCheckpoint.
    fun Supplemental(e: SubEv) {
        if (sizeof(e.relevant) == 0) {
            return;
        }
        if (!(e.blk.height in stBlocks)) {
            return;
        }
        if (stBlocks[e.blk.height] != e.blk.hash) {
            return;
        }
        ApplyTxs(e.relevant, e.blk.height);
    }

    // openSubscription (377-413).
    fun OpenSubscription() {
        subGen = subGen + 1;
        subOpen = true;
        buf = default(seq[SubEv]);
        send cs, eSubscribe, subGen;
        receive {
            case eSubscribed: {}
        }
        RefreshLiveWatches();
        // NotifyBlocks (403): the rescan is already scanning -> no-op
        // (chain/neutrino.go:626-636).
    }

    // refreshLiveWatches (443-490): LoadWatchSet snapshot, WatchAddrs, then
    // WatchOutputs.
    fun RefreshLiveWatches() {
        var outs: set[int];
        outs = OutputsToWatch();
        // sub.WatchAddrs -> WatchAddrsFromTip -> NotifyReceived ->
        // notifyRescan(addrs, nil): starts the rescan at CS.BestBlock or
        // Updates it.
        NotifyRescan(true, default(set[int]));
        if (sizeof(outs) == 0) {
            return;
        }
        if (version == VFIX) {
            // sub.WatchOutputs -> watchOutputSpends -> notifyRescan(nil,
            // inputs) (chain/chain_events.go:299-303, neutrino.go:727-753).
            NotifyRescan(false, outs);
        }
        // V0190: sub.WatchOutputs -> NotifySpent no-op
        // (master chain/neutrino.go NotifySpent).
    }

    // closeSubscription (360-372).
    fun CloseSub() {
        inLiveMode = false;
        waiting = false;
        if (subOpen) {
            subOpen = false;
            buf = default(seq[SubEv]);
            send cs, eUnsubscribe;
        }
    }

    // run exits with an error; runSyncLoop reruns it after backoff:
    // deferred closeSubscription, initChainSync -> checkRollback.
    fun Restart() {
        CloseSub();
        CheckRollback();
    }

    // checkRollback (620-650): rewind to the highest recorded block that
    // is still on the main chain (a shorter branch cannot confirm a higher
    // tip).
    fun CheckRollback() {
        var mainc: seq[Block];
        var h: int;
        send cs, eGetMain;
        receive {
            case eMain: (m: seq[Block]) { mainc = m; }
        }
        h = syncedH;
        if (h > sizeof(mainc) - 1) {
            h = sizeof(mainc) - 1;
        }
        while (h > 0 && !((h in stBlocks) && stBlocks[h] == mainc[h].hash)) {
            h = h - 1;
        }
        if (h < syncedH) {
            Rewind(h);
            if (mutation == 3 && subOpen) {
                RefreshLiveWatches();
            }
        }
    }

    // ---------------------------------------------------------------
    // v0.18.1 wallet.
    // ---------------------------------------------------------------
    state Old {
        // handleChainNotifications (old wallet/chainntfns.go:28-175):
        // FilteredBlockConnected -> addRelevantTx for each RelevantTx,
        // BlockConnected -> connectBlock sets SyncedTo (252-277),
        // BlockDisconnected -> disconnectBlock rolls back if the stored
        // block matches (282-330).
        on eSubEvent do (e: SubEv) {
            if (e.gen != subGen) {
                return;
            }
            if (e.kind == 0) {
                ApplyTxs(e.relevant, e.blk.height);
                stBlocks[e.blk.height] = e.blk.hash;
                syncedH = e.blk.height;
                syncedHash = e.blk.hash;
            } else {
                if ((e.blk.height in stBlocks) &&
                    stBlocks[e.blk.height] == e.blk.hash) {
                    Rewind(e.blk.height - 1);
                }
            }
        }

        // Old publishTx: NotifyReceived(ourAddrs) (old wallet.go:4061).
        on eWalletPublish do (p: (d: machine, tx: Tx)) {
            ApplyTx(p.tx, -1);
            NotifyRescan(true, default(set[int]));
            send p.d, ePublished;
        }

        on eQueryWallet do (d: machine) {
            send d, eWalletStatus, (idle = true, h = syncedH,
                hash = syncedHash, view = GetView(), version = version);
        }
    }

    // Old syncWithChain (old wallet/wallet.go:401-581): roll back to the
    // main chain, NotifyBlocks, then rescanWithTarget(addrs,
    // OutputsToWatch, SyncedTo) -> chain/neutrino.go Rescan with
    // WatchInputs (old rescan.go:287-325, old neutrino.go:518-620).
    fun OldStart() {
        CheckRollback();
        subGen = 1;
        subOpen = true;
        send cs, eSubscribe, subGen;
        receive {
            case eSubscribed: {}
        }
        send cs, eNotifyRescan, (addrs = true, inputs = OutputsToWatch(),
            replace = true, startH = syncedH, startHash = syncedHash);
        receive {
            case eNotifyDone: {}
        }
    }

    // ---------------------------------------------------------------
    // Store helpers.
    // ---------------------------------------------------------------

    fun NotifyRescan(addrs: bool, inputs: set[int]) {
        send cs, eNotifyRescan, (addrs = addrs, inputs = inputs,
            replace = false, startH = 0, startHash = 0);
        receive {
            case eNotifyDone: {}
        }
    }

    fun GetBest(): Stamp {
        var s: Stamp;
        send cs, eGetBest;
        receive {
            case eBest: (b: Stamp) { s = b; }
        }
        return s;
    }

    fun GetBlocks(lo: int, hi: int): seq[Block] {
        var out: seq[Block];
        send cs, eGetBlocks, (lo = lo, hi = hi);
        receive {
            case eBlocks: (bs: seq[Block]) { out = bs; }
        }
        return out;
    }

    fun ApplyTxs(txs: seq[Tx], h: int) {
        var tx: Tx;
        foreach (tx in txs) {
            ApplyTx(tx, h);
        }
    }

    // ApplyTxBatch / CreateTx: record the tx (confirming an unmined one),
    // claims on wallet credits, and credits for outputs paying W.
    fun ApplyTx(tx: Tx, h: int) {
        var op: int;
        var o: Out;
        var claims: set[int];
        stTx[tx.id] = h;
        stBody[tx.id] = tx;
        foreach (op in tx.spends) {
            if (op in stCredits) {
                claims = default(set[int]);
                if (op in stClaims) {
                    claims = stClaims[op];
                }
                if (!(tx.id in claims)) {
                    claims += (tx.id);
                }
                stClaims[op] = claims;
            }
        }
        foreach (o in tx.outs) {
            if (o.wallet && !(o.op in stCredits)) {
                stCredits[o.op] = tx.id;
            }
        }
    }

    // Rewind: transactions above h become unmined (DisconnectBlock /
    // RewindWallet / old rollbackBlockHistory).
    fun Rewind(h: int) {
        var id: int;
        var hh: int;
        foreach (id in keys(stTx)) {
            if (stTx[id] > h) {
                stTx[id] = -1;
            }
        }
        foreach (hh in keys(stBlocks)) {
            if (hh > h) {
                stBlocks -= (hh);
            }
        }
        syncedH = h;
        syncedHash = stBlocks[h];
    }

    // outputs_to_watch (sqlite migrations/000007_utxos.up.sql:82-101,
    // kvdb wtxmgr OutputsToWatch tx.go:1231-1241): every credit except
    // one claimed by a confirmed spender; unconfirmed-claimed credits stay.
    fun OutputsToWatch(): set[int] {
        var out: set[int];
        var op: int;
        foreach (op in keys(stCredits)) {
            if (!ClaimedByMined(op)) {
                out += (op);
            }
        }
        return out;
    }

    fun ClaimedByMined(op: int): bool {
        var t: int;
        if (!(op in stClaims)) {
            return false;
        }
        foreach (t in stClaims[op]) {
            if (stTx[t] >= 0) {
                return true;
            }
        }
        return false;
    }

    fun GetView(): View {
        var v: View;
        var op: int;
        var t: int;
        foreach (op in keys(stCredits)) {
            if (stTx[stCredits[op]] >= 0) {
                v.credits += (op);
                if (op in stClaims) {
                    foreach (t in stClaims[op]) {
                        if (stTx[t] >= 0) {
                            v.spent[op] = t;
                        }
                    }
                }
            }
        }
        return v;
    }
}
