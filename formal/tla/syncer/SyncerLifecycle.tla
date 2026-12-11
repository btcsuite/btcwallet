--------------------------- MODULE SyncerLifecycle ---------------------------
(***************************************************************************)
(* The btcwallet syncer, its controller, and chain event delivery.        *)
(*                                                                         *)
(* A backend block tree with reorgs feeds a native notification queue,     *)
(* which the chain event stream publishes into one bounded subscription    *)
(* (split BlockEvents and MempoolTxns channels, or one ordered queue in    *)
(* the ablation).  The syncer state machine (runSyncStep, advanceChainSync,*)
(* the batch scan, ensureSyncedAtTip, waitForNextEvent, the disconnect     *)
(* path, the async account rescan) runs one goroutine; the controller      *)
(* either retries after backoff or stops the wallet for good.  The store   *)
(* is abstract: the wallet's committed block chain plus one mempool tx.    *)
(*                                                                         *)
(* Version = "master" is btcwallet be578bdda; "pr1629" is the sync-burst   *)
(* fix (a block buffer overflow takes the retry path).  See README.md for  *)
(* the code map.                                                           *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Version,        \* "master" or "pr1629"
    SplitChannels,  \* TRUE: BlockEvents and MempoolTxns are separate channels
    BufCap,         \* block buffer capacity (100 in the code)
    MemCap,         \* mempool buffer capacity (1000 in the code)
    Thresh,         \* syncStateSwitchThreshold (6 in the code)
    MaxHeight,      \* backend chain height bound
    MaxBlocks,      \* blocks ever mined, across all branches
    MaxReorgs,      \* tip disconnects
    MaxRestarts,    \* wallet process restarts
    MaxLag,         \* GetBestBlock answers that lag the tip by one block
    MaxRescans,     \* targeted account rescan requests
    MempoolTx,      \* model the mempool tx P and its confirmed conflict
    WatchInputs,    \* PR 1632: watch the foreign inputs of recorded unmined txs
    HealPass        \* PR 1631: the live-entry rebroadcast pass fails dead txs

ASSUME Version \in {"master", "pr1629"}

VARIABLES
    \* Backend.
    chain,      \* Seq of block ids, chain[h] is the block at height h
    minted,     \* minted[b] = [p |-> parent id, h |-> height, c |-> holds conflict]
    ntfnQ,      \* native notifications not yet published to subscribers
    reorgs, restarts, rescans, lagLeft,
    mState,     \* "none" | "sent": the mempool notification for P was emitted
    \* Subscription.
    sub,        \* "none" | "open" | "closed"
    subErr,     \* "none" | "full"
    blkQ,       \* BlockEvents buffer (and the single queue in the ablation)
    memQ,       \* MempoolTxns buffer
    \* Syncer and controller.
    pc,         \* "Init" | "Step" | "PreCommit" | "Commit" | "DrainR" |
                \* "DrainC" | "Backoff" | "Stopped"
    st,         \* "BackendSyncing" | "Syncing" | "Synced" | "Rescanning"
    live,       \* inLiveMode
    batch,      \* fetched catch-up batch awaiting commit
    \* Async account rescan.
    rs,         \* "none" | "run" | "res" | "fin"
    rsEndH, rsSafe, rsRes, rsStop, rsReq,
    \* Store.
    wchain,     \* committed synced blocks, wchain[h] at height h
    hasM,       \* P recorded unmined
    cVia,       \* how the committed conflict block arrived: "none" | "live" | "scan"
    \* History.
    t1, t1live, spurious, rcvd,
    rsDropped,  \* "no" | "overflow" | "retry": why a run exit cancelled
                \* an accepted account rescan
    \* Watch set (P spends a foreign outpoint F; its conflict C spends F too).
    pState,     \* store view of P: "none" | "live" | "dead" | "cfirst"
    watched,    \* F is registered on the chain client for this subscription
    regPending, \* P is committed and its F registration has not landed yet
    cPhase      \* where the latest C block was mined relative to P:
                \* "none" | "unseen" | "unregistered" | "unsubscribed" | "watched"

envVars == <<chain, minted, ntfnQ, reorgs, restarts, rescans, mState>>
subVars == <<sub, subErr, blkQ, memQ>>
synVars == <<pc, st, live, batch>>
rsVars  == <<rs, rsEndH, rsSafe, rsRes, rsStop, rsReq>>
stoVars == <<wchain, hasM, cVia>>
hisVars == <<t1, t1live, spurious, rcvd, rsDropped>>
wVars   == <<pState, watched, regPending, cPhase>>
vars == <<envVars, subVars, synVars, rsVars, stoVars, hisVars, lagLeft, wVars>>

-----------------------------------------------------------------------------
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
MaxOf(S) == CHOOSE x \in S : \A y \in S : x >= y

Tip(s) == IF s = <<>> THEN 0 ELSE s[Len(s)]
H(b) == IF b = 0 THEN 0 ELSE minted[b].h
Parent(b) == minted[b].p
OnChain(b) == b = 0 \/ (H(b) <= Len(chain) /\ chain[H(b)] = b)
InWallet(b) == H(b) <= Len(wchain) /\ (b = 0 \/ wchain[H(b)] = b)
HasC(s) == \E i \in 1..Len(s) : minted[s[i]].c
CNextVia(nw, via) ==
    IF ~HasC(nw) THEN "none" ELSE IF HasC(wchain) THEN cVia ELSE via

\* GetBestBlock: the tip, or (while the lag budget lasts) one block behind.
LagRange == IF lagLeft > 0 /\ Len(chain) > 0 THEN 0..Min(1, MaxLag) ELSE {0}
GBB(k) == [h |-> Len(chain) - k,
           b |-> IF Len(chain) - k = 0 THEN 0 ELSE chain[Len(chain) - k]]
UseLag(k) == lagLeft' = lagLeft - (IF k > 0 THEN 1 ELSE 0)

\* Highest height <= lim where the stored block is the backend's block.
ForkH(lim) == MaxOf({h \in 0..lim : h = 0 \/ chain[h] = wchain[h]})
RemovesOnChain(nw) == \E i \in (Len(nw) + 1)..Len(wchain) : OnChain(wchain[i])

\* checkRollback (wallet_syncer.go:617-729): rewind to the highest matching
\* height at or below min(syncedTo, GetBestBlock height).
RollbackTo(k) ==
    LET best == GBB(k)
        sh == Len(wchain)
    IN IF sh = 0 \/ (best.h >= sh /\ chain[sh] = wchain[sh])
       THEN wchain
       ELSE SubSeq(wchain, 1, ForkH(Min(sh, best.h)))

LiveReady(s) == s \in {"Synced", "Rescanning"}

-----------------------------------------------------------------------------
\* Store steps.  Each is one atomic store call; its effect on the tx graph
\* is the Lean tx-graph step function of the same name.

\* StoreApplyMempoolTx: processMempoolTx -> putTxNotifications.
\* With PR 1632, applyStoreTxBatch then registers P's inputs
\* (watchTxInputs), which lands in a later step (Register).  A P that
\* arrives after the store recorded C is rejected as a conflict.
StoreApplyMempoolTx ==
    /\ hasM' = TRUE
    /\ t1' = (t1 \/ HasC(wchain))
    /\ t1live' = (t1live \/ (HasC(wchain) /\ cVia = "live"))
    /\ IF pState = "none"
       THEN /\ pState' = "live"
            /\ regPending' = (WatchInputs /\ sub = "open")
       ELSE UNCHANGED <<pState, regPending>>
    /\ UNCHANGED <<watched, cPhase>>

\* StoreLearnConflict: a delivered C confirms against P (ADR 0018: P is
\* Replaced).  r is whether the filter selected C for this delivery.
LearnC(b, r) ==
    /\ pState' = IF minted[b].c /\ r
                 THEN CASE pState = "live" -> "dead"
                        [] pState = "none" -> "cfirst"
                        [] OTHER -> pState
                 ELSE pState
    /\ UNCHANGED <<watched, regPending, cPhase>>

\* The store's own watch set (ListOutputsToWatch / LoadWatchSet) holds F
\* exactly while P is a live unmined claim, with PR 1632.
StoreWatchesF == WatchInputs /\ pState = "live"

\* StoreRewind: DisconnectBlock to a proven fork (wallet_syncer.go:3767).
StoreRewind(nw) ==
    /\ wchain' = nw
    /\ cVia' = CNextVia(nw, "none")
    /\ spurious' = (spurious \/ RemovesOnChain(nw))

\* Disconnect event: disconnectBlock / reconcileDisconnect / applyDisconnect
\* (wallet_syncer.go:3695-3795) with GetBestBlock answer k.
DLet(b, k) ==
    LET src == GBB(k)
        sh == Len(wchain)
        st1 == IF Tip(wchain) # src.b THEN "Syncing" ELSE st
        canon == H(b) <= src.h /\ chain[H(b)] = b
        fork == ForkH(Min(Min(H(b) - 1, src.h), sh))
        \* DisconnectBlockWithOps (db/txstore_common.go:1990-2040): a block
        \* the Wallet never stored, or one still canonical, is a no-op.
        stored == H(b) <= sh /\ wchain[H(b)] = b
        nw == IF canon \/ ~stored THEN wchain ELSE SubSeq(wchain, 1, fork)
    IN [src |-> src, st1 |-> st1, canon |-> canon, fork |-> fork, nw |-> nw]

\* Everything but the sync state, which a caller may override.
ProcDCore(b, k) ==
    LET d == DLet(b, k) IN
    /\ UseLag(k)
    /\ live' = FALSE
    /\ StoreRewind(d.nw)
    /\ rsSafe' = IF ~d.canon /\ rs # "none" THEN Min(rsSafe, d.fork) ELSE rsSafe
    /\ UNCHANGED <<hasM, t1, t1live, rcvd>>

DSt(b, k) ==
    LET d == DLet(b, k) IN
    IF LiveReady(d.st1) /\ Tip(d.nw) # d.src.b THEN "Syncing" ELSE d.st1

ProcD(b, k) == ProcDCore(b, k) /\ st' = DSt(b, k) /\ UNCHANGED <<rsDropped, wVars>>

\* Connect event: putBlockNotifications (wallet_syncer.go:1125-1176).
ProcC(ev) ==
    LET b == ev.b
        sh == Len(wchain)
        nw == Append(wchain, b)
    IN /\ rcvd' = rcvd \cup {b}
       /\ IF H(b) = sh + 1 /\ Parent(b) = Tip(wchain)
          THEN \* StoreApplyBlock: applyStoreTxBatch with the next tip.
               /\ wchain' = nw /\ cVia' = CNextVia(nw, "live")
               /\ UNCHANGED live
               /\ LearnC(b, ev.r)
          ELSE /\ live' = IF H(b) > sh \/ (H(b) = sh /\ b # Tip(wchain))
                          THEN FALSE ELSE live
               /\ UNCHANGED <<wchain, cVia>>
               \* putSupplementalBlockMatches for a committed block.
               /\ IF InWallet(b) THEN LearnC(b, ev.r) ELSE UNCHANGED wVars
       /\ UNCHANGED <<st, rsSafe, spurious, hasM, t1, t1live, lagLeft,
                      rsDropped>>

\* processBlockEvent, or processBlockEventBeforeSync when bs: a connect
\* then only supplements heights at or below the tip, which the abstract
\* store does not track.
ProcEvent(ev, bs) ==
    CASE ev.t = "D" -> \E k \in LagRange : ProcD(ev.b, k)
      [] ev.t = "C" /\ bs ->
            /\ rcvd' = rcvd \cup {ev.b}
            /\ IF InWallet(ev.b) THEN LearnC(ev.b, ev.r) ELSE UNCHANGED wVars
            /\ UNCHANGED <<wchain, cVia, st, live, rsSafe, spurious, hasM,
                           t1, t1live, lagLeft, rsDropped>>
      [] ev.t = "C" -> ProcC(ev)
      [] ev.t = "M" ->
            /\ StoreApplyMempoolTx
            /\ UNCHANGED <<wchain, cVia, st, live, rsSafe, spurious, rcvd,
                           lagLeft, rsDropped>>

-----------------------------------------------------------------------------
\* run exits with an error (wallet_syncer.go:908-926): a retired
\* subscription becomes ErrEventSubscriptionClosed (handleSubClosed,
\* :2653), anything else is returned as is.  Deferred closeSubscription and
\* stopAccountRescan run, then runSyncLoop (controller.go:261-309) decides.
FatalOnClose == IF Version = "master" THEN TRUE ELSE subErr # "full"
Fail ==
    /\ pc' = IF sub = "closed" /\ FatalOnClose THEN "Stopped" ELSE "Backoff"
    /\ st' = "Syncing"
    /\ live' = FALSE
    /\ batch' = <<>>
    /\ sub' = "none" /\ subErr' = "none" /\ blkQ' = <<>> /\ memQ' = <<>>
    /\ rs' = "none" /\ rsStop' = FALSE
    /\ UNCHANGED <<rsEndH, rsSafe, rsRes, rsReq>>
    /\ rsDropped' = IF rs # "none" /\ ~rsStop /\ rsDropped = "no"
                    THEN IF sub = "closed" THEN "overflow" ELSE "retry"
                    ELSE rsDropped
    /\ watched' = FALSE
    /\ UNCHANGED <<pState, regPending, cPhase>>

-----------------------------------------------------------------------------
\* Environment.

\* Where a C block lands relative to P's life in the wallet.
MissPhase ==
    CASE watched -> "watched"
      [] pState = "none" -> "unseen"
      [] regPending -> "unregistered"
      [] OTHER -> "unsubscribed"

Mine ==
    /\ Len(minted) < MaxBlocks /\ Len(chain) < MaxHeight
    /\ \E c \in IF MempoolTx /\ ~HasC(chain) THEN {FALSE, TRUE} ELSE {FALSE} :
        LET n == Len(minted) + 1 IN
        /\ minted' = Append(minted, [p |-> Tip(chain), h |-> Len(chain) + 1,
                                     c |-> c])
        /\ chain' = Append(chain, n)
        /\ ntfnQ' = Append(ntfnQ, [t |-> "C", b |-> n, r |-> c /\ watched])
        /\ cPhase' = IF c THEN MissPhase ELSE cPhase
    /\ UNCHANGED <<reorgs, restarts, rescans, mState, subVars, synVars, rsVars,
                   stoVars, hisVars, lagLeft, pState, watched, regPending>>

DisconnectTip ==
    /\ reorgs < MaxReorgs /\ Len(chain) > 0
    /\ chain' = SubSeq(chain, 1, Len(chain) - 1)
    /\ ntfnQ' = Append(ntfnQ, [t |-> "D", b |-> Tip(chain), r |-> FALSE])
    /\ reorgs' = reorgs + 1
    /\ UNCHANGED <<minted, restarts, rescans, mState, subVars, synVars, rsVars,
                   stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* A reorg back onto a block the backend disconnected earlier.
Reconnect ==
    /\ Len(chain) < MaxHeight
    /\ \E b \in 1..Len(minted) :
        /\ Parent(b) = Tip(chain) /\ ~OnChain(b)
        /\ ~(minted[b].c /\ HasC(chain))
        /\ chain' = Append(chain, b)
        /\ ntfnQ' = Append(ntfnQ, [t |-> "C", b |-> b,
                                    r |-> minted[b].c /\ watched])
        /\ cPhase' = IF minted[b].c THEN MissPhase ELSE cPhase
    /\ UNCHANGED <<minted, reorgs, restarts, rescans, mState, subVars, synVars,
                   rsVars, stoVars, hisVars, lagLeft, pState, watched,
                   regPending>>

\* P enters the backend mempool while its conflict is unconfirmed.
MempoolArrive ==
    /\ MempoolTx /\ mState = "none" /\ ~HasC(chain)
    /\ mState' = "sent"
    /\ ntfnQ' = Append(ntfnQ, [t |-> "M", b |-> 0, r |-> FALSE])
    /\ UNCHANGED <<chain, minted, reorgs, restarts, rescans, subVars, synVars,
                   rsVars, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* chainEventStream.publish (chain/chain_events.go:845-859).
Publish ==
    /\ ntfnQ # <<>>
    /\ ntfnQ' = Tail(ntfnQ)
    /\ LET ev == Head(ntfnQ) IN
       IF sub # "open" THEN UNCHANGED subVars
       ELSE IF ev.t = "M"
       THEN \* sendMempoolTx (:770-782): best effort, drop when full.
            IF SplitChannels
            THEN /\ memQ' = IF Len(memQ) < MemCap THEN Append(memQ, ev) ELSE memQ
                 /\ UNCHANGED <<sub, subErr, blkQ>>
            ELSE /\ blkQ' = IF Len(blkQ) < BufCap THEN Append(blkQ, ev) ELSE blkQ
                 /\ UNCHANGED <<sub, subErr, memQ>>
       ELSE \* sendBlockEvent (:755-768): retire the subscriber when full.
            IF Len(blkQ) < BufCap
            THEN /\ blkQ' = Append(blkQ, ev) /\ UNCHANGED <<sub, subErr, memQ>>
            ELSE /\ sub' = "closed" /\ subErr' = "full"
                 /\ UNCHANGED <<blkQ, memQ>>
    /\ UNCHANGED <<chain, minted, reorgs, restarts, rescans, mState, synVars,
                   rsVars, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* Process restart (lnd restart).  Store and backend persist.
Restart ==
    /\ restarts < MaxRestarts
    /\ restarts' = restarts + 1
    /\ pc' = "Init" /\ st' = "BackendSyncing" /\ live' = FALSE /\ batch' = <<>>
    /\ sub' = "none" /\ subErr' = "none" /\ blkQ' = <<>> /\ memQ' = <<>>
    /\ rs' = "none" /\ rsStop' = FALSE /\ rsReq' = FALSE /\ rcvd' = {}
    /\ UNCHANGED <<chain, minted, ntfnQ, reorgs, rescans, mState, rsEndH, rsSafe,
                   rsRes, stoVars, t1, t1live, spurious, lagLeft, rsDropped>>
    /\ watched' = FALSE /\ UNCHANGED <<pState, regPending, cPhase>>

\* Wallet.Rescan admitted by submitRescanRequest only when Synced
\* (controller.go:808-813); scanReqChan holds one request.
RescanRequest ==
    /\ rescans < MaxRescans /\ ~rsReq /\ st = "Synced"
    /\ pc \notin {"Stopped", "Backoff"}
    /\ rsReq' = TRUE /\ rescans' = rescans + 1
    /\ UNCHANGED <<chain, minted, ntfnQ, reorgs, restarts, mState, subVars,
                   synVars, rs, rsEndH, rsSafe, rsRes, rsStop, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

Env == Mine \/ Reconnect \/ DisconnectTip \/ MempoolArrive \/ Restart \/ RescanRequest

-----------------------------------------------------------------------------
\* Syncer.

\* initChainSync (wallet_syncer.go:562-582): checkRollback.
InitSync ==
    /\ ~regPending
    /\ pc = "Init"
    /\ \E k \in LagRange :
        /\ UseLag(k)
        /\ StoreRewind(RollbackTo(k))
    /\ pc' = "Step" /\ st' = "BackendSyncing"
    /\ UNCHANGED <<envVars, subVars, live, batch, rsVars, hasM, t1, t1live,
                   rcvd, rsDropped>>
    /\ UNCHANGED wVars

\* advanceChainSync (wallet_syncer.go:2189-2241) entered from runSyncStep
\* (:947-980) whenever not in live mode.  Each disjunct is one outcome.
AdvBase(k) == /\ pc = "Step" /\ ~live /\ ~regPending /\ UseLag(k)

\* ensureSyncedAtTip (:2244-2290): tip mismatch is ErrStateChanged.
AdvTipMismatch ==
    \E k \in LagRange :
        LET best == GBB(k) IN
        /\ AdvBase(k)
        /\ Len(wchain) >= best.h
        /\ (Len(wchain) # best.h \/ Tip(wchain) # best.b \/ sub = "closed")
        /\ Fail
        /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd>>

\* ensureSyncedAtTip with no subscription: openSubscription (:377-416).
AdvOpenSub ==
    \E k \in LagRange :
        LET best == GBB(k) IN
        /\ AdvBase(k)
        /\ Len(wchain) = best.h /\ Tip(wchain) = best.b /\ sub = "none"
        /\ sub' = "open" /\ subErr' = "none" /\ blkQ' = <<>> /\ memQ' = <<>>
        /\ watched' = StoreWatchesF
        /\ UNCHANGED <<envVars, synVars, rsVars, stoVars, hisVars, pState,
                       regPending, cPhase>>

\* ensureSyncedAtTip success, then broadcastUnminedTxns (:1002) and
\* inLiveMode = true.
AdvSynced ==
    \E k \in LagRange :
        LET best == GBB(k) IN
        /\ AdvBase(k)
        /\ Len(wchain) = best.h /\ Tip(wchain) = best.b /\ sub = "open"
        /\ st' = IF rs # "none" THEN "Rescanning" ELSE "Synced"
        /\ live' = TRUE
        \* PR 1631: handleRebroadcast fails P when checkMempool reports its
        \* input F spent, i.e. C is confirmed on the backend chain.
        /\ pState' = IF HealPass /\ pState = "live" /\ HasC(chain)
                     THEN "dead" ELSE pState
        /\ UNCHANGED <<envVars, subVars, pc, batch, rsVars, stoVars, hisVars,
                       watched, regPending, cPhase>>

\* Behind: retire the subscription past the threshold (:2216-2222), fetch
\* the batch (scanBatch :2313) and check continuity against the tip.
AdvScan ==
    \E k \in LagRange :
        LET best == GBB(k)
            sh == Len(wchain)
            res == SubSeq(chain, sh + 1, best.h)
            closing == best.h - sh > Thresh
        IN
        /\ AdvBase(k)
        /\ sh < best.h
        /\ IF closing
           THEN /\ sub' = "none" /\ subErr' = "none" /\ blkQ' = <<>>
                /\ memQ' = <<>> /\ st' = "Syncing" /\ watched' = FALSE
           ELSE UNCHANGED <<subVars, st, watched>>
        /\ UNCHANGED <<pState, regPending, cPhase>>
        /\ IF Parent(res[1]) = Tip(wchain)
           THEN /\ batch' = res /\ pc' = "PreCommit"
                /\ UNCHANGED <<stoVars, spurious>>
           ELSE \* verifyScanBatchContinuity failed: checkRollback.
                /\ StoreRewind(RollbackTo(k)) /\ UNCHANGED <<pc, batch, hasM>>
        /\ UNCHANGED <<envVars, live, rsVars, t1, t1live, rcvd, rsDropped>>

\* checkForRollbackBeforeCommit (:2701-2745).
PreCommitClosed ==
    /\ ~regPending
    /\ pc = "PreCommit" /\ sub = "closed"
    /\ Fail
    /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd, lagLeft>>

PreCommitClear ==
    /\ ~regPending
    /\ pc = "PreCommit" /\ (sub = "none" \/ (sub = "open" /\ blkQ = <<>>))
    /\ pc' = "Commit"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsVars, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

\* A queued connect is held and applied before-sync after the commit, which
\* never advances the tip; a queued disconnect is applied and aborts the
\* batch with ErrStateChanged; in the single-queue ablation a mempool tx at
\* the head is applied in order.
PreCommitEvent ==
    /\ ~regPending
    /\ pc = "PreCommit" /\ sub = "open" /\ blkQ # <<>>
    /\ LET ev == Head(blkQ) IN
       CASE ev.t = "C" ->
              /\ blkQ' = Tail(blkQ)
              /\ rcvd' = rcvd \cup {ev.b} /\ pc' = "Commit"
              /\ UNCHANGED <<st, live, batch, rsVars, stoVars, t1, t1live,
                             spurious, lagLeft, sub, subErr, memQ, rsDropped,
                             wVars>>
         [] ev.t = "M" ->
              /\ blkQ' = Tail(blkQ)
              /\ StoreApplyMempoolTx /\ pc' = "Commit"
              /\ UNCHANGED <<st, live, batch, rsVars, wchain, cVia, spurious,
                             rcvd, lagLeft, sub, subErr, memQ, rsDropped>>
         [] ev.t = "D" ->
              \E k \in LagRange :
                \* The disconnect is applied, then run exits with
                \* ErrStateChanged on an open subscription: plain retry.
                /\ ProcDCore(ev.b, k)
                /\ st' = "Syncing" /\ pc' = "Backoff" /\ batch' = <<>>
                /\ sub' = "none" /\ subErr' = "none" /\ blkQ' = <<>>
                /\ memQ' = <<>> /\ rs' = "none" /\ rsStop' = FALSE
                /\ UNCHANGED <<rsEndH, rsReq, rsRes>>
                /\ rsDropped' = IF rs # "none" /\ ~rsStop /\ rsDropped = "no"
                                THEN "retry" ELSE rsDropped
                /\ watched' = FALSE
                /\ UNCHANGED <<pState, regPending, cPhase>>
    /\ UNCHANGED envVars

\* putSyncBatch -> StoreApplyBatch (ApplyScanBatch, :1350-1410).  A
\* committed relevant tx with a live subscription clears readiness.
CommitBatch ==
    /\ ~regPending
    /\ pc = "Commit"
    /\ LET nw == wchain \o batch IN
       /\ wchain' = nw /\ cVia' = CNextVia(nw, "scan")
       /\ st' = IF sub # "none" /\ HasC(batch) THEN "Syncing" ELSE st
       /\ pState' = IF HasC(batch) /\ StoreWatchesF THEN "dead" ELSE pState
    /\ UNCHANGED <<watched, regPending, cPhase>>
    /\ pc' = "Step" /\ batch' = <<>>
    /\ UNCHANGED <<envVars, subVars, live, rsVars, hasM, hisVars, lagLeft>>

\* waitForEvent (:2747-2764): a retired subscription fails closed first.
WaitClosed ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "closed"
    /\ Fail
    /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd, lagLeft>>

\* waitForNextEvent's select (:2766-2817), block event case.
WaitBlock ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ blkQ # <<>>
    /\ blkQ' = Tail(blkQ)
    /\ ProcEvent(Head(blkQ), FALSE)
    /\ UNCHANGED <<envVars, sub, subErr, memQ, pc, batch, rs, rsEndH, rsRes,
                   rsStop, rsReq>>

\* Mempool case (processMempoolTx :2616-2639).
WaitMem ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ memQ # <<>>
    /\ memQ' = Tail(memQ)
    /\ StoreApplyMempoolTx
    /\ UNCHANGED <<envVars, sub, subErr, blkQ, synVars, rsVars, wchain, cVia,
                   spurious, rcvd, lagLeft, rsDropped>>

\* Scan request case: handleScanReq (:2674) -> handleAccountRescan
\* (account_rescan.go:279-305).  The request starts at height 1.
WaitScanReq ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ rs = "none" /\ rsReq
    /\ rsReq' = FALSE
    /\ IF st \in {"Syncing", "Rescanning"}
       THEN UNCHANGED <<st, live, rs, rsEndH, rsSafe, rsStop>>
       ELSE IF Len(wchain) < 1
       THEN /\ live' = FALSE /\ st' = "Syncing"
            /\ UNCHANGED <<rs, rsEndH, rsSafe, rsStop>>
       ELSE /\ st' = "Rescanning" /\ rs' = "run" /\ rsEndH' = Len(wchain)
            /\ rsSafe' = Len(wchain) /\ rsStop' = FALSE /\ UNCHANGED live
    /\ UNCHANGED <<envVars, subVars, pc, batch, rsRes, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* Rescan result case: handleAccountRescanResult (account_rescan.go:311-347).
WaitRsRes ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ rs = "res"
    /\ IF rsStop
       THEN /\ rs' = "fin" /\ UNCHANGED <<pc, st>>
       ELSE IF rsRes = 0
       THEN \* Worker error: finishAccountRescanErr (:559).
            /\ rs' = "none" /\ UNCHANGED pc
            /\ st' = IF st = "Rescanning" THEN "Synced" ELSE st
       ELSE /\ pc' = "DrainR" /\ UNCHANGED <<rs, st>>
    /\ UNCHANGED <<envVars, subVars, live, batch, rsEndH, rsSafe, rsRes, rsStop,
                   rsReq, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* Rescan worker closed its results: completeAccountRescan (:443-509).
WaitRsFin ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ rs = "fin"
    /\ IF rsStop
       THEN /\ rs' = "none" /\ rsStop' = FALSE /\ UNCHANGED pc
            /\ st' = IF st = "Rescanning" THEN "Synced" ELSE st
       ELSE /\ pc' = "DrainC" /\ UNCHANGED <<rs, rsStop, st>>
    /\ UNCHANGED <<envVars, subVars, live, batch, rsEndH, rsSafe, rsRes, rsReq,
                   stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* drainBlockEvents (account_rescan.go:601-636).
DrainClosed ==
    /\ ~regPending
    /\ pc \in {"DrainR", "DrainC"} /\ sub = "closed"
    /\ Fail
    /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd, lagLeft>>

DrainOne ==
    /\ ~regPending
    /\ pc \in {"DrainR", "DrainC"} /\ sub = "open" /\ blkQ # <<>>
    /\ blkQ' = Tail(blkQ)
    /\ ProcEvent(Head(blkQ), st = "Syncing")
    /\ UNCHANGED <<envVars, sub, subErr, memQ, pc, batch, rs, rsEndH, rsRes,
                   rsStop, rsReq>>

\* verifyAccountRescanBlockCanonical (:353-400), then
\* commitAccountRescanBatch (:513-555) or cancelAccountRescan (:136).
DrainDoneR ==
    /\ ~regPending
    /\ pc = "DrainR" /\ sub = "open" /\ blkQ = <<>>
    /\ LET h == H(rsRes) IN
       rsStop' = ~(h <= Len(wchain) /\ wchain[h] = rsRes)
    /\ rs' = "fin" /\ pc' = "Step"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsEndH, rsSafe, rsRes,
                   rsReq, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* nextTailStart (:423-441): tail pass or Rescanning -> Synced.
DrainDoneC ==
    /\ ~regPending
    /\ pc = "DrainC" /\ sub = "open" /\ blkQ = <<>>
    /\ IF Max(1, rsSafe + 1) <= Len(wchain)
       THEN /\ rs' = "run" /\ rsEndH' = Len(wchain) /\ rsSafe' = Len(wchain)
            /\ UNCHANGED st
       ELSE /\ rs' = "none" /\ UNCHANGED <<rsEndH, rsSafe>>
            /\ st' = IF st = "Rescanning" THEN "Synced" ELSE st
    /\ pc' = "Step" /\ rsStop' = FALSE
    /\ UNCHANGED <<envVars, subVars, live, batch, rsRes, rsReq, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

\* runSyncLoop backoff, then a fresh run (controller.go:296-308).
Backoff ==
    /\ ~regPending
    /\ pc = "Backoff"
    /\ pc' = "Init"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsVars, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

\* watchTxInputs -> WatchOutputs -> NotifySpent: the chain client's filter
\* holds F from here on.  The syncer goroutine is inside applyStoreTxBatch
\* until this returns, so no other syncer step runs in between.  A retired
\* subscription fails the registration; the next sync step then exits.
Register ==
    /\ regPending
    /\ regPending' = FALSE
    /\ watched' = (sub = "open")
    /\ UNCHANGED <<envVars, subVars, synVars, rsVars, stoVars, hisVars, lagLeft,
                   pState, cPhase>>

SyncerNext ==
    \/ InitSync \/ AdvTipMismatch \/ AdvOpenSub \/ AdvSynced \/ AdvScan
    \/ PreCommitClosed \/ PreCommitClear \/ PreCommitEvent \/ CommitBatch
    \/ WaitClosed \/ WaitBlock \/ WaitMem \/ WaitScanReq \/ WaitRsRes
    \/ WaitRsFin \/ DrainClosed \/ DrainOne \/ DrainDoneR \/ DrainDoneC
    \/ Backoff \/ Register

\* The account rescan worker (runAccountRescanLoop, account_rescan.go:154):
\* one batch, ending at the block the backend has at rsEndH (0: fetch error).
RsWorker ==
    /\ rs = "run"
    /\ rs' = "res"
    /\ rsRes' = IF rsEndH <= Len(chain) THEN chain[rsEndH] ELSE 0
    /\ UNCHANGED <<envVars, subVars, synVars, rsEndH, rsSafe, rsStop, rsReq,
                   stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

-----------------------------------------------------------------------------
Init ==
    /\ chain = <<>> /\ minted = <<>> /\ ntfnQ = <<>>
    /\ reorgs = 0 /\ restarts = 0 /\ rescans = 0 /\ lagLeft = MaxLag
    /\ mState = "none"
    /\ sub = "none" /\ subErr = "none" /\ blkQ = <<>> /\ memQ = <<>>
    /\ pc = "Init" /\ st = "BackendSyncing" /\ live = FALSE /\ batch = <<>>
    /\ rs = "none" /\ rsEndH = 0 /\ rsSafe = 0 /\ rsRes = 0 /\ rsStop = FALSE
    /\ rsReq = FALSE
    /\ wchain = <<>> /\ hasM = FALSE /\ cVia = "none"
    /\ t1 = FALSE /\ t1live = FALSE /\ spurious = FALSE /\ rcvd = {}
    /\ rsDropped = "no"
    /\ pState = "none" /\ watched = FALSE /\ regPending = FALSE
    /\ cPhase = "none"

Next == Env \/ Publish \/ SyncerNext \/ RsWorker

Spec == Init /\ [][Next]_vars
        /\ WF_vars(SyncerNext) /\ WF_vars(Publish) /\ WF_vars(RsWorker)

-----------------------------------------------------------------------------
\* Properties.

Event == [t : {"C", "D", "M"}, b : 0..MaxBlocks, r : BOOLEAN]
TypeOK ==
    /\ chain \in Seq(1..MaxBlocks) /\ Len(chain) <= MaxHeight
    /\ wchain \in Seq(1..MaxBlocks)
    /\ ntfnQ \in Seq(Event) /\ blkQ \in Seq(Event) /\ memQ \in Seq(Event)
    /\ Len(blkQ) <= BufCap /\ Len(memQ) <= MemCap
    /\ sub \in {"none", "open", "closed"} /\ subErr \in {"none", "full"}
    /\ pc \in {"Init", "Step", "PreCommit", "Commit", "DrainR", "DrainC",
               "Backoff", "Stopped"}
    /\ st \in {"BackendSyncing", "Syncing", "Synced", "Rescanning"}
    /\ live \in BOOLEAN /\ rs \in {"none", "run", "res", "fin"}
    /\ live => sub # "none"

\* The syncer has nothing to do: live, subscribed, every notification
\* delivered and drained, no rescan work.
Idle ==
    /\ pc = "Step" /\ live /\ sub = "open"
    /\ ntfnQ = <<>> /\ blkQ = <<>> /\ memQ = <<>>
    /\ rs = "none" /\ ~rsReq

\* S1. The store is a parent-linked chain from genesis: every commit
\* extends the committed tip, so it is a branch the backend once had.
WalletChainLinked ==
    \A i \in 1..Len(wchain) :
        /\ H(wchain[i]) = i
        /\ Parent(wchain[i]) = IF i = 1 THEN 0 ELSE wchain[i - 1]

\* S2. Idle implies Synced at the backend tip.
IdleSyncedAtTip == Idle => (st = "Synced" /\ Tip(wchain) = Tip(chain))

\* S3. Idle and on a branch the backend still has (no stale tip with no
\* disconnect left to deliver).
IdleTipOnChain == Idle => OnChain(Tip(wchain))

\* S4. Idle and Synced never leaves out a block the syncer already
\* received a connect event for and that is still on the chain.
SyncedNotBehindReceived ==
    (Idle /\ st = "Synced") => \A b \in rcvd : OnChain(b) => InWallet(b)

\* S5. A rewind never removes a block that is on the backend's chain.
NoSpuriousRewind == ~spurious

\* A2. An accepted account rescan is never cancelled by a run exit, and
\* in particular not by an ordinary retry (anything but an overflow).
NoRescanDropped == rsDropped = "no"
NoRescanDroppedOnRetry == rsDropped # "retry"

\* O1/O2. Ordering: P is never recorded unmined after the store committed
\* a block confirming its conflict (any path / conflict via a live event).
NoStaleMempoolApply == ~t1
NoStaleMempoolApplyLive == ~t1live

\* A2. Synced is never reported while a catch-up batch is being committed.
SyncedNotCatchingUp == st = "Synced" => pc \notin {"PreCommit", "Commit"}
\* A2. At the tip in live mode, transactions can be created.
AtTipAvailable ==
    (pc = "Step" /\ live /\ Tip(wchain) = Tip(chain)) => st = "Synced"

\* W1. Delivery covers the watch set: the store never commits a block that
\* confirms C while it still holds P as a live claim (C filtered out).
Phantom == pState = "live" /\ HasC(wchain)
NoPhantom == ~Phantom
\* W2/W3. The same, restricted to C blocks mined after P was recorded but
\* before its registration landed / after P was seen at all.
NoPhantomUnregistered == Phantom => cPhase # "unregistered"
NoPhantomUnseen == Phantom => cPhase # "unseen"
\* W4. Live-mode entry heals: right after AdvSynced there is no phantom.
HealOnLiveEntry == [][(~live /\ live') => ~Phantom']_vars
\* W5. Eventually healed.
EventuallyHealed == []<>(~Phantom)

\* L1. The wallet is never stopped for good (stated generically).
NotPermanentlyStopped == []<>(pc # "Stopped")
\* L2. With the backend eventually quiet, the wallet ends Synced at the tip
\* (covers convergence after every reorg).
EventuallySyncedAtTip ==
    <>[](st = "Synced" /\ Tip(wchain) = Tip(chain) /\ pc # "Stopped")
\* L3. Transactions can always be created again eventually.
AlwaysEventuallyAvailable == []<>(st = "Synced")
=============================================================================
