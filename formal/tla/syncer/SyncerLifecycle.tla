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
(* fix (a block buffer overflow takes the retry path).                     *)
(*                                                                         *)
(* The file reads top to bottom: constants and state, helpers, the store   *)
(* steps (each one atomic call, the Lean step mapped in README.md),        *)
(* the controller's error policy, the environment (backend and stream),    *)
(* the syncer actions in the order a run takes them, and the properties.  *)
(* Every action names the code it models as file:line.  Paths are         *)
(* relative to the btcwallet root, lines are on master be578bdda unless a  *)
(* PR branch is named.  README.md has the same map as a table.            *)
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
\* Helpers.
\*
\* Blocks are numbered in mint order and keep their id across reorgs, so a
\* chain is a sequence of ids and a block's height and parent never
\* change.  Tip(s) is the last id (0 for genesis), OnChain(b) asks the
\* backend, InWallet(b) asks the store.  HasC(s) holds when some block of s
\* confirms C, the conflict of the mempool tx P.  CNextVia tracks whether
\* the store first learned of a C block from a live event or from a scan,
\* which separates the T1 shape (live) from the catch-up shape.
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

\* GetBestBlock (chain.Interface; bitcoind_client.go:188 and the btcd
\* client read the node's tip over RPC, neutrino.go:245 reads
\* CS.BestBlock).  The answer is the tip, or, while the lag budget MaxLag
\* lasts, one block behind it.  The honest configs set MaxLag = 0, which
\* is what btcd and bitcoind do; the lag is the DST's hypothetical bestLag.
\* Every action that calls GetBestBlock picks k from LagRange and spends
\* budget through UseLag(k).
LagRange == IF lagLeft > 0 /\ Len(chain) > 0 THEN 0..Min(1, MaxLag) ELSE {0}
GBB(k) == [h |-> Len(chain) - k,
           b |-> IF Len(chain) - k = 0 THEN 0 ELSE chain[Len(chain) - k]]
UseLag(k) == lagLeft' = lagLeft - (IF k > 0 THEN 1 ELSE 0)

\* ForkH(lim) is the highest height at or below lim where the stored block
\* is the backend's block (the fork point findDisconnectFork and
\* checkRollbackBatch search for).  RemovesOnChain(nw) holds when rewinding
\* the store to nw would delete a block that is on the backend's chain,
\* which is what NoSpuriousRewind forbids.
ForkH(lim) == MaxOf({h \in 0..lim : h = 0 \/ chain[h] = wchain[h]})
RemovesOnChain(nw) == \E i \in (Len(nw) + 1)..Len(wchain) : OnChain(wchain[i])

\* RollbackTo(k) is the store chain after checkRollback
\* (wallet_syncer.go:617-729), which runs on every run start (initChainSync)
\* and when a scanned batch does not link to the stored tip.  If the stored
\* tip is still the backend's block at that height, nothing changes.
\* Otherwise it rewinds to the highest matching height at or below
\* min(syncedTo, GetBestBlock height).  With a lagging answer the second
\* bound is below the true tip, so canonical blocks can go (finding L3).
RollbackTo(k) ==
    LET best == GBB(k)
        sh == Len(wchain)
    IN IF sh = 0 \/ (best.h >= sh /\ chain[sh] = wchain[sh])
       THEN wchain
       ELSE SubSeq(wchain, 1, ForkH(Min(sh, best.h)))

\* The two states in which the syncer may sit in live mode at the tip.
LiveReady(s) == s \in {"Synced", "Rescanning"}

-----------------------------------------------------------------------------
\* Store steps.
\*
\* The store is abstract: wchain is the committed chain of synced blocks
\* (the synced-to tip is its last element), hasM records P as unmined, and
\* pState is the store's view of P.  Each store step below is one atomic
\* store call; its effect on the tx graph is the Lean tx-graph step
\* function mapped to it in README.md.  This model fixes when and in what order
\* the calls happen; the Lean model fixes what each call does.

\* StoreApplyMempoolTx: an unconfirmed insert.  processMempoolTx
\* (wallet_syncer.go:2616-2639) calls putTxNotifications, which records P
\* unmined.  The history flags t1 and t1live note that the store already
\* held a C block when P arrived, which is the T1 ordering shape.  With
\* PR 1632 (branch unmined-input-watch), applyStoreTxBatch then calls
\* watchTxInputs (wallet_syncer.go:516, called at :1499) to register P's
\* foreign input F; the registration lands in a later step, Register, so
\* the step sets regPending.  A P that arrives after the store learned C
\* is rejected as a conflict (ADR 0018), so pState stays as it was.
StoreApplyMempoolTx ==
    /\ hasM' = TRUE
    /\ t1' = (t1 \/ HasC(wchain))
    /\ t1live' = (t1live \/ (HasC(wchain) /\ cVia = "live"))
    /\ IF pState = "none"
       THEN /\ pState' = "live"
            /\ regPending' = (WatchInputs /\ sub = "open")
       ELSE UNCHANGED <<pState, regPending>>
    /\ UNCHANGED <<watched, cPhase>>

\* StoreLearnConflict: a delivered block that holds C confirms against P
\* (ADR 0018: P becomes Replaced, here "dead").  If P was never recorded,
\* the store remembers C first ("cfirst") and rejects P later.  r is
\* whether the chain client's filter selected C for this delivery; a block
\* delivered with r = FALSE carries no C, and the store learns nothing.
LearnC(b, r) ==
    /\ pState' = IF minted[b].c /\ r
                 THEN CASE pState = "live" -> "dead"
                        [] pState = "none" -> "cfirst"
                        [] OTHER -> pState
                 ELSE pState
    /\ UNCHANGED <<watched, regPending, cPhase>>

\* StoreWatchesF: the store's own watch set (ListOutputsToWatch,
\* LoadWatchSet) holds F exactly while P is a live unmined claim, and only
\* with PR 1632.  Catch-up scans and new subscriptions read this set.
StoreWatchesF == WatchInputs /\ pState = "live"

\* StoreRewind: DisconnectBlock (wallet_syncer.go:3781) rewinds the store
\* to a proven fork, through store DisconnectBlockWithOps
\* (db/txstore_common.go:1990-2134).  spurious records a rewind that
\* deleted a block still on the backend's chain.
StoreRewind(nw) ==
    /\ wchain' = nw
    /\ cVia' = CNextVia(nw, "none")
    /\ spurious' = (spurious \/ RemovesOnChain(nw))

\* A disconnect event for block b, with GetBestBlock answer k.
\* disconnectBlock (wallet_syncer.go:3695-3721) reads the source tip and
\* moves to Syncing if the stored tip differs from it; reconcileDisconnect
\* (:3724-3764) and findDisconnectFork (:3454-3519) find the fork below b;
\* applyDisconnect (:3767-3795) rewinds.  DLet computes the pieces once:
\* src is the source tip, st1 the state after the first check, canon
\* whether b is back on the chain, fork the rewind height, nw the result.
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

\* ProcDCore is the disconnect's effect on everything but the sync state,
\* since the pre-commit path forces Syncing instead.  Any disconnect exits
\* live mode.  An account rescan in flight lowers its safe height to the
\* fork (recordAccountRescanReorg, account_rescan.go:403-418).  DSt is the
\* state the ordinary path leaves: Syncing whenever the store tip is not
\* the source tip afterwards (reconcileDisconnect, wallet_syncer.go:3749).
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

\* A connect event in live mode: putBlockNotifications
\* (wallet_syncer.go:1125-1176).  A block at the next height whose parent
\* is the stored tip is applied (StoreApplyBlock, :1158-1165) and keeps
\* live mode.  A block further ahead is dropped and exits live mode
\* (:1142-1146), as does a sibling of the tip (:1158-1162); the next
\* advanceChainSync catches up.  A block the store already holds gets its
\* supplemental matches (putSupplementalBlockMatches), which may carry C.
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

\* ProcEvent dispatches one event: processBlockEvent
\* (wallet_syncer.go:2588-2611) in live mode, or, when bs holds,
\* processBlockEventBeforeSync (:2553-2586), used while Syncing.  Before
\* sync a connect only supplements heights at or below the tip and drops
\* anything above it (:2575-2577), so it never advances the store tip.  A
\* mempool event (only in the single-queue ablation does it share the
\* block queue) is the StoreApplyMempoolTx step.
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
\* The controller's error policy.
\*
\* Fail is the run exiting with an error (wallet_syncer.go:908-926).  A
\* retired subscription becomes ErrEventSubscriptionClosed
\* (handleSubClosed, :2653-2671); anything else (ErrStateChanged, RPC
\* errors) is returned as is.  The deferred closeSubscription (:893) and
\* stopAccountRescan (:896) run, which clears the subscription, the
\* chain client's watches and any accepted rescan.  Then runSyncLoop
\* (controller.go:261-309) decides: ErrEventSubscriptionClosed sends the
\* wallet to fatalStopChan (:290-302), anything else to waitForBackoff
\* (:307-312) and a fresh run.  FatalOnClose is the one place the two
\* versions differ: master stops on every closed subscription, PR 1629
\* excludes chain.ErrEventSubscriptionBufferFull, so an overflow retries.
\* rsDropped records that a run exit cancelled an accepted rescan, and
\* whether the exit was an overflow or an ordinary retry.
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
\* Environment: the backend and the chain event stream.
\*
\* These actions have no fairness and are bounded (MaxBlocks, MaxHeight,
\* MaxReorgs, MaxRestarts, MaxRescans), so every behavior ends with a
\* quiet backend.  The backend appends a native notification to ntfnQ
\* whenever its chain changes; Publish later hands the head to the
\* current subscription, which is where order and loss are decided
\* (chain/chain_events.go:784-823 keeps per-subscriber order).

\* MissPhase classifies a newly mined C block by where P is in its life in
\* the wallet: not yet recorded ("unseen"), recorded with the registration
\* of F still pending ("unregistered"), recorded with no subscription to
\* watch it ("unsubscribed"), or watched.  NoPhantomUnseen and
\* NoPhantomUnregistered use it to say which window a phantom came from.
MissPhase ==
    CASE watched -> "watched"
      [] pState = "none" -> "unseen"
      [] regPending -> "unregistered"
      [] OTHER -> "unsubscribed"

\* Mine: the backend extends its tip with a fresh block.  While no block
\* on the chain confirms C, the new block may be the one that does.  The
\* chain client filters the block when it is connected, reading the watch
\* set as of now: r = c /\ watched (filterBlock,
\* chain/bitcoind_client.go:1282).  A C block mined while F is not watched
\* is delivered without C, and no later step redelivers it.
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

\* DisconnectTip: the backend disconnects its tip (the first half of a
\* reorg) and emits a disconnect notification.
DisconnectTip ==
    /\ reorgs < MaxReorgs /\ Len(chain) > 0
    /\ chain' = SubSeq(chain, 1, Len(chain) - 1)
    /\ ntfnQ' = Append(ntfnQ, [t |-> "D", b |-> Tip(chain), r |-> FALSE])
    /\ reorgs' = reorgs + 1
    /\ UNCHANGED <<minted, restarts, rescans, mState, subVars, synVars, rsVars,
                   stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* Reconnect: a reorg back onto a block the backend disconnected earlier,
\* so the same block id reaches the wallet twice.  The filter is applied
\* again at reconnect time.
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

\* MempoolArrive: P enters the backend mempool while its conflict is
\* unconfirmed, and the client emits its notification once
\* (publishMempoolTx, chain/chain_events.go:826-842).
MempoolArrive ==
    /\ MempoolTx /\ mState = "none" /\ ~HasC(chain)
    /\ mState' = "sent"
    /\ ntfnQ' = Append(ntfnQ, [t |-> "M", b |-> 0, r |-> FALSE])
    /\ UNCHANGED <<chain, minted, reorgs, restarts, rescans, subVars, synVars,
                   rsVars, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* Publish: chainEventStream.publish (chain/chain_events.go:845-859)
\* delivers the head notification to the current subscription.  With no
\* open subscription it is lost.  A block event that finds the block
\* buffer full retires the subscriber with ErrEventSubscriptionBufferFull
\* (sendBlockEvent, :755-768); l.close (:327-335) keeps the buffered items
\* readable.  A mempool event that finds its buffer full is dropped
\* (sendMempoolTx, :770-782).  SplitChannels selects separate BlockEvents
\* and MempoolTxns buffers (the code) or one ordered queue (the ablation).
\* Publish is weakly fair.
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

\* Restart: the wallet process restarts (an lnd restart).  The store and
\* the backend persist; the subscription, the chain client's watches, the
\* syncer's memory and any rescan are gone, and the run starts over at
\* initChainSync.
Restart ==
    /\ restarts < MaxRestarts
    /\ restarts' = restarts + 1
    /\ pc' = "Init" /\ st' = "BackendSyncing" /\ live' = FALSE /\ batch' = <<>>
    /\ sub' = "none" /\ subErr' = "none" /\ blkQ' = <<>> /\ memQ' = <<>>
    /\ rs' = "none" /\ rsStop' = FALSE /\ rsReq' = FALSE /\ rcvd' = {}
    /\ UNCHANGED <<chain, minted, ntfnQ, reorgs, rescans, mState, rsEndH, rsSafe,
                   rsRes, stoVars, t1, t1live, spurious, lagLeft, rsDropped>>
    /\ watched' = FALSE /\ UNCHANGED <<pState, regPending, cPhase>>

\* RescanRequest: a caller's Wallet.Rescan, admitted by
\* submitRescanRequest only when validateSynced passes, i.e. exactly
\* Synced (controller.go:808-813, state.go:280-297).  scanReqChan holds
\* one request, rsReq.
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
\* The syncer.
\*
\* One goroutine runs run (wallet_syncer.go:890-926), whose loop calls
\* runSyncStep (:947-980).  pc says where it is: Init (run start), Step
\* (the top of the loop), PreCommit and Commit (a catch-up batch), DrainR
\* and DrainC (draining block events for the rescan worker), Backoff, and
\* Stopped.  Each action below is the code between two blocking points,
\* taken as one atomic step.  All syncer actions together are weakly fair.
\*
\* Every action but Register requires ~regPending: while the PR 1632
\* registration is in flight the goroutine is still inside
\* applyStoreTxBatch and takes no other step, though the backend runs on.

\* InitSync: run start.  initChainSync (wallet_syncer.go:562-582) sets
\* BackendSyncing and calls checkRollback, which rewinds the store if its
\* tip is no longer on the backend's chain.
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

\* Outside live mode, runSyncStep (wallet_syncer.go:947-980) calls
\* advanceChainSync (:2189-2241), which reads GetBestBlock once and either
\* catches up (AdvScan) or, when the store is at the answer, runs
\* ensureSyncedAtTip (:2244-2290).  The next four actions are its
\* outcomes; AdvBase is their shared guard.
AdvBase(k) == /\ pc = "Step" /\ ~live /\ ~regPending /\ UseLag(k)

\* AdvTipMismatch: ensureSyncedAtTip's final tip check fails, or the
\* subscription it holds has been retired.  A tip that moved is
\* ErrStateChanged (:2248-2253); a retired subscription is
\* ErrEventSubscriptionClosed (:2264-2270).  Either way the run fails,
\* and on master the second one stops the wallet (finding A1).
AdvTipMismatch ==
    \E k \in LagRange :
        LET best == GBB(k) IN
        /\ AdvBase(k)
        /\ Len(wchain) >= best.h
        /\ (Len(wchain) # best.h \/ Tip(wchain) # best.b \/ sub = "closed")
        /\ Fail
        /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd>>

\* AdvOpenSub: at the tip with no subscription, ensureSyncedAtTip
\* (:2253-2263) calls openSubscription (:377-416) and returns false, so
\* the next step re-checks the tip.  The new subscription loads the
\* store's watch set (refreshLiveWatches), so watched becomes
\* StoreWatchesF.  Notifications the client queued before this point
\* reach the new subscription, which is how A1's overflow happens here.
AdvOpenSub ==
    \E k \in LagRange :
        LET best == GBB(k) IN
        /\ AdvBase(k)
        /\ Len(wchain) = best.h /\ Tip(wchain) = best.b /\ sub = "none"
        /\ sub' = "open" /\ subErr' = "none" /\ blkQ' = <<>> /\ memQ' = <<>>
        /\ watched' = StoreWatchesF
        /\ UNCHANGED <<envVars, synVars, rsVars, stoVars, hisVars, pState,
                       regPending, cPhase>>

\* AdvSynced: ensureSyncedAtTip succeeds (:2272-2287): the store is at
\* the tip and the subscription is open, so the state becomes Synced (or
\* Rescanning with a rescan in flight).  runSyncStep then calls
\* broadcastUnminedTxns (:969) and sets inLiveMode (:974).  With PR 1631
\* (branch unmined-missing-inputs) that rebroadcast is the heal pass:
\* handleRebroadcast (tx_publisher.go:120-175) sees checkMempool report F
\* spent (isMissingInputsErr, :162) and invalidates P
\* (invalidateDeadUnminedTx, :524).  It runs only here, at live-mode entry.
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

\* AdvScan: the store is behind the GetBestBlock answer.  A gap above
\* syncStateSwitchThreshold retires the subscription and sets Syncing
\* (:2219-2222); a smaller gap keeps both, so a Synced wallet stays
\* Synced while it catches up (finding SyncedNotCatchingUp).  scanBatch
\* (:2313-2381) fetches the missing blocks and verifyScanBatchContinuity
\* (:2355) checks the first one links to the stored tip; if it does not,
\* checkRollback rewinds instead.  The batch matches against the store's
\* own watch set at scan time.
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

\* putSyncBatch (:1355) calls checkForRollbackBeforeCommit (:2701-2745)
\* before the commit: one non-blocking read of the block channel.  The
\* next three actions are its outcomes.  PreCommitClosed: the subscription
\* was retired, so the run fails.
PreCommitClosed ==
    /\ ~regPending
    /\ pc = "PreCommit" /\ sub = "closed"
    /\ Fail
    /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd, lagLeft>>

\* PreCommitClear: nothing is waiting (or there is no subscription), so
\* the commit goes ahead.
PreCommitClear ==
    /\ ~regPending
    /\ pc = "PreCommit" /\ (sub = "none" \/ (sub = "open" /\ blkQ = <<>>))
    /\ pc' = "Commit"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsVars, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

\* PreCommitEvent: one event was waiting.  A connect is held and applied
\* after the commit by processBlockEventBeforeSync, which never advances
\* the tip and drops anything above it (finding L2 needs this).  A
\* disconnect is applied and aborts the batch with ErrStateChanged, which
\* is a plain retry.  In the single-queue ablation a mempool tx at the
\* head is applied in order.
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

\* CommitBatch: putSyncBatch (:1378-1406) commits the batch through
\* ApplyScanBatch (:1391), the StoreApplyBatch step.  A batch with relevant
\* transactions while subscribed sets Syncing until the watches are
\* refreshed (:1383).  The batch learns C whenever the store's watch set
\* holds F, since the scan matched against it.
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

\* In live mode runSyncStep blocks in waitForNextEvent (:2766-2817).  The
\* next five actions are its select cases.  WaitClosed: waitForEvent
\* (:2747-2764) checks for a retired subscription first and fails closed
\* (handleSubClosed, :2653-2671) even if block events are still buffered.
WaitClosed ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "closed"
    /\ Fail
    /\ UNCHANGED <<envVars, stoVars, t1, t1live, spurious, rcvd, lagLeft>>

\* WaitBlock: the block event case (:2784-2789), processBlockEvent.
WaitBlock ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ blkQ # <<>>
    /\ blkQ' = Tail(blkQ)
    /\ ProcEvent(Head(blkQ), FALSE)
    /\ UNCHANGED <<envVars, sub, subErr, memQ, pc, batch, rs, rsEndH, rsRes,
                   rsStop, rsReq>>

\* WaitMem: the mempool case (:2791-2796), processMempoolTx
\* (:2616-2639).  With split channels this case and WaitBlock race, and
\* Go's select picks either, so a block published after P's notification
\* can be applied first (finding T1).
WaitMem ==
    /\ ~regPending
    /\ pc = "Step" /\ live /\ sub = "open" /\ memQ # <<>>
    /\ memQ' = Tail(memQ)
    /\ StoreApplyMempoolTx
    /\ UNCHANGED <<envVars, sub, subErr, blkQ, synVars, rsVars, wchain, cVia,
                   spurious, rcvd, lagLeft, rsDropped>>

\* WaitScanReq: the scan request case (:2808-2809).  handleScanReq
\* (:2674-2696) starts no rescan while Syncing or Rescanning, exits live
\* mode and sets Syncing when the store is empty, and otherwise
\* handleAccountRescan (account_rescan.go:279-305) sets Rescanning and
\* starts the worker up to the current tip.  The model's request starts
\* at height 1.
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

\* WaitRsRes: a rescan result arrives, handleAccountRescanResult
\* (account_rescan.go:311-347).  A stopped rescan just finishes; a worker
\* error (rsRes = 0) ends it through finishAccountRescanErr (:559); a
\* batch first drains pending block events (DrainR).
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

\* WaitRsFin: the worker closed its results, completeAccountRescan
\* (account_rescan.go:443-509).  A stopped rescan returns to Synced; a
\* completed one drains block events (DrainC) before deciding on a tail.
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

\* drainBlockEvents (account_rescan.go:601-636) applies every buffered
\* block event before a rescan batch commits, so the batch is checked
\* against an up-to-date store.  DrainClosed fails on a retired
\* subscription; DrainOne applies one event, before-sync when Syncing.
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

\* DrainDoneR: the drain is done; verifyAccountRescanBlockCanonical
\* (account_rescan.go:353-400) checks the batch's end block against the
\* store, then commitAccountRescanBatch (:513-555) or, if a reorg made it
\* stale, cancelAccountRescan (:136-150).
DrainDoneR ==
    /\ ~regPending
    /\ pc = "DrainR" /\ sub = "open" /\ blkQ = <<>>
    /\ LET h == H(rsRes) IN
       rsStop' = ~(h <= Len(wchain) /\ wchain[h] = rsRes)
    /\ rs' = "fin" /\ pc' = "Step"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsEndH, rsSafe, rsRes,
                   rsReq, stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

\* DrainDoneC: after the final drain, nextTailStart
\* (account_rescan.go:423-441) starts a tail pass over blocks a reorg
\* touched since the safe height, or the rescan ends and Rescanning
\* becomes Synced.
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

\* Backoff: runSyncLoop waits (waitForBackoff, controller.go:330-354) and
\* starts a fresh run.
Backoff ==
    /\ ~regPending
    /\ pc = "Backoff"
    /\ pc' = "Init"
    /\ UNCHANGED <<envVars, subVars, st, live, batch, rsVars, stoVars, hisVars,
                   lagLeft>>
    /\ UNCHANGED wVars

\* Register (PR 1632): watchTxInputs (wallet_syncer.go:516 on
\* unmined-input-watch) calls WatchOutputs, which reaches NotifySpent
\* (chain/bitcoind_client.go:403); the client's filter holds F once
\* updateWatchedFilters (:1516) returns.  This is the separate step whose
\* gap from the commit is the "unregistered" window.  The syncer
\* goroutine is inside applyStoreTxBatch until it returns, so no other
\* syncer step runs in between.  A retired subscription fails the
\* registration; the next sync step then exits.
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

\* RsWorker: the account rescan worker, a separate goroutine
\* (startAccountRescan, account_rescan.go:87-116; runAccountRescanLoop,
\* :154-190).  It scans one batch ending at the block the backend has at
\* rsEndH, or reports a fetch error (0) if the backend is now shorter.  It
\* is weakly fair.
RsWorker ==
    /\ rs = "run"
    /\ rs' = "res"
    /\ rsRes' = IF rsEndH <= Len(chain) THEN chain[rsEndH] ELSE 0
    /\ UNCHANGED <<envVars, subVars, synVars, rsEndH, rsSafe, rsStop, rsReq,
                   stoVars, hisVars, lagLeft>>
    /\ UNCHANGED wVars

-----------------------------------------------------------------------------
\* The initial state is an empty backend and an empty wallet at genesis,
\* about to start its first run.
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

\* Fairness: the syncer (as one process), Publish and the rescan worker
\* are weakly fair; the environment is not.  With the environment bounded
\* and the lag budget finite, every fair behavior ends with a quiet,
\* honest backend, which is the assumption the liveness properties use.
Next == Env \/ Publish \/ SyncerNext \/ RsWorker

Spec == Init /\ [][Next]_vars
        /\ WF_vars(SyncerNext) /\ WF_vars(Publish) /\ WF_vars(RsWorker)

-----------------------------------------------------------------------------
\* Properties.
\*
\* All are stated generically: none names the overflow, the lag, or a
\* trace.  run.sh checks each in its own TLC run, so each violation comes
\* with its own shortest trace.

\* TypeOK: the shape of the state, plus one real invariant: live mode
\* implies a subscription exists (open or retired).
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

\* A2.  CreateTransaction (tx_creator.go:731) and FundPsbt
\* (psbt_manager.go:1013) call validateSynced (state.go:280-297), which
\* admits exactly Synced.  SyncedNotCatchingUp: Synced is never reported
\* while a catch-up batch is being committed.  AtTipAvailable: live at the
\* backend tip implies Synced, so transactions can be created.
SyncedNotCatchingUp == st = "Synced" => pc \notin {"PreCommit", "Commit"}
AtTipAvailable ==
    (pc = "Step" /\ live /\ Tip(wchain) = Tip(chain)) => st = "Synced"

\* Watch set.  The Lean model takes delivery as a parameter
\* D \supseteq relevant(watchSet).  W1 checks it: a phantom is the store
\* holding a block that confirms C while P is still a live claim, which
\* can only happen if C was filtered out of a delivery that should have
\* carried it.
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

\* Liveness, under the fairness above.  L1: the wallet is never stopped
\* for good.  On master the fatal stop on a closed subscription violates
\* it (finding A1); PR 1629 retries an overflow instead.
NotPermanentlyStopped == []<>(pc # "Stopped")
\* L2. With the backend eventually quiet, the wallet ends Synced at the tip
\* (covers convergence after every reorg).
EventuallySyncedAtTip ==
    <>[](st = "Synced" /\ Tip(wchain) = Tip(chain) /\ pc # "Stopped")
\* L3. Transactions can always be created again eventually.
AlwaysEventuallyAvailable == []<>(st = "Synced")
=============================================================================
