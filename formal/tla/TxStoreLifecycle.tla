-------------------------- MODULE TxStoreLifecycle --------------------------
(***************************************************************************)
(* The btcwallet transaction store (wtxmgr behind the kvdb Store) against *)
(* a chain with reorgs, a backend mempool, wallet restarts and the        *)
(* unmined-tx rebroadcast, for btcwallet v0.18.1 ("old") and v0.19.0      *)
(* ("new").                                                                *)
(*                                                                         *)
(* Every action cites the code it encodes; README.md maps each action to  *)
(* file:line for both versions.  Paths: NEW = btcwallet master be578bdda, *)
(* OLD = .worktrees/old-v0181 (tag v0.18.1).                               *)
(*                                                                         *)
(* Abstractions (each one is listed again in README.md):                  *)
(*  - One tx per block.  Each mined block gets a fresh id, so a block    *)
(*    that is reorged out and re-mined with the same tx is a different    *)
(*    block and the wallet must roll back and re-apply it.                *)
(*  - A reorg is a disconnect of the tip followed by ordinary mining on   *)
(*    the new branch.  Branch length is not modeled.                      *)
(*  - The backend mempool rejects a tx that conflicts with any mempool    *)
(*    tx (no RBF), spends an input already spent on chain, or spends a    *)
(*    missing input.  Miners may mine any valid tx that was ever          *)
(*    published, so a tx our node rejected can still confirm (it lives   *)
(*    in other nodes' mempools).                                          *)
(*  - Wallet relevance is static: a tx is relevant iff it spends or pays  *)
(*    a wallet-owned outpoint.  This matches the outpoint+script matching *)
(*    of both versions for the txs used here.                              *)
(*  - Backend rejections are collapsed to accept / already-in-mempool /   *)
(*    already-confirmed / reject.  Both versions map every rejection the  *)
(*    model can produce (missing inputs, double spend, mempool conflict)  *)
(*    to the same branch of their code.                                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Version,          \* "old" (v0.18.1) or "new" (v0.19.0)
    Txs,              \* the txs in play for this run (subset of AllTxs)
    MaxHeight,        \* bound on chain length
    MaxReorgs,        \* bound on tip disconnects
    MaxRestarts,      \* bound on wallet crashes
    ReorderTxEvents   \* may a mempool-tx event be applied after a later
                      \* block event? NEW: TRUE (two channels, Go select).
                      \* OLD: FALSE on btcd (one ordered queue).

ASSUME Version \in {"old", "new"}
ASSUME ReorderTxEvents \in BOOLEAN

-----------------------------------------------------------------------------
(* Static tx graph.                                                         *)
(*                                                                          *)
(*  Scenario A (fund lockup, wallet-authored):                              *)
(*    T  : X(wallet) + Y(foreign) -> C(wallet change)                       *)
(*    Ts : Y -> Zs           third party spends Y; NOT wallet-relevant      *)
(*    Tw : X -> Zw           wallet's other spend of X; relevant            *)
(*    D  : C -> Zd           wallet child of T                              *)
(*  Scenario B (phantom balance, incoming):                                 *)
(*    P  : F(foreign) -> Q(wallet)   incoming payment                       *)
(*    Ps : F -> Zp           sender double-spends; NOT wallet-relevant      *)
(*    P2 : F -> Q2(wallet)   sender replaces, still paying us; relevant     *)
AllTxs == {"T", "Ts", "Tw", "D", "P", "Ps", "P2"}
ASSUME Txs \subseteq AllTxs

In(t) == CASE t = "T"  -> {"X", "Y"}
           [] t = "Ts" -> {"Y"}
           [] t = "Tw" -> {"X"}
           [] t = "D"  -> {"C"}
           [] t = "P"  -> {"F"}
           [] t = "Ps" -> {"F"}
           [] t = "P2" -> {"F"}

Out(t) == CASE t = "T"  -> {"C"}
            [] t = "Ts" -> {"Zs"}
            [] t = "Tw" -> {"Zw"}
            [] t = "D"  -> {"Zd"}
            [] t = "P"  -> {"Q"}
            [] t = "Ps" -> {"Zp"}
            [] t = "P2" -> {"Q2"}

Genesis        == {"X", "Y", "F"}           \* confirmed before height 1
WalletOuts     == {"X", "C", "Q", "Q2"}     \* outpoints the wallet owns
WalletAuthored == {"T", "Tw", "D"} \cap Txs
ThirdParty     == Txs \ WalletAuthored

Relevant(t) == (In(t) \cup Out(t)) \cap WalletOuts # {}
Parents(t)  == {p \in Txs : Out(p) \cap In(t) # {}}
Conflict(a, b) == a # b /\ In(a) \cap In(b) # {}

Range(s) == {s[i] : i \in DOMAIN s}
TxsOf(s) == {s[i].tx : i \in DOMAIN s}   \* txs in a sequence of blocks
Front(s) == SubSeq(s, 1, Len(s) - 1)
Last(s)  == s[Len(s)]
IsPrefix(p, s) == Len(p) <= Len(s) /\ p = SubSeq(s, 1, Len(p))

-----------------------------------------------------------------------------
VARIABLES
    chain,         \* active chain: Seq([tx, id]), one tx per block
    nextId,        \* next fresh block id
    mempool,       \* backend mempool
    published,     \* txs released to the network (minable)
    store,         \* wallet tx store: [Txs -> {"none","unmined","mined"}]
    wview,         \* blocks the wallet has applied (its synced chain)
    online,        \* wallet process running
    notif,         \* pending mempool-tx events for the wallet
    resendPending, \* a rebroadcast round is due once the wallet is synced
    resendQ,       \* snapshot of unmined txs still to rebroadcast
    settled,       \* a rebroadcast round began at the synced tip and the
                   \* chain has not changed since
    removedLive,   \* ghost: OLD rebroadcast removed a tx that was not dead
    reorgs, restarts

vars == <<chain, nextId, mempool, published, store, wview, online, notif,
          resendPending, resendQ, settled, removedLive, reorgs, restarts>>

-----------------------------------------------------------------------------
(* Chain helpers.                                                           *)
UTXO(ch) == (Genesis \cup UNION {Out(c) : c \in TxsOf(ch)})
                \ UNION {In(c) : c \in TxsOf(ch)}

(* Backend verdict for a tx submitted to sendrawtransaction /
   testmempoolaccept. *)
Accept(t, ch, M) ==
    IF t \in TxsOf(ch) THEN "confirmed"
    ELSE IF t \in M THEN "inmempool"
    ELSE IF \A i \in In(t) :
              /\ (i \in UTXO(ch) \/ \E m \in M : i \in Out(m))
              /\ ~\E m \in M : i \in In(m)
         THEN "ok"
         ELSE "reject"

(* Mempool after block tx b connects: drop b, its conflicts, then any tx
   whose inputs vanished (two passes cover the tx DAG depth here). *)
KeepFunded(S, ch) ==
    {m \in S : \A i \in In(m) : i \in UTXO(ch) \/ \E p \in S : i \in Out(p)}
PruneMempool(M, b, ch) ==
    KeepFunded(KeepFunded({m \in M \ {b} : ~Conflict(m, b)}, ch), ch)

(* A tx is dead on chain ch if a different tx on ch spends one of its
   inputs, or one of its parents is dead.  DeadRel restricts the confirmed
   conflict to wallet-relevant txs (the case wtxmgr is meant to handle). *)
RECURSIVE Dead(_, _)
Dead(t, ch) ==
    /\ t \notin TxsOf(ch)
    /\ \/ \E c \in TxsOf(ch) : Conflict(c, t)
       \/ \E p \in Parents(t) : Dead(p, ch)

RECURSIVE DeadRel(_, _)
DeadRel(t, ch) ==
    /\ t \notin TxsOf(ch)
    /\ \/ \E c \in TxsOf(ch) : Conflict(c, t) /\ Relevant(c)
       \/ \E p \in Parents(t) : DeadRel(p, ch)

-----------------------------------------------------------------------------
(* wtxmgr helpers (wtxmgr/unconfirmed.go, wtxmgr/tx.go; unchanged between
   the versions except for the noted promoted-credit reconcile, which does
   not affect this model).                                                  *)

InStore(s, t) == s[t] # "none"

(* Unmined spenders of t's outputs, recursively: the recursion in
   removeConflict, wtxmgr/unconfirmed.go:121-148. *)
RECURSIVE UDesc(_, _)
UDesc(s, t) ==
    LET kids == {d \in Txs : s[d] = "unmined" /\ Out(t) \cap In(d) # {}}
    IN  kids \cup UNION {UDesc(s, k) : k \in kids}

Clear(s, R) == [x \in Txs |-> IF x \in R THEN "none" ELSE s[x]]

(* removeConflict(t) / RemoveUnminedTx(t): wtxmgr/unconfirmed.go:117-168,
   wtxmgr/tx.go:490-495.  Runs on t even when t is mined or absent: it
   still deletes the unmined spenders of t's outputs. *)
ConflictSet(s, t) ==
    UDesc(s, t) \cup (IF s[t] = "unmined" THEN {t} ELSE {})
RemoveConflict(s, t) == Clear(s, ConflictSet(s, t))

(* insertMinedTx: mark mined, delete its own unmined record, then
   removeDoubleSpends: wtxmgr/tx.go:502-597, unconfirmed.go:68-111. *)
InsertMined(s, b) ==
    LET s1 == [s EXCEPT ![b] = "mined"]
        Cs == {u \in Txs : s1[u] = "unmined" /\ Conflict(u, b)}
    IN  Clear(s1, Cs \cup UNION {UDesc(s1, u) : u \in Cs})

(* insertMemPoolTx: no conflict check at all, wtxmgr/unconfirmed.go:16-61;
   a tx already present (mined or unmined) is a duplicate no-op. *)
InsertUnmined(s, t) ==
    IF InStore(s, t) THEN s ELSE [s EXCEPT ![t] = "unmined"]

(* Rollback of the tip block: a non-coinbase tx returns to unmined with its
   input claims, wtxmgr/tx.go:767-870 (unchanged). *)
RollbackTip(s, b) ==
    IF s[b] = "mined" THEN [s EXCEPT ![b] = "unmined"] ELSE s

(* Wallet view of credits (fetchCredits / UnspentOutputs): an output of a
   stored tx (or the genesis credit X) that no stored tx spends. *)
Known(o)     == o \in Genesis \/ \E t \in Txs : InStore(store, t) /\ o \in Out(t)
Spendable(o) == /\ o \in WalletOuts
                /\ Known(o)
                /\ ~\E t \in Txs : InStore(store, t) /\ o \in In(t)
Creator(o)   == CHOOSE t \in Txs : o \in Out(t)

-----------------------------------------------------------------------------
Init ==
    /\ chain = <<>>
    /\ nextId = 1
    /\ mempool = {}
    /\ published = {}
    /\ store = [t \in Txs |-> "none"]
    /\ wview = <<>>
    /\ online = TRUE
    /\ notif = {}
    /\ resendPending = FALSE
    /\ resendQ = {}
    /\ settled = FALSE
    /\ removedLive = FALSE
    /\ reorgs = 0
    /\ restarts = 0

NotifyIfRelevant(t) ==
    IF online /\ Relevant(t) THEN notif \cup {t} ELSE notif

-----------------------------------------------------------------------------
(* Environment.                                                             *)

(* A third party releases a tx: to our mempool if acceptable, and always to
   the network (other miners). *)
ThirdPartyBroadcast(t) ==
    /\ t \in ThirdParty
    /\ t \notin published
    /\ published' = published \cup {t}
    /\ IF Accept(t, chain, mempool) = "ok"
          THEN /\ mempool' = mempool \cup {t}
               /\ notif' = NotifyIfRelevant(t)
          ELSE UNCHANGED <<mempool, notif>>
    /\ UNCHANGED <<chain, nextId, store, wview, online, resendPending, resendQ,
                   settled, removedLive, reorgs, restarts>>

Mine(t) ==
    /\ Len(chain) < MaxHeight
    /\ t \in published
    /\ t \notin TxsOf(chain)
    /\ In(t) \subseteq UTXO(chain)
    /\ chain' = Append(chain, [tx |-> t, id |-> nextId])
    /\ nextId' = nextId + 1
    /\ mempool' = PruneMempool(mempool, t, chain')
    /\ settled' = FALSE
    /\ UNCHANGED <<published, store, wview, online, notif, resendPending,
                   resendQ, removedLive, reorgs, restarts>>

(* Tip disconnect.  btcd and bitcoind return the block's txs to the
   mempool; the re-add may or may not produce a mempool-tx event for the
   wallet (bitcoind ZMQ rawtx fires on re-add; not verified for btcd). *)
Disconnect ==
    /\ Len(chain) > 0
    /\ reorgs < MaxReorgs
    /\ LET b == Last(chain).tx IN
         /\ chain' = Front(chain)
         /\ mempool' = mempool \cup {b}
         /\ \/ notif' = NotifyIfRelevant(b)
            \/ notif' = notif
    /\ reorgs' = reorgs + 1
    /\ settled' = FALSE
    /\ UNCHANGED <<nextId, published, store, wview, online, resendPending,
                   resendQ, removedLive, restarts>>

-----------------------------------------------------------------------------
(* Wallet.                                                                  *)

(* NEW: broadcastUnminedTxns runs synchronously inside the syncer loop
   (wallet_syncer.go:969, :1002-1020), so no block or mempool event is
   applied while a rebroadcast round is in progress.  OLD runs
   resendUnminedTxs in its own goroutine (rescan.go:225), concurrent with
   handleChainNotifications. *)
SyncerFree == Version = "old" \/ resendQ = {}

(* OLD applies chain notifications from one ordered queue
   (chainntfns.go:74-75, :112-140).  We approximate FIFO by applying
   every pending mempool-tx event before the next block event; a tx event
   that the real queue would order after the block is valid on that
   block, so applying it earlier changes nothing here.  NEW selects between
   BlockEvents and MempoolTxns (wallet_syncer.go:2783-2796), and keeps
   MempoolTxns buffered through catch-up and rebroadcast. *)
BlockEventAllowed == ReorderTxEvents \/ notif = {}

(* Apply the next block of the active chain.  OLD connectBlock /
   addRelevantTx (chainntfns.go:112-140, :620-630); NEW processBlockEvent
   -> putBlockNotifications -> kvdb ApplyTxBatch -> InsertConfirmedTx
   (wallet_syncer.go:2588, :1125; kvdb/txstore.go:327, :669). *)
WalletConnect ==
    /\ online
    /\ SyncerFree
    /\ BlockEventAllowed
    /\ IsPrefix(wview, chain)
    /\ Len(wview) < Len(chain)
    /\ LET b == chain[Len(wview) + 1].tx IN
         /\ wview' = Append(wview, chain[Len(wview) + 1])
         /\ store' = IF Relevant(b) THEN InsertMined(store, b) ELSE store
    /\ UNCHANGED <<chain, nextId, mempool, published, online, notif, resendPending,
                   resendQ, settled, removedLive, reorgs, restarts>>

(* Roll back the wallet tip when it is no longer on the active chain.  OLD
   disconnectBlock -> rollbackBlockHistory -> Rollback (chainntfns.go:282,
   :335-350) and the startup loop (wallet.go:487-547).  NEW disconnectBlock
   (wallet_syncer.go:3695) -> kvdb DisconnectBlock -> RollbackBlockHistory
   -> Rollback (kvdb/txstore.go:2511, wtxmgr/tx.go:1767).  NEW leaves live
   mode on any disconnect (wallet_syncer.go:3701), so it rebroadcasts again
   on re-entry (wallet_syncer.go:955-972). *)
WalletDisconnect ==
    /\ online
    /\ SyncerFree
    /\ BlockEventAllowed
    /\ Len(wview) > 0
    /\ ~IsPrefix(wview, chain)
    /\ wview' = Front(wview)
    /\ store' = RollbackTip(store, Last(wview).tx)
    /\ resendPending' = IF Version = "new" THEN TRUE ELSE resendPending
    /\ UNCHANGED <<chain, nextId, mempool, published, online, notif, resendQ,
                   settled, removedLive, reorgs, restarts>>

(* Apply one mempool-tx event.  OLD addRelevantTx with nil block
   (chainntfns.go:122-126, :620-630) -> InsertTxCheckIfExists ->
   insertMemPoolTx.  NEW processMempoolTx (wallet_syncer.go:2616-2639) ->
   kvdb applyUnconfirmedLegacyTx (kvdb/txstore.go:758-790) ->
   InsertUnconfirmedTx -> insertMemPoolTx.  isStaleMempoolTxErr
   (wallet_syncer.go:2643) expects ErrTxInputConflict for a superseded tx,
   but kvdb never returns it (only the SQL CreateTx path does,
   db/txstore_common.go:1297-1316). *)
WalletMempoolEvent(t) ==
    /\ online
    /\ SyncerFree
    /\ t \in notif
    /\ notif' = notif \ {t}
    /\ store' = InsertUnmined(store, t)
    /\ UNCHANGED <<chain, nextId, mempool, published, wview, online, resendPending,
                   resendQ, settled, removedLive, reorgs, restarts>>

(* The wallet creates and publishes one of its own txs.  Coin selection
   only picks spendable credits; the foreign input Y of T is assumed to be
   supplied by a cooperating party.  Both versions preflight
   (lnd PublishTransaction's TestMempoolAccept in OLD; checkMempool in NEW,
   tx_publisher.go:343-360) and record + send only on acceptance (OLD
   reliablyPublishTransaction wallet.go:3991-4070; NEW addTxToWallet +
   publishTx, tx_publisher.go:364-372).  A rejected attempt records
   nothing in either version, so it is a stutter and omitted. *)
WalletAuthor(t) ==
    /\ online
    /\ t \in WalletAuthored
    /\ t \notin published
    /\ ~InStore(store, t)
    /\ \A o \in In(t) \cap WalletOuts : Spendable(o)
    /\ Accept(t, chain, mempool) = "ok"
    /\ store' = [store EXCEPT ![t] = "unmined"]
    /\ mempool' = mempool \cup {t}
    /\ published' = published \cup {t}
    /\ notif' = NotifyIfRelevant(t)
    /\ UNCHANGED <<chain, nextId, wview, online, resendPending, resendQ, settled,
                   removedLive, reorgs, restarts>>

Crash ==
    /\ online
    /\ restarts < MaxRestarts
    /\ online' = FALSE
    /\ notif' = {}
    /\ resendQ' = {}
    /\ resendPending' = FALSE
    /\ restarts' = restarts + 1
    /\ UNCHANGED <<chain, nextId, mempool, published, store, wview, settled,
                   removedLive, reorgs>>

Start ==
    /\ ~online
    /\ online' = TRUE
    /\ resendPending' = TRUE
    /\ UNCHANGED <<chain, nextId, mempool, published, store, wview, notif, resendQ,
                   settled, removedLive, reorgs, restarts>>

(* Begin a rebroadcast round once synced to the tip.  OLD: after the
   startup rescan finishes (rescan.go:217-225 -> wallet.go:3333-3346
   UnminedTxs).  NEW: on entering live mode after advanceChainSync
   (wallet_syncer.go:955-972, :1002-1009 ListTxns UnminedOnly).  UnminedTxs
   is dependency-ordered (wtxmgr/unconfirmed.go:171). *)
ResendBegin ==
    /\ online
    /\ resendPending
    /\ resendQ = {}
    /\ wview = chain
    /\ resendQ' = {t \in Txs : store[t] = "unmined"}
    /\ resendPending' = FALSE
    /\ settled' = TRUE
    /\ UNCHANGED <<chain, nextId, mempool, published, store, wview, online, notif,
                   removedLive, reorgs, restarts>>

(* Rebroadcast one tx, parents first.
   OLD publishTransaction (wallet.go:4072-4152): accepted or already in
   mempool -> keep; already known/confirmed (:4089-4107) or any other
   rejection (:4109-4130) -> RemoveUnminedTx = removeConflict.  No re-read
   of the store first.
   NEW handleRebroadcast (tx_publisher.go:118-191): re-read; skip unless
   still unmined (:123-147); checkMempool (:151-161, :450-499) and
   publishTx (:962-1006); every rejection is returned and only logged
   (wallet_syncer.go:1011-1016); nothing is removed. *)
ResendOne(t) ==
    /\ online
    /\ t \in resendQ
    /\ ~\E p \in Parents(t) : p \in resendQ
    /\ resendQ' = resendQ \ {t}
    /\ LET r == Accept(t, chain, mempool) IN
       IF Version = "new"
       THEN IF store[t] = "unmined" /\ r = "ok"
               THEN /\ mempool' = mempool \cup {t}
                    /\ published' = published \cup {t}
                    /\ notif' = NotifyIfRelevant(t)
                    /\ UNCHANGED <<store, removedLive>>
               ELSE UNCHANGED <<mempool, published, notif, store,
                                removedLive>>
       ELSE CASE r = "ok" ->
                   /\ mempool' = mempool \cup {t}
                   /\ published' = published \cup {t}
                   /\ notif' = NotifyIfRelevant(t)
                   /\ UNCHANGED <<store, removedLive>>
              [] r = "inmempool" ->
                   UNCHANGED <<mempool, published, notif, store, removedLive>>
              [] OTHER ->
                   LET R == ConflictSet(store, t) IN
                   /\ store' = Clear(store, R)
                   /\ removedLive' = (removedLive \/
                                      \E x \in R : ~Dead(x, chain))
                   /\ UNCHANGED <<mempool, published, notif>>
    /\ UNCHANGED <<chain, nextId, wview, online, resendPending, settled, reorgs,
                   restarts>>

Next ==
    \/ \E t \in Txs : ThirdPartyBroadcast(t) \/ Mine(t)
    \/ Disconnect
    \/ WalletConnect
    \/ WalletDisconnect
    \/ \E t \in Txs : WalletMempoolEvent(t) \/ WalletAuthor(t)
                      \/ ResendOne(t)
    \/ Crash
    \/ Start
    \/ ResendBegin

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties.                                                              *)

TypeOK ==
    /\ chain \in Seq([tx : Txs, id : Nat])
    /\ mempool \subseteq Txs
    /\ published \subseteq Txs
    /\ store \in [Txs -> {"none", "unmined", "mined"}]
    /\ wview \in Seq([tx : Txs, id : Nat])
    /\ notif \subseteq Txs
    /\ resendQ \subseteq Txs

(* The wallet has applied every chain and mempool event and is not mid
   rebroadcast. *)
Quiescent ==
    /\ online
    /\ wview = chain
    /\ notif = {}
    /\ resendQ = {}
    /\ ~resendPending

(* ... and a whole rebroadcast round ran at this chain tip. *)
Settled == Quiescent /\ settled

DeadUnmined == {t \in Txs : store[t] = "unmined" /\ Dead(t, chain)}

(* (a) No spendable wallet output was created by a tx that is dead on the
   active chain.  Strict form: at every quiescent point. *)
SpendableNotDeadStrict ==
    Quiescent =>
        \A o \in WalletOuts \ Genesis :
            Spendable(o) => ~Dead(Creator(o), chain)

(* (a) Restart form: after a full rebroadcast round at this tip. *)
SpendableNotDead ==
    Settled =>
        \A o \in WalletOuts \ Genesis :
            Spendable(o) => ~Dead(Creator(o), chain)

(* (b) No wallet output is claimed by an unmined tx that is dead on the
   active chain, after a full rebroadcast round at this tip. *)
NoLockByDead ==
    Settled =>
        \A t \in DeadUnmined : In(t) \cap WalletOuts = {}

(* (c) A confirmed wallet-relevant conflict removes the loser and its
   descendants as soon as the wallet has applied the events (no restart
   needed).  Expected to hold in both versions. *)
RelevantConflictRemoved ==
    Quiescent =>
        \A t \in Txs : store[t] = "unmined" => ~DeadRel(t, chain)

(* (e) No output listed as spendable is spent by a tx in the backend
   mempool or on the active chain. *)
NoPhantomSpendable ==
    Quiescent =>
        \A o \in WalletOuts :
            Spendable(o) =>
                ~\E t \in mempool \cup TxsOf(chain) : o \in In(t)

(* Sanity: at quiescence the mined set is exactly the relevant chain txs. *)
MinedMatchesChain ==
    Quiescent =>
        \A t \in Txs :
            (store[t] = "mined") <=> (t \in TxsOf(chain) /\ Relevant(t))

(* (f) The rebroadcast never removes a tx that is not dead on the active
   chain (could still confirm, or is already confirmed). *)
NoRemoveLive == ~removedLive

=============================================================================
