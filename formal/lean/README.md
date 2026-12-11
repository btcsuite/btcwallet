# The Lean models: a walkthrough of the types, theorems and proofs

This directory holds the Lean 4 half of the btcwallet formal models. It has
three lanes:

* **Wallet** (`Formal/Wallet/`, 24 files): a sequential, executable model of
  what the wallet's SQL store records and lists, checked against an ideal
  spec of which coins the wallet owns. It carries the run-level safety
  theorem, the #1631 rebroadcast results, and 33 scenario theorems about
  #1620, #1631 and #1632.
* **Migration** (`Formal/Migration/`, 6 Lean files): fingerprint and
  account-number storage across releases, the importer mapping, and the
  SQLite migrate driver bug (A6). It also emits JSON vectors that Go tests
  replay.
* **Transaction builder** (`Formal/*.lean`, 9 files): the vsize estimator,
  fee and dust arithmetic of v0.18.1 against v0.19.0.

[`../README.md`](../README.md) explains why the models exist and how they
relate to the TLA+ and P models. [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
maps each model to the Go code. This file is the guided read of the Lean
itself: what each type stands for, what each theorem says, how the proofs
are built, and how to extend them. It assumes you know Bitcoin and the Go
code and have not written much Lean.

Build from this directory with `lake build`. The toolchain is pinned in
`lean-toolchain` (`leanprover/lean4:v4.36.0`) and the project uses Lean core
only, with no Mathlib. The build reports `Build completed successfully (70
jobs)` with no `sorry` and no linter warnings.

Contents:

1. Orientation
2. The data model, type by type
3. Spec against store
4. Worked examples
5. Proof architecture
6. The hypotheses
7. Rebroadcast, balances, reorgs and late notices
8. The migration lane
9. The transaction-builder lane
10. Methods
11. Open items
12. Theorem index

Citations of the form `Formal/Wallet/Store.lean:96-97` are relative to this
directory, and SQL and Go citations are relative to the repository root.
Every code block below is copied from the cited lines.
`python3 scripts/check_readme.py` checks that claim: each cited Lean block
must match its source lines, each theorem index row must name a theorem on
its line, and each theorem in an indexed file must have a row. Run it with
`lake build` after any change to the Lean sources.

## 1. Orientation

### What is proved

The wallet lane proves one safety property for the SQL store and explains,
by concrete traces, where each candidate watch rule falls short of it.

The safety property is "no phantom coin": every coin the store lists is a
coin in the spec. A phantom is an output the wallet would try to spend that
something on the chain, or something that can still confirm, already spends.
The run-level theorem is `runD_safe` (`Formal/Wallet/Safety.lean:261`). It
says that for every trace of mempool, block and drop events, under every
backend delivery that covers the owned-branch watch set, a store whose
eligible unmined rows have their unconfirmed parents recorded lists no
phantom coin. Section 5 builds it up from the per-step invariant.

A second run-level theorem needs far less. `confirmed_exact`
(`Formal/Wallet/Exact.lean`) says the store's confirmed coins are exactly
the owned chain outputs no chain transaction spends, after any trace that
includes the wallet's own sends and deletes, stale verdicts and disconnects
to any depth, under any mempool delivery and a block delivery that covers
only the credits (master's watch set). Section 7 explains it.

The scenario theorems are the other half. Each runs a fixed trace through
every watch rule and states what each rule's store lists next to what the
spec lists. They show that master's rule (`creditsOnly`) leaves a phantom
after a replaced payment confirms (#1620), that the depth-1 rule leaves one
when an owned row's recorded parent dies, that #1632's rule grows without
bound under a foreign RBF cascade, and where the #1631 verdict heals or
hurts.

### At what level

The model is sequential and in-memory. A transaction is a txid, a list of
outpoints it spends and a list of outputs; scripts are numbers. There is no
concurrency, no goroutine, no database transaction. One event is applied at
a time, and each delivered transaction is written to the store before the
next event. The TLA+ lane in `../tla/` covers interleavings of the syncer
and the publisher; this lane covers what one sequential pass computes.

### What "transcribes the SQL" means

The store in `Formal/Wallet/Store.lean` is not an abstract specification of
a wallet. Each function is written to compute what one SQL view, query or
Go store method computes, in the same shape: the same filters, the same
recursive walks, the same order of checks. `Store.eligible` is the
`eligible_transactions` view, `Store.utxos` is the claim filter of
`LoadUtxoCacheRows`, `Store.recordMined` is `ApplyBatchTxWithOps` with a
block, and so on. Section 3 sets each Lean function beside its SQL. A
reader who checks that correspondence line by line can carry the theorems
over to the SQL; nothing mechanical does so yet. Section 10 describes the
Goose and Perennial refinement (translation done, proofs not started) that
would make the correspondence a theorem for the pure Go kernels.

### What is trusted

Lean checks every proof in its kernel. The axioms a theorem depends on are
printed by `#print axioms`. The wallet lane's general theorems depend on
`propext`, `Classical.choice` and `Quot.sound`, the three standard axioms of
Lean's logic. The scenario theorems need only `propext` (for example
`replaced_payment_confirms_master_phantom`, `owned_parent_dies_depth1_overstates`,
`rbf_cascade_20_hops`), and `disconnect_keeps_status` needs `propext` and
`Quot.sound`. No theorem uses `sorryAx` or `Lean.ofReduceBool`, the axiom
`native_decide` would add, because the tree never calls `native_decide`.
`Formal/Axioms.lean`, `Formal/Migration/Axioms.lean` and
`Formal/Wallet/Axioms.lean` print the axioms of the builder, migration and
wallet headline theorems on every build.

The trust that remains is in the modelling: that each Lean function computes
what its Go or SQL counterpart computes. The vectors (section 8 and
`Formal/Wallet/Vectors.lean`) are how that is tested.

### What is modelled and what is abstracted

Modelled: the `transactions` rows with status and block, the inputs and
outputs of each transaction, eligibility, conflict-affected rows, the utxo
and spendable views and the balance, the five watch rules, backend
relevance filtering, the unmined and mined insert paths with their checks,
the conflict pass of a confirmed transaction, invalidation, the #1631
verdict and its guard, block disconnect, the kvdb insert check and coin view,
and the backend's mempool with replacement, eviction and drop.

Abstracted:

* Hashes, signatures, witnesses, sequence numbers, fees. No store query reads
  them.
* Scripts and addresses. A script is a `Nat`, and "owned" is membership in a
  fixed list. The address manager, accounts and `no_chain_sync` are absent.
* Txid order. Real txids are unordered hashes. The model numbers
  transactions so that every input refers to a smaller id, which bounds
  every recursive walk by the id (section 5, "Fuel").
* Leases, coinbase maturity, coinbase orphaning on disconnect, labels.
* The block structure beyond "the tip block holds the last `k` chain
  transactions".

Each abstraction is sound for the safety question because none of the store
queries that decide which coins are listed depends on the abstracted data.
Where an abstraction does matter (lock state, `no_chain_sync`), the safety
theorem is about the set before that filter, which is a superset.

## 2. The data model, type by type

### Transactions (`Formal/Wallet/Basic.lean`)

`Formal/Wallet/Basic.lean:53-71`

```lean
structure OutPoint where
  txid : Nat
  idx : Nat
deriving DecidableEq, Repr

/-- `wire.TxOut`: an output script and its value in satoshis. -/
structure TxOut where
  script : Script
  value : Nat
deriving DecidableEq, Repr

/-- `wire.MsgTx` reduced to its txid, spent outpoints and outputs. A
transaction with no inputs plays the role of a coinbase or of any confirmed
funding transaction whose own history is irrelevant. -/
structure Tx where
  id : Nat
  ins : List OutPoint
  outs : List TxOut
deriving DecidableEq, Repr
```

These stand for `wire.OutPoint`, `wire.TxOut` and `wire.MsgTx`. `TxId` and
`Script` are abbreviations for `Nat` (`Formal/Wallet/Basic.lean:41, 44`).
The fields are typed `Nat` rather than `TxId` so that `omega`, Lean's linear
arithmetic tactic, sees through them.

`deriving DecidableEq` is what lets `decide` compare transactions, rows and
whole stores. Every type in the wallet lane derives it, and every predicate
returns `Bool`, so every closed question about a concrete trace is a
computation.

Two transactions conflict when they are different and share an input:

`Formal/Wallet/Basic.lean:85-87`

```lean
/-- Two distinct transactions conflict when they spend a common outpoint. -/
def Tx.conflicts (a b : Tx) : Bool :=
  a.id != b.id && a.ins.any b.spends
```

The id check matters because the store and the world both hold the same
transaction more than once in their histories (a mempool sighting and its
confirmation), and a transaction must not conflict with itself. The SQL
writes the same guard as `claim.tx_id != other.tx_id`.

The wallet's outputs are found by script:

`Formal/Wallet/Basic.lean:89-94`

```lean
/-- The outpoints created by `t` whose script is in `owned`. -/
def Tx.ownedOutPoints (owned : List Script) (t : Tx) : List OutPoint :=
  (List.range t.outs.length).filterMap fun i =>
    match t.outs[i]? with
    | some o => if owned.contains o.script then some ⟨t.id, i⟩ else none
    | none => none
```

### The world (`Formal/Wallet/Spec.lean`)

The world is what the network has shown the backend, whether or not the
backend passed it to the wallet.

`Formal/Wallet/Spec.lean:53-61`

```lean
structure World where
  /-- The canonical chain, flattened in block order. -/
  chain : List Tx
  /-- Every transaction the backend ever accepted to its mempool. -/
  seen : List Tx
  /-- The backend's current mempool. -/
  pool : List Tx
  /-- The number of transactions in each connected block, oldest first. -/
  blocks : List Nat
```

`chain` is the best chain with block boundaries erased; `blocks` keeps the
sizes so a disconnect can remove the tip block. `seen` never shrinks: a
transaction once accepted stays in the history even after it is replaced,
which is what lets the spec decide whether it can still confirm. `pool` is
the backend's current mempool, which can lose a live transaction (eviction,
restart). The difference between `seen` and `pool` is the whole reason
the #1631 verdict can be wrong (section 7).

The central spec notion is liveness: a transaction can still confirm on
some extension of the chain.

`Formal/Wallet/Spec.lean:100-111`

```lean
def liveF : Nat → World → Tx → Bool
  | 0, _, _ => false
  | n + 1, w, t =>
    w.confirmed t.id ||
      (!w.chainConflict t && t.ins.all fun op =>
        match w.find op.txid with
        | none => false
        | some p => op.idx < p.outs.length && liveF n w p)

/-- `t` can still confirm on an extension of the canonical chain. The fuel is
the id: parents have smaller ids. -/
def live (w : World) (t : Tx) : Bool := liveF (t.id + 1) w t
```

A transaction is live if it is confirmed, or if no chain transaction
conflicts it and every parent exists, has the spent output, and is itself
live. The first argument is fuel: a counter that decreases on each
recursive call, so Lean accepts the definition as terminating by structural
recursion on `Nat`. Starting the fuel at `t.id + 1` is enough because every
parent has a smaller id (section 5 shows how the proofs remove the fuel).

Liveness ignores mempool policy. Two conflicting unconfirmed transactions
are both live; which one confirms is not decided until a block decides it.
That is the right notion for "can this coin ever be a phantom": a coin
created by a live transaction is not yet wrong to list.

`Formal/Wallet/Spec.lean:125-159` defines the derived spec views:

```lean
def liveUnconf (w : World) : List Tx := w.unconf.filter w.live

/-- Some confirmed or live unconfirmed transaction spends `op`. -/
def spent (w : World) (op : OutPoint) : Bool :=
  w.chain.any (·.spends op) || w.liveUnconf.any (·.spends op)

/-- Unconfirmed ancestors of `t` (including `t`), with fuel. -/
def unconfAncF : Nat → World → Tx → List Tx
  | 0, _, t => [t]
  | n + 1, w, t =>
    t :: t.ins.flatMap fun op =>
      match w.unconf.find? (·.id == op.txid) with
      | none => []
      | some p => unconfAncF n w p

/-- `t` or an unconfirmed ancestor conflicts a live unconfirmed transaction. -/
def contested (w : World) (t : Tx) : Bool :=
  !w.confirmed t.id &&
    (unconfAncF (t.id + 1) w t).any fun a => w.liveUnconf.any (·.conflicts a)

/-- Every transaction once: the chain, then the unconfirmed seen ones. A
confirmed transaction that was first seen in the mempool is in both `chain`
and `seen`; listing it once is what keeps the spec's views free of
duplicate coins. -/
def txs (w : World) : List Tx := w.chain ++ w.unconf

/-- Spec wallet coins: owned, live, unspent outputs. -/
def specUtxos (w : World) (owned : List Script) : List OutPoint :=
  (w.txs.filter w.live).flatMap fun t =>
    (t.ownedOutPoints owned).filter fun op => !w.spent op

/-- Spec spendable coins (minconf 0 selection and the balance). -/
def specSpendable (w : World) (owned : List Script) : List OutPoint :=
  (w.txs.filter fun t => w.live t && !w.contested t).flatMap fun t =>
    (t.ownedOutPoints owned).filter fun op => !w.spent op
```

`specUtxos` is the ideal `ListUnspent`: owned outputs of live transactions
that nothing confirmed or live spends. `specSpendable` additionally drops a
coin whose transaction, or an unconfirmed ancestor of it, is in a live
conflict. That mirrors the store's `HasConflictingTx` flag. The safety
theorem targets `specUtxos`, not `specSpendable`, because "contested" reads
the backend's whole mempool history, which no store can see in full
(section 4 shows a trace where every rule oversells a contested coin with no
phantom).

The world only admits valid events. Invalid events are no-ops:

`Formal/Wallet/Spec.lean:197-209`

```lean
/-- The backend accepts `t` to its mempool: a fresh id, well-formed inputs,
and `t` can still confirm. Conflicts with mempool transactions are allowed
(replacement); the spec keeps both in `seen`. -/
def acceptsMempool (w : World) (t : Tx) : Bool :=
  !t.ins.isEmpty && w.fresh t.id && w.refsOk t && w.live t

/-- `c` may extend the chain: not already confirmed, the same transaction as
any seen one with its id, and every input a confirmed, unspent output. -/
def acceptsBlockTx (w : World) (c : Tx) : Bool :=
  !w.confirmed c.id &&
    (w.seen.all fun x => x.id != c.id || x == c) &&
    w.refsOk c &&
    c.ins.all fun op => w.confirmed op.txid && !w.chain.any (·.spends op)
```

`refsOk` requires every input to name a smaller id with an existing output,
which is where the topological numbering is enforced. A block transaction
must spend confirmed, unspent outputs, so the chain never double spends
(`double_spend_block_tx_rejected` checks one such rejection).

The backend's rebroadcast verdict reads `pool`, not `seen`:

`Formal/Wallet/Spec.lean:254-263`

```lean
/-- The backend can see `op` as spendable: an unspent confirmed output, or an
output of a mempool transaction. -/
def available (w : World) (op : OutPoint) : Bool :=
  (w.chain.any fun c => c.id == op.txid && op.idx < c.outs.length) &&
      !w.chain.any (·.spends op) ||
    w.pool.any fun p => p.id == op.txid && op.idx < p.outs.length

/-- `chain.ErrMissingInputs` / `ErrMissingInputsOrSpent`: some input is not
available to the backend. -/
def missingInputs (w : World) (t : Tx) : Bool := t.ins.any fun op => !w.available op
```

This is `TestMempoolAccept` (`chain/bitcoind_client.go:324`) reduced to the
missing-inputs outcome.

### The store (`Formal/Wallet/Store.lean`)

`Formal/Wallet/Store.lean:35-57`

```lean
inductive Status
  | pending
  | published
  | replaced
  | failed
deriving DecidableEq, Repr

/-- `tx_status IN (0, 1)`. -/
def Status.isLive : Status → Bool
  | .pending | .published => true
  | _ => false

/-- One `transactions` row. -/
structure Row where
  tx : Tx
  status : Status
  block : Option Nat
deriving DecidableEq, Repr

/-- The SQL store: the wallet's rows, oldest first. -/
structure Store where
  rows : List Row
deriving DecidableEq, Repr
```

`Status` is the `tx_status` column
(`wallet/internal/sql/sqlite/migrations/000006_transactions.up.sql:43-49`)
without code 4, Orphaned, which only a coinbase reaches on disconnect and
which the model leaves out. `Status.isLive` is the SQL fragment
`tx_status IN (0, 1)` that every view repeats. A `Row` stands for a
`transactions` row together with its `tx_inputs` rows and its outputs: the
`Tx` carries both. `block` is `block_height`, `none` for an unmined row.

The store is a list in insertion order. Ids are unique within it (the
invariant field `rowIds`), which stands for `uidx_transactions_hash`
(`000006_transactions.up.sql:79`). The Go code also scopes rows by
`wallet_id`; the model is one wallet.

### Events and the step function (`Formal/Wallet/Run.lean`)

`Formal/Wallet/Run.lean:67-97`

```lean
inductive Event
  /-- The backend accepts `t` into its mempool. -/
  | mempool (t : Tx)
  /-- A block with these transactions connects to the canonical chain. -/
  | block (txs : List Tx)
  /-- The tip block disconnects; its transactions return to the mempool. -/
  | disconnect
  /-- The backend drops `id` from its mempool (eviction or restart). -/
  | drop (id : TxId)
  /-- The rebroadcast pass judges unmined row `id` (#1631). -/
  | rebroadcast (id : TxId)
  /-- The wallet records its own transaction before sending it. -/
  | author (t : Tx)
  /-- The backend accepts the wallet's send of `t`. -/
  | sendOk (t : Tx)
  /-- The backend refuses the wallet's send of `t`. -/
  | sendFail (t : Tx) (why : SendFail)
  /-- `DeleteUnminedTx` on row `id`: the broadcast cleanup or the user. -/
  | remove (id : TxId)
  /-- The second half of a rebroadcast: a verdict computed earlier is
  applied to row `id` now. -/
  | applyVerdict (id : TxId) (missing : Bool)
  /-- The tip block disconnects, and the store is not told. -/
  | missedDisconnect
deriving DecidableEq, Repr

/-- World plus store. -/
structure Sys where
  world : World
  store : Store
deriving DecidableEq, Repr
```

The step function updates the world on every valid event and writes the
store only for what the backend delivers. Which transactions are delivered
is a parameter:

`Formal/Wallet/Run.lean:107-112`

```lean
/-- Which transactions the backend delivers to the syncer in a state. -/
abbrev Delivery := Sys → Tx → Bool

/-- The exact filter: relevance to the watch set of a rule. -/
def ruleDelivery (rule : WatchRule) (owned : List Script) : Delivery :=
  fun x t => relevant owned (x.store.watchSet owned rule) t
```

The general theorems quantify over every `Delivery` that satisfies a
coverage hypothesis (section 6), not over `ruleDelivery` only. A theorem
about the exact filter would say nothing about bitcoind, which delivers more
than the filter asks for (`filterTx` at `chain/bitcoind_client.go:1363`
delivers a previously seen mempool transaction again when it confirms), or
about neutrino, which matches scripts.

`Formal/Wallet/Run.lean:127-144`

```lean
/-- Accept one mempool transaction: the world records it, and the store
records it if the backend delivers it. -/
def mempoolStepD (deliver : Delivery) (x : Sys) (t : Tx) : Sys :=
  if x.world.acceptsMempool t then
    let w := { x.world with seen := x.world.seen ++ [t],
                            pool := x.world.poolAccept t }
    let s := if deliver x t then x.store.recordUnmined t else x.store
    ⟨w, s⟩
  else x

/-- Confirm one block transaction at height `h`, if it is valid. -/
def blockTxStepD (deliver : Delivery) (h : Nat) (x : Sys) (c : Tx) : Sys :=
  if x.world.acceptsBlockTx c then
    let w := { x.world with chain := x.world.chain ++ [c],
                            pool := x.world.poolConfirm c }
    let s := if deliver x c then x.store.recordMined c h else x.store
    ⟨w, s⟩
  else x
```

Delivery is evaluated against the system just before the transaction is
applied, which models the syncer reading its watch set, then recording.

`Formal/Wallet/Run.lean:175-218`

```lean
/-- The backend already has `t`: `checkMempool` reports it known or
confirmed, and `broadcastTx` returns without recording. -/
def knows (x : Sys) (t : Tx) : Bool :=
  x.world.pool.any (·.id == t.id) || x.world.confirmed t.id

/-- One event, with separate deliveries for mempool notifications (`md`)
and block transactions (`bd`). The backend pushes the two through
different channels, and `Exact` assumes nothing about the first. -/
def stepMB (md bd : Delivery) (x : Sys) : Event → Sys
  | .mempool t | .sendOk t => x.mempoolStepD md t
  | .block txs =>
    addBlockSize x.world.chain.length
      (txs.foldl (blockTxStepD bd x.world.blocks.length) x)
  | .disconnect => x.disconnectStep
  | .drop id => { x with world := { x.world with pool := x.world.poolDrop id } }
  | .rebroadcast id =>
    { x with store := x.store.rebroadcast x.world.missingInputs id }
  | .author t =>
    if x.knows t then x
    else { x with store := x.store.swallow (x.store.recordUnminedE t) }
  | .sendFail t .invalid => { x with store := x.store.remove t.id }
  | .sendFail _ .retained => x
  | .remove id => { x with store := x.store.remove id }
  | .applyVerdict id missing =>
    { x with store := x.store.rebroadcast (fun _ => missing) id }
  | .missedDisconnect => { x with world := x.disconnectStep.world }

/-- The first error the block path would hit: each valid, delivered block
transaction runs the `Except` write (`Store.recordMinedE`) against the store
the previous one produced. In Go an error aborts the batch, and the syncer
retries the same block, so `some _` is a permanent stall. -/
def blockErr (bd : Delivery) (h : Nat) : Sys → List Tx → Option Store.StoreErr
  | _, [] => none
  | x, c :: cs =>
    let rest := blockErr bd h (x.blockTxStepD bd h c) cs
    if x.world.acceptsBlockTx c && bd x c then
      match x.store.recordMinedE c h with
      | .error e => some e
      | .ok _ => rest
    else rest

/-- One event under one delivery for both channels. -/
def stepD (deliver : Delivery) (x : Sys) (ev : Event) : Sys :=
  x.stepMB deliver deliver ev
```

A block is a left fold of `blockTxStepD` over its transactions, so each
transaction is applied against the store the previous one produced. That is
what one committed batch does in `applyStoreTxBatch`
(`wallet/wallet_syncer.go:1243`). `Sys.run rule owned evs` folds `stepD`
under `ruleDelivery rule owned` from the empty system.

The comparisons between store and spec:

`Formal/Wallet/Run.lean:272-291`

```lean
/-- The store agrees with the spec on both views: the wallet coins
(`ListUnspent`, which callers such as lnd read) and the spendable coins
(selection and balance). -/
def agrees (owned : List Script) (x : Sys) : Bool :=
  setEq (x.store.utxos owned) (x.world.specUtxos owned) &&
    setEq (x.store.spendable owned) (x.world.specSpendable owned)

/-- No phantom coin: every wallet coin the store lists is a spec coin. This
is the safety property. -/
def phantomFree (owned : List Script) (x : Sys) : Bool :=
  subset (x.store.utxos owned) (x.world.specUtxos owned)

/-- The store understates at most: no phantom coin, and no spendable coin
the spec would not select. -/
def conservative (owned : List Script) (x : Sys) : Bool :=
  x.phantomFree owned && subset (x.store.spendable owned) (x.world.specSpendable owned)

/-- The store lists a coin the spec does not have (a phantom). -/
def unsound (owned : List Script) (x : Sys) : Bool :=
  !x.phantomFree owned
```

`setEq` and `subset` (`Formal/Wallet/Basic.lean:105-109`) compare by
membership, so order and duplicates do not matter to them. Duplicates are
handled separately in `Balance.lean` (section 7).

### What was simplified, and why it is sound

* **No `wallet_id`, no accounts.** Every view filters by one wallet, and the
  model is one wallet.
* **No coinbase.** A transaction with no inputs is a confirmed funding
  transaction; `acceptsMempool` refuses one. Coinbase orphaning on
  disconnect (status 4) is out of scope, and `Store.disconnect` says so.
* **Outputs carry values but no lock state.** Leases and `IsLocked` filter
  the selection set further. They remove coins, so a phantom-free superset
  stays phantom-free.
* **Numbered txids.** The order is a modelling device for termination. Real
  transactions also form a DAG under "spends an output of", so the numbering
  is a topological order of the real graph and loses nothing.

## 3. Spec against store

This section sets each store view beside the SQL it transcribes, then
beside the spec view it is compared with.

### Eligibility

`Formal/Wallet/Store.lean:82-97`

```lean
def badAncF : Nat → Store → Row → Bool
  | 0, _, _ => false
  | n + 1, s, a =>
    !a.status.isLive ||
      (a.block.isNone &&
        (s.confirmedConflict a.tx || a.tx.ins.any fun op =>
          match s.find op.txid with
          | none => false
          | some p => badAncF n s p))

/-- Enough fuel for the descendant walk: one round per row. -/
def fuel (s : Store) : Nat := s.rows.length + 1

/-- `eligible_transactions`. -/
def eligible (s : Store) (r : Row) : Bool :=
  r.status.isLive && (r.block.isSome || !badAncF (r.tx.id + 1) s r)
```

`wallet/internal/sql/sqlite/migrations/000006_transactions.up.sql:208-257`

```sql
CREATE VIEW eligible_transactions AS
SELECT
    t.wallet_id,
    t.id
FROM transactions AS t
WHERE
    t.tx_status IN (0, 1)
    AND (
        t.block_height IS NOT NULL
        OR NOT EXISTS (
            WITH RECURSIVE ancestors (id, tx_status, block_height) AS (
                SELECT
                    t.id,
                    t.tx_status,
                    t.block_height
                UNION
                SELECT
                    parent.id,
                    parent.tx_status,
                    parent.block_height
                FROM ancestors AS ancestor
                CROSS JOIN tx_inputs AS claim
                    ON claim.wallet_id = t.wallet_id AND ancestor.id = claim.tx_id
                INNER JOIN transactions AS parent
                    ON parent.wallet_id = t.wallet_id AND claim.prev_tx_hash = parent.tx_hash
                WHERE ancestor.block_height IS NULL AND ancestor.tx_status IN (0, 1)
            )

            SELECT 1 FROM ancestors AS ancestor
            WHERE
                ancestor.tx_status NOT IN (0, 1)
                OR (
                    ancestor.block_height IS NULL
                    AND EXISTS (
                        SELECT 1 FROM tx_inputs AS claim
                        CROSS JOIN tx_inputs AS other
                            ON
                                claim.wallet_id = other.wallet_id
                                AND claim.prev_tx_hash = other.prev_tx_hash
                                AND claim.prev_output_index = other.prev_output_index
                                AND claim.tx_id != other.tx_id
                        INNER JOIN transactions AS confirmed
                            ON other.wallet_id = confirmed.wallet_id AND other.tx_id = confirmed.id
                        WHERE
                            claim.wallet_id = t.wallet_id AND claim.tx_id = ancestor.id
                            AND confirmed.block_height IS NOT NULL
                    )
                )
        )
    );
```

The correspondence, clause by clause:

| SQL | Lean |
|---|---|
| `t.tx_status IN (0, 1)` | `r.status.isLive` |
| `t.block_height IS NOT NULL OR NOT EXISTS (...)` | `r.block.isSome \|\| !badAncF ...` |
| recursive `ancestors`, extended only from an ancestor with `block_height IS NULL AND tx_status IN (0, 1)` | `badAncF` recurses into parents only under `a.block.isNone` after `!a.status.isLive` failed |
| `ancestor.tx_status NOT IN (0, 1)` | `!a.status.isLive` |
| an unmined ancestor with an input that a confirmed row also spends | `a.block.isNone && s.confirmedConflict a.tx` |
| parent joined by `prev_tx_hash = parent.tx_hash`; an unrecorded parent adds nothing | `match s.find op.txid with \| none => false` |

The SQL collects the ancestors, then asks whether any is bad. The Lean asks
"is this row bad, or is a parent bad" recursively. These compute the same
Boolean, and `bad_unfold` (`Formal/Wallet/Facts.lean:220`) states the
recursive equation the proofs use.

An ineligible row has stopped counting: its outputs are not coins and its
inputs no longer reserve anything. The invariant's `dead` field and
`Inv0.dead_of_not_eligible` (`Formal/Wallet/StoreInv.lean:210`) say that,
in a reachable state, an ineligible row is dead in the spec.

### Coins and claims

`Formal/Wallet/Store.lean:138-154`

```lean
def claimCounts (s : Store) (r : Row) : Bool :=
  r.status.isLive && (r.block.isSome || s.eligible r)

/-- Some counting claimant spends `op`. -/
def claimed (s : Store) (op : OutPoint) : Bool :=
  s.rows.any fun r => s.claimCounts r && r.tx.spends op

/-- Wallet coins (`LoadUtxoCacheRows`/`ListUTXOs` before the conflict flag). -/
def utxos (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter s.claimCounts).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op

/-- Spendable coins: wallet coins without `HasConflictingTx`, which is what
automatic selection and the `Balance` query use. -/
def spendable (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter fun r => s.claimCounts r && !s.conflictAffected r).flatMap
    fun r => (r.tx.ownedOutPoints owned).filter fun op => !s.claimed op
```

`wallet/internal/sql/sqlite/queries/utxos.sql:137-156`

```sql
    -- All eligible claimants reserve the credit, even without prior ownership.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN transactions AS spender
            ON claim.wallet_id = spender.wallet_id AND claim.tx_id = spender.id
        WHERE
            claim.wallet_id = t.wallet_id
            AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
            AND spender.tx_status IN (0, 1)
            AND (
                spender.block_height IS NOT NULL
                OR EXISTS (
                    SELECT 1 FROM eligible_transactions AS claimant
                    WHERE
                        claimant.wallet_id = claim.wallet_id
                        AND claimant.id = claim.tx_id
                )
            )
    );
```

`claimCounts` is that `spender` condition, and the same predicate selects
the creator rows (`utxos.sql:128-136`). Because `eligible` already
includes `isLive` and is true of every live confirmed row, `claimCounts r`
equals `s.eligible r`; the Lean keeps the SQL's two-clause shape so the
correspondence stays visible.

`conflictAffected` transcribes `conflict_affected_transactions`
(`000006_transactions.up.sql:264-293`), and `spendable` drops the rows the
Go selector skips with `if output.IsLocked || output.HasConflictingTx`
(`wallet/tx_creator.go`, near line 1676):

`Formal/Wallet/Store.lean:111-126`

```lean
def unminedAncF : Nat → Store → Row → List Row
  | 0, _, r => [r]
  | n + 1, s, r =>
    r :: r.tx.ins.flatMap fun op =>
      match s.find op.txid with
      | some p =>
        if p.block.isNone && p.status.isLive then unminedAncF n s p else []
      | none => []

/-- `conflict_affected_transactions`: an eligible unmined row whose branch
shares an input with another eligible unmined row. -/
def conflictAffected (s : Store) (r : Row) : Bool :=
  r.block.isNone && s.eligible r &&
    (unminedAncF (r.tx.id + 1) s r).any fun a =>
      s.rows.any fun peer =>
        peer.block.isNone && s.eligible peer && peer.tx.conflicts a.tx
```

### The two views side by side

| | Store (`Store.lean`) | Spec (`Spec.lean`) |
|---|---|---|
| Which transactions count | `claimCounts`: live status, and confirmed or not bad | `live`: confirmed, or no chain conflict and every parent live |
| What spends a coin | `claimed`: a counting row spends it | `spent`: a chain or live unconfirmed transaction spends it |
| Coins | `utxos` | `specUtxos` |
| Contest | `conflictAffected`: a recorded eligible unmined peer conflicts the branch | `contested`: a live unconfirmed transaction conflicts the branch |
| Spendable | `spendable` | `specSpendable` |
| Balance | `balance` | `specBalance` |

The two sides differ only in what they can see. The spec sees the whole
history; the store sees the rows the backend delivered. Every gap in the
scenarios is a transaction the store did not see: a confirmed killer that
was not delivered (phantom), a parent that was never recorded (phantom), a
peer the store does not hold (oversold spendable view).

### The watch set

What the store sees depends on what it asks the backend to watch. Every rule
watches owned scripts and the credit arm:

`Formal/Wallet/Store.lean:195-207`

```lean
/-- The credit arm, `outputs_to_watch`: credits of eligible rows not spent by
a confirmed claimant. -/
def creditArm (s : Store) (owned : List Script) : List OutPoint :=
  (s.eligibleRows).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op =>
      !s.rows.any fun c => c.block.isSome && c.tx.spends op

/-- The foreign-input arm over a chosen set of claimant rows: prevouts of
eligible unmined claimants that are not wallet credits. -/
def foreignArm (s : Store) (owned : List Script) (claimant : Row → Bool) :
    List OutPoint :=
  (s.eligibleRows.filter fun r => r.block.isNone && claimant r).flatMap
    fun r => r.tx.ins.filter fun op => !s.isCredit owned op
```

`wallet/internal/sql/sqlite/migrations/000007_utxos.up.sql:82-105`

```sql
CREATE VIEW outputs_to_watch AS
SELECT
    t.wallet_id,
    t.tx_hash,
    u.output_index,
    t.raw_tx
FROM utxos AS u
INNER JOIN transactions AS t ON u.tx_id = t.id
LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    (acc.id IS NULL OR NOT acc.no_chain_sync)
    AND EXISTS (
        SELECT 1 FROM eligible_transactions AS eligible
        WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
    )
    -- Recovery still watches unconfirmed-spent credits; a current block ends it.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN transactions AS spender ON claim.wallet_id = spender.wallet_id AND claim.tx_id = spender.id
        WHERE
            claim.wallet_id = t.wallet_id AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index AND spender.block_height IS NOT NULL
    );
```

The `no_chain_sync` filter is not modelled. The rules differ in the foreign
arm, which watches inputs that are not wallet credits:

`Formal/Wallet/Store.lean:248-257`

```lean
/-- The watched outpoints under a rule (`LoadWatchSet` / `ListOutputsToWatch`
outpoint arms). Owned scripts are always watched as well. -/
def watchSet (s : Store) (owned : List Script) : WatchRule → List OutPoint
  | .creditsOnly => s.creditArm owned
  | .allUnmined => s.creditArm owned ++ s.foreignArm owned fun _ => true
  | .ownedOnly => s.creditArm owned ++ s.foreignArm owned (s.ownsSomething owned)
  | .ownedBranch => s.creditArm owned ++ s.foreignArm owned (s.onOwnedBranch owned)
  | .ownedBranchConflicts =>
    s.creditArm owned ++ s.foreignArm owned fun r =>
      s.onOwnedBranch owned r || s.conflictsOwnedBranch owned r
```

| Rule | Foreign inputs watched | Where it comes from |
|---|---|---|
| `creditsOnly` | none | master (`LoadWatchSet`, `queries/addresses.sql:405-430`) |
| `allUnmined` | every eligible unmined row | #1632, branch `unmined-input-watch` |
| `ownedOnly` | eligible unmined rows that pay an owned script or spend a credit ("depth 1") | candidate |
| `ownedBranch` | eligible unmined rows that are owned, or an unmined live ancestor of one | candidate |
| `ownedBranchConflicts` | `ownedBranch` plus rows that directly conflict an owned branch | candidate |

The backend delivers a transaction when it pays an owned script or spends a
watched outpoint (`relevant`, `Formal/Wallet/Store.lean:263-264`, standing
for `filterTx`).

### Writes

`Formal/Wallet/Store.lean:312-335`

```lean
/-- `ApplyTxBatch` of one unconfirmed observation. A known txid is left as
is; a new one is validated (`validateCreateTxInputs`) and inserted. -/
def recordUnmined (s : Store) (t : Tx) : Store :=
  match s.find t.id with
  | some _ => s
  | none =>
    if s.invalidParent t || s.confirmedConflict t then s
    else ⟨s.rows ++ [⟨t, .published, none⟩]⟩

/-- `ApplyTxBatch` of one confirmed observation at height `h`. An unmined row
is confirmed in place (Replaced and Failed rows may be reused,
`checkReuseCreateTx`); a new row is validated against confirmed conflicts and
inserted. Either way `handleTxConflicts` runs afterwards. -/
def recordMined (s : Store) (t : Tx) (h : Nat) : Store :=
  match s.find t.id with
  | some r =>
    if r.block.isSome then s
    else
      let s' : Store := ⟨s.rows.map fun x => if x.tx.id == t.id then
        { x with status := .published, block := some h } else x⟩
      s'.handleConflicts t
  | none =>
    if s.confirmedConflict t then s
    else (⟨s.rows ++ [⟨t, .published, some h⟩]⟩ : Store).handleConflicts t
```

The Go counterparts are in `wallet/internal/db/txstore_common.go`:
`validateCreateTxInputs` (line 1297) runs `GetTxInputValidity`
(`queries/tx_inputs.sql:43-69`), whose `has_invalid_parent` and
`has_confirmed_conflict` are `invalidParent` and `confirmedConflict`. The Go
code ignores `has_invalid_parent` when a block is given, which is why
`recordMined` checks only `confirmedConflict`. `checkReuseCreateTx`
(line 1057) reuses any unmined row whatever its status, which is why the
`some r` branch does not look at `r.status`: a Replaced or Failed row is
confirmed in place and becomes Published.

`Formal/Wallet/Store.lean:282-304`

```lean
def descendantsF : Nat → Store → List TxId → List TxId
  | 0, _, ids => ids
  | n + 1, s, ids =>
    let next := (s.rows.filter fun r =>
      r.block.isNone && r.status.isLive && !ids.contains r.tx.id &&
        r.tx.ins.any fun op => ids.contains op.txid).map (·.tx.id)
    if next.isEmpty then ids else descendantsF n s (ids ++ next)

/-- Set the status of the rows whose id is in `ids`. -/
def setStatus (s : Store) (ids : List TxId) (st : Status) : Store :=
  ⟨s.rows.map fun r => if ids.contains r.tx.id then { r with status := st }
    else r⟩

/-- `handleTxConflicts` for a transaction `t` confirmed in a block: direct
unmined live-status claimants of `t`'s inputs become Replaced, and their
unmined descendants Failed. -/
def handleConflicts (s : Store) (t : Tx) : Store :=
  let roots := (s.rows.filter fun r =>
    r.block.isNone && r.status.isLive && r.tx.conflicts t).map (·.tx.id)
  if roots.isEmpty then s
  else
    let desc := (descendantsF s.fuel s roots).filter fun id => !roots.contains id
    (s.setStatus roots .replaced).setStatus desc .failed
```

`handleTxConflicts` (`txstore_common.go:1247`) captures the descendants
before it changes the roots, and so does the Lean: `desc` is computed from
`s`, then both `setStatus` calls run. The descendant walk is a fixpoint
iteration: each round adds the unmined live rows that spend an output of an
id already collected. `fuel` is the row count plus one, which is enough
because each productive round adds at least one new row.

The #1631 verdict and its guard:

`Formal/Wallet/Store.lean:347-365`

```lean
/-- The #1631 guard: no input's parent is an unconfirmed wallet transaction. -/
def parentsConfirmed (s : Store) (t : Tx) : Bool :=
  t.ins.all fun op => match s.find op.txid with
    | some p => p.block.isSome
    | none => true

/-- The #1631 decision kernel (`invalidateDeadUnminedTx`): a Published,
unmined row whose rebroadcast the backend refuses for missing inputs, and
whose recorded parents are all confirmed, is invalidated. `missing` is the
backend's verdict on the row's transaction. -/
def shouldInvalidate (s : Store) (missing : Tx → Bool) (r : Row) : Bool :=
  r.block.isNone && r.status == .published && missing r.tx &&
    s.parentsConfirmed r.tx

/-- One rebroadcast verdict on row `id`. -/
def rebroadcast (s : Store) (missing : Tx → Bool) (id : TxId) : Store :=
  match s.find id with
  | some r => if s.shouldInvalidate missing r then s.invalidate id else s
  | none => s
```

Each write also has an `Except`-valued transcription that returns the Go
error, following `handleExistingCreateTx` (`txstore_common.go:1368`) branch
by branch. The confirmed one:

`Formal/Wallet/Store.lean:441-453`

```lean
def recordMinedE (s : Store) (t : Tx) (h : Nat) : Except StoreErr Store :=
  match s.find t.id with
  | some r =>
    if r.block.isSome then
      if r.block == some h then
        (s.validate t true).map fun _ => s.handleConflicts t
      else .error .alreadyExists
    else
      let s' := s.confirmInPlace t h
      (s'.validate t true).map fun _ => s'.handleConflicts t
  | none =>
    (s.validate t true).map fun _ =>
      (⟨s.rows ++ [⟨t, .published, some h⟩]⟩ : Store).handleConflicts t
```

It differs from `recordMined` in two places. A row already confirmed in
another block is `ErrTxAlreadyExists` rather than a no-op, and the reuse
path replays `validateCreateTxInputs` after confirming in place, so a
confirmed conflict is `ErrTxInputConflict` there too. `recordUnminedE` is
the mempool counterpart, `removeE` transcribes `DeleteUnminedTxWithOps`
(`txstore_deleteunminedtx_common.go:36`), and `swallow` is what the mempool
path keeps after an error. Section 7 shows when the two forms agree.

The kvdb store is modelled only for late notices: its unmined insert
(`recordUnminedKvdb` in `Formal/Wallet/Store.lean`) refuses a
transaction only when an input is a confirmed wallet credit that a confirmed
row spends, and its coin view (`utxosKvdb`) has no eligibility
walk.

## 4. Worked examples

Each example below gives the trace as Lean defines it, the state after each
event, and the theorem that pins the outcome. The states were printed by
evaluating `Sys.step` on each prefix. Notation: a row is `id:Status`, with
`@h` for a confirmed row and `(inelig)` for an ineligible one; `watch` is
the rule's watch set after the event; `utxos` and `spend` are the store's
views and `specU` and `specS` the spec's. `pool` lists the backend's mempool
by id.

The cast is shared (`Formal/Wallet/Scenarios.lean:41-55`):

```lean
/-- The wallet owns script 1. -/
def owned : List Script := [1]

/-- Coin `i` of the confirmed funding transaction. -/
def B (i : Nat) : OutPoint := ⟨1, i⟩

/-- The coin the payer first pays the wallet from. -/
def A : OutPoint := B 0

/-- Confirmed funding: `n + 1` coins of the payer. -/
def fund (n : Nat) : Tx :=
  ⟨1, [], (List.range (n + 1)).map fun _ => ⟨2, 1000⟩⟩

/-- tx1: the payer pays the wallet from `A`. -/
def tx1 : Tx := ⟨2, [A], [⟨1, 900⟩]⟩
```

Script 1 is the wallet's, 2 the payer's, 3 a third party's.

### Example 1: the replaced payment on master (#1620)

`Formal/Wallet/Scenarios.lean:73-84`

```lean
/-- tx2: the replacement that pays the payer back. -/
def tx2 : Tx := ⟨3, [A], [⟨2, 950⟩]⟩

/-- The #1620 trace. -/
def replacedPayment : List Event :=
  [.block [fund 0], .mempool tx1, .mempool tx2, .block [tx2]]

/-- After step 4, master lists `2:0` while the spec lists nothing. -/
theorem replaced_payment_confirms_master_phantom :
    (Sys.run .creditsOnly owned replacedPayment).store.spendable owned = [⟨2, 0⟩] ∧
    (Sys.run .creditsOnly owned replacedPayment).world.specSpendable owned = [] := by
  decide
```

Under `creditsOnly`:

| Step | Event | Store | watch | utxos / spend | specU / specS | pool |
|---|---|---|---|---|---|---|
| 1 | `fund 0` confirms | empty | {} | {} / {} | {} / {} | [] |
| 2 | tx1 in mempool | `2:Pub` | {2:0} | {2:0} / {2:0} | {2:0} / {2:0} | [2] |
| 3 | tx2 in mempool | `2:Pub` | {2:0} | {2:0} / {2:0} | {2:0} / {} | [3] |
| 4 | tx2 confirms | `2:Pub` | {2:0} | {2:0} / {2:0} | {} / {} | [] |

`fund 0` pays the payer, not the wallet, so no rule records it. tx1 pays
the wallet and is delivered. tx2 spends `A`, which master does not watch,
and pays only the payer, so it is never delivered, neither at step 3 nor
when it confirms at step 4. tx1 stays Published and eligible, so `2:0` stays
listed. In the spec tx2's confirmation kills tx1, so the spec has no coin:
`2:0` is a phantom. At step 3 there is no phantom yet (tx1 can still
confirm), but the spec already calls `2:0` contested while master sells it
(`replacement_in_mempool_master_overselects`).

Under `ownedBranch` the watch set after step 2 is `{2:0, 1:0}`: tx1 is an
owned unmined row, so its foreign input `A = 1:0` is watched. tx2 spends
`1:0`, so it is delivered at step 3 and recorded as `3:Pub`; the spendable
view is now empty because tx1 and tx2 conflict (`conflictAffected`). At step
4 tx2 confirms, `handleConflicts` marks tx1 Replaced, and the store agrees
with the spec: `rows = [2:Repl(inelig), 3:Pub@1]`, every view empty.
`replaced_payment_confirms_input_watch_exact` states this for all four
input-watching rules.

### Example 2: depth 1 misses a recorded parent (U3)

`Formal/Wallet/Scenarios.lean:404-428`

```lean
/-- The first payment. -/
def t0 : Tx := ⟨90, [A, B 2], [⟨1, 1500⟩]⟩
/-- Its mempool replacement, paying the payer. -/
def d1 : Tx := ⟨91, [A, B 1], [⟨2, 1900⟩]⟩
/-- The second payment, from the replacement's change. -/
def t3 : Tx := ⟨92, [⟨91, 0⟩], [⟨1, 1800⟩]⟩
/-- The confirmed spender of `B 2`. -/
def y3 : Tx := ⟨93, [B 2], [⟨2, 900⟩]⟩
/-- The confirmed spender of `B 1`. -/
def x3 : Tx := ⟨94, [B 1], [⟨2, 900⟩]⟩

/-- The trace. -/
def ownedParentDies : List Event :=
  [.block [fund 2], .mempool t0, .mempool d1, .mempool t3, .block [y3],
   .block [x3]]

/-- Depth 1 overstates; owned branches, owned branches plus conflicters,
and #1632 are exact. -/
theorem owned_parent_dies_depth1_overstates :
    (Sys.run .ownedOnly owned ownedParentDies).store.spendable owned = [⟨92, 0⟩] ∧
    (Sys.run .ownedOnly owned ownedParentDies).world.specSpendable owned = [] ∧
    (Sys.run .ownedBranch owned ownedParentDies).agrees owned = true ∧
    (Sys.run .ownedBranchConflicts owned ownedParentDies).agrees owned = true ∧
    (Sys.run .allUnmined owned ownedParentDies).agrees owned = true := by
  decide +kernel
```

Under `ownedOnly`, with the #1631 verdict on `d1` appended as step 7:

| Step | Event | Store | watch | utxos / spend | specU / specS |
|---|---|---|---|---|---|
| 1 | `fund 2` confirms | empty | {} | {} / {} | {} / {} |
| 2 | t0 = {A, B2} pays wallet | `90:Pub` | {90:0, 1:0, 1:2} | {90:0} / {90:0} | {90:0} / {90:0} |
| 3 | d1 = {A, B1} replaces t0 | `90:Pub, 91:Pub` | {90:0, 1:0, 1:2} | {90:0} / {} | {90:0} / {} |
| 4 | t3 = {d1:0} pays wallet | `90, 91, 92`, all Pub | {90:0, 92:0, 1:0, 1:2, 91:0} | {90:0, 92:0} / {} | {90:0, 92:0} / {} |
| 5 | y3 = {B2} confirms | `90:Repl(inelig), 91:Pub, 92:Pub, 93:Pub@1` | {92:0, 91:0} | {92:0} / {92:0} | {92:0} / {92:0} |
| 6 | x3 = {B1} confirms | unchanged | {92:0, 91:0} | {92:0} / {92:0} | {} / {} |
| 7 | rebroadcast d1 | `91:Fail(inelig), 92:Fail(inelig)` | {} | {} / {} | {} / {} |

Step 3: `d1` is recorded because it spends the watched `A`. It pays nothing
to the wallet and spends no wallet credit, so under depth 1 its other input
`B 1 = 1:1` is never watched. Step 4: `t3` is owned, so its input `91:0` is
watched, but `d1`'s input `1:1` is still not. Step 6: `x3` spends `1:1`, which
nothing watches, so it is not delivered. In the spec `x3` kills `d1` and
therefore `t3`, so `92:0` is a phantom.

Under `ownedBranch`, `d1` is an unmined ancestor of the owned `t3`, so after
step 4 the watch set also holds `1:1`. `x3` is delivered at step 6, marks
`d1` Replaced and `t3` Failed, and the store agrees with the spec.

Step 7 is `owned_parent_dies_verdict_on_parent_heals`. The verdict on `t3`
itself would do nothing: `t3` has a recorded unconfirmed parent (`d1`), so
`parentsConfirmed` is false and the guard skips it. The verdict on `d1`
fires (its input `1:1` is spent on chain, so it reads as missing inputs, and
it has no recorded unconfirmed parent), and `invalidate` fails `d1` and its
descendant `t3` together.

This trace is also a counterexample to extending the run-level invariant to
`ownedOnly`: at step 6 the eligible unmined row `d1` is on an owned branch
and has a chain conflict, which the invariant field `main` (section 5)
forbids.

### Example 3: a rebroadcast verdict that is wrong, then heals

`Formal/Wallet/Scenarios.lean:495-511`

```lean
/-- The foreign unconfirmed parent. -/
def p5 : Tx := ⟨110, [A], [⟨2, 950⟩]⟩
/-- The wallet payment built on it. -/
def t5 : Tx := ⟨111, [⟨110, 0⟩], [⟨1, 900⟩]⟩

/-- The trace, up to the verdict. -/
def parentDropped : List Event :=
  [.block [fund 0], .mempool p5, .mempool t5, .drop p5.id, .rebroadcast t5.id]

/-- After step 5 the store hides the live `111:0`; after step 6 it agrees. -/
theorem parent_dropped_verdict_fails_payment_then_confirm_heals :
    (Sys.run .ownedBranch owned parentDropped).world.specSpendable owned
      = [⟨111, 0⟩] ∧
    (Sys.run .ownedBranch owned parentDropped).store.spendable owned = [] ∧
    (Sys.run .ownedBranch owned (parentDropped ++ [.block [p5, t5]])).agrees owned
      = true := by
  decide +kernel
```

Under `ownedBranch`, with the extension `.block [p5, t5]` as step 6:

| Step | Event | Store | watch | utxos / spend | specU / specS | pool |
|---|---|---|---|---|---|---|
| 1 | `fund 0` confirms | empty | {} | {} / {} | {} / {} | [] |
| 2 | p5 in mempool (not delivered) | empty | {} | {} / {} | {} / {} | [110] |
| 3 | t5 = {p5:0} pays wallet | `111:Pub` | {111:0, 110:0} | {111:0} / {111:0} | {111:0} / {111:0} | [110, 111] |
| 4 | backend drops p5 | `111:Pub` | {111:0, 110:0} | {111:0} / {111:0} | {111:0} / {111:0} | [] |
| 5 | rebroadcast t5 | `111:Fail(inelig)` | {} | {} / {} | {111:0} / {111:0} | [] |
| 6 | p5 and t5 confirm | `111:Pub@1` | {111:0} | {111:0} / {111:0} | {111:0} / {111:0} | [] |

Step 4 removes `p5` and its descendant `t5` from the backend's mempool
(`poolDrop` follows Core's `removeRecursive`), but both stay in `seen` and
both are still live: nothing conflicts them. Step 5 asks the backend to
accept `t5`. Its input `110:0` is neither a confirmed output nor an output
of a pooled transaction, so `missingInputs` is true. `p5` was never
recorded, so `parentsConfirmed` is vacuously true and the guard does not
stop it. `t5` becomes Failed although it can still confirm: the store now
understates. Step 6 confirms both. `t5` pays the wallet, so it is
delivered, and `recordMined` reuses the Failed row in place, which is the
`checkReuseCreateTx` behaviour. `heal_on_confirm` (section 7) proves this
healing in general.

This understatement is harmless for safety. Its sibling
`parent_dropped_verdict_frees_spent_coin` is not: there the wrongly Failed
transaction spends a wallet coin, and failing it releases the claim, so the
coin is listed again while a live transaction spends it. That is a phantom,
and it is why `rebroadcast_inv` needs the hypothesis `ParentsPooled`
(section 6).

### How `decide` proves these

Every scenario theorem is a closed proposition: no variables, only
concrete transactions and events. Each conjunct is either a `Bool` equation
(`... .agrees owned = true`) or an equation between lists of outpoints, and
every type involved derives `DecidableEq`. So the proposition has a
`Decidable` instance, a small program that computes `true` or `false`.

`decide` asks Lean to evaluate that instance. If it reduces to `isTrue`,
the proof term is `of_decide_eq_true (Eq.refl true)`, and the kernel checks
it by evaluating the same program again. Nothing outside the kernel is
trusted. The cost is evaluation by term reduction, which is far slower than
compiled code, so it works when the traces are small. Plain `decide` first
evaluates the instance in the elaborator, then the kernel checks it; `decide
+kernel` skips the elaborator pass and lets the kernel do the only
evaluation, which is faster on the larger traces (`rbf_cascade_20_hops`,
the late-notice traces). Both produce the same kind of proof term and use
the same axioms.

The definitions are written to make this work: fuelled recursion on `Nat`
instead of well-founded recursion (which the kernel reduces poorly), `Bool`
everywhere instead of `Prop`, lists instead of sets. Kernel arithmetic on
`Nat` literals uses GMP, so ids and values are cheap. The migration lane
shows the failure mode: a literal like 2^31 next to a free variable makes
the kernel unfold `Nat.sub` one unit at a time, and `Formal/Migration/Basic.lean`
seals such constants behind `opaque` to avoid it (section 8).

The whole of `Scenarios.lean`, 32 theorems over all rules, elaborates in
about 1.7 seconds. The largest single declaration takes about 0.6 seconds
of kernel checking. `native_decide` would be faster still, but it trusts the
compiler (`Lean.ofReduceBool`), and the tree does not use it.

`decide` proves only what it evaluates. A scenario theorem says nothing
about other traces. The general theorems in section 5 are proved by
induction, not evaluation.

## 5. Proof architecture

The general result is built in four layers: world validity, the store
invariant, preservation by each step, and safety from the invariant.

```mermaid
flowchart BT
  subgraph F["Facts and WorldInv"]
    live_unfold["live_unfold"]
    bad_unfold["bad_unfold"]
    mem_unminedAnc["mem_unminedAnc"]
    addSeen_winv["addSeen_winv"]
    addChain_winv["addChain_winv"]
    live_addChain["live_addChain"]
  end
  subgraph M["MempoolStep"]
    recordUnmined_push["Inv0.recordUnmined_push"]
    mempoolStepD_inv["mempoolStepD_inv"]
  end
  subgraph W["Weakens and BlockStep"]
    bad_mono["Weakens.bad_mono"]
    eligible_mono["Weakens.eligible_mono"]
    unminedAnc_mono["Weakens.unminedAnc_mono"]
    onOwnedBranch_mono["Weakens.onOwnedBranch_mono"]
    weakens_mapRows["weakens_mapRows"]
    handleConflicts_eq["handleConflicts_eq"]
    descendantsF_closed["descendantsF_closed"]
  end
  subgraph B["BlockInv"]
    confirm_existing["confirm_existing"]
    confirm_new["confirm_new"]
    blockTx_not_delivered["blockTx_not_delivered"]
    handleConflicts_inv["handleConflicts_inv"]
    blockTxStepD_inv["blockTxStepD_inv"]
    stepD_inv["stepD_inv"]
    runD_inv["runD_inv"]
    run_inv["run_inv"]
  end
  subgraph S["Safety"]
    live_of_branch["Inv.live_of_branch"]
    not_spent["Inv0.not_spent"]
    ownedLive["Inv.ownedLive_of_closed"]
    utxos_safe["Inv.utxos_safe"]
    runD_safe["runD_safe"]
  end
  subgraph R["Rebroadcast"]
    inv_demote["inv_demote"]
    invalidate_inv["invalidate_inv"]
    verdict_dead["verdict_dead"]
    rebroadcast_inv["rebroadcast_inv"]
    heal_on_confirm["heal_on_confirm"]
  end
  live_unfold --> addSeen_winv
  live_unfold --> live_addChain
  addSeen_winv --> mempoolStepD_inv
  recordUnmined_push --> mempoolStepD_inv
  mem_unminedAnc --> mempoolStepD_inv
  bad_unfold --> bad_mono
  bad_mono --> eligible_mono
  mem_unminedAnc --> unminedAnc_mono
  unminedAnc_mono --> onOwnedBranch_mono
  eligible_mono --> onOwnedBranch_mono
  weakens_mapRows --> handleConflicts_inv
  eligible_mono --> handleConflicts_inv
  onOwnedBranch_mono --> handleConflicts_inv
  handleConflicts_eq --> handleConflicts_inv
  descendantsF_closed --> handleConflicts_inv
  addChain_winv --> confirm_existing
  addChain_winv --> confirm_new
  live_addChain --> confirm_existing
  confirm_existing --> blockTxStepD_inv
  confirm_new --> blockTxStepD_inv
  blockTx_not_delivered --> blockTxStepD_inv
  handleConflicts_inv --> blockTxStepD_inv
  blockTxStepD_inv --> stepD_inv
  mempoolStepD_inv --> stepD_inv
  stepD_inv --> runD_inv
  runD_inv --> run_inv
  live_unfold --> live_of_branch
  bad_unfold --> live_of_branch
  live_of_branch --> ownedLive
  ownedLive --> utxos_safe
  not_spent --> utxos_safe
  utxos_safe --> runD_safe
  runD_inv --> runD_safe
  weakens_mapRows --> inv_demote
  onOwnedBranch_mono --> inv_demote
  inv_demote --> invalidate_inv
  descendantsF_closed --> invalidate_inv
  invalidate_inv --> rebroadcast_inv
  verdict_dead --> rebroadcast_inv
  blockTxStepD_inv --> heal_on_confirm
```

An arrow means "is used in the proof of". The graph shows the main lines;
`Formal/Wallet/Balance.lean` adds `utxoValue_le` on top of
`Inv0.utxos_safe` and the no-duplicate lemmas.

### Fuel and the unfolding lemmas

The recursive definitions (`liveF`, `badAncF`, `unminedAncF`,
`descendantsF`) take fuel. Evaluation needs it, but proofs want the plain
recursive equation. Each walk gets a stability lemma (any fuel above the id
gives the same answer, `World.liveF_stable` and `Store.badAncF_stable`) and
an unfolding lemma derived from it:

`Formal/Wallet/Facts.lean:136-154`

```lean
theorem live_unfold (w : World) (hord : w.Ordered) (t : Tx)
    (ht : ∀ op ∈ t.ins, op.txid < t.id) :
    w.live t = (w.confirmed t.id || (!w.chainConflict t && t.ins.all fun op =>
      match w.find op.txid with
      | none => false
      | some p => op.idx < p.outs.length && w.live p)) := by
  show liveF (t.id + 1) w t = _
  rw [liveF]
  congr 2
  apply all_congr'
  intro op hop
  cases hp : w.find op.txid with
  | none => rfl
  | some p =>
    have ⟨hpm, hpid⟩ := find_spec hp
    have := ht op hop
    simp only
    rw [liveF_stable w hord t.id (p.id + 1) p (hord p hpm) (by omega) (by omega)]
    rfl
```

The proof is typical of the lane. `show` restates the goal with `live`
unfolded to `liveF (t.id + 1)`. `rw [liveF]` takes one step of the
definition. `congr 2` and `all_congr'` reduce the goal to one input at a
time. For a found parent `p`, the remaining fuel is `t.id`, and the lemma
wants `p.id + 1`; `liveF_stable` says both give the same answer because
`p.id < t.id` (which is the hypothesis `ht`, and `omega` closes the
arithmetic side goals).

`World.Ordered` and `Store.Ordered` (`Formal/Wallet/Facts.lean:89, 170`)
state the topological numbering: every input of a member names a smaller
id. The invariants provide it, and every unfolding lemma takes it as an
argument. `bad_unfold` and `mem_unminedAnc` follow the same pattern for the
store's walks. After these lemmas, no proof outside `Facts.lean` mentions
fuel except where a walk is the object of study (`descendantsF_closed`).

Proofs about walks then use strong induction on an id bound: "for every
`k`, every row with id below `k` has the property". The `succ` case unfolds
the walk once and applies the induction hypothesis to the parents, whose ids
are smaller. `Inv0.dead_of_not_eligible`, `Inv.live_of_branch`,
`live_addChain` and the `Weakens` lemmas all have this shape.

### World validity: `WInv`

`Formal/Wallet/WorldInv.lean:29-37`

```lean
/-- The well-formedness of a reachable world. -/
structure WInv (w : World) : Prop where
  ord : w.Ordered
  uniq : ∀ a ∈ w.all, ∀ b ∈ w.all, a.id = b.id → a = b
  refs : ∀ x ∈ w.all, ∀ op ∈ x.ins, ∃ p ∈ w.all, p.id = op.txid ∧ op.idx < p.outs.length
  noDouble : ∀ c ∈ w.chain, ∀ d ∈ w.chain, c.conflicts d = false
  closed : ∀ c ∈ w.chain, ∀ op ∈ c.ins, w.confirmed op.txid = true
  chainIds : w.chain.Pairwise fun a b => a.id ≠ b.id
  seenIds : w.seen.Pairwise fun a b => a.id ≠ b.id
```

| Field | Says | Needed for |
|---|---|---|
| `ord` | inputs name smaller ids | every unfolding lemma |
| `uniq` | one transaction per id across chain and seen | lookups by id return the right transaction |
| `refs` | every input names an existing output | `live_parent`: a live transaction's parents exist and are live |
| `noDouble` | the chain has no double spend | a chain transaction is live (`live_of_chain`) |
| `closed` | chain transactions spend chain outputs | the chain is a valid prefix |
| `chainIds`, `seenIds` | no id repeats within each list | the spec views list each coin once (`Balance`) |

`addSeen_winv` and `addChain_winv` show that an accepted mempool or block
transaction keeps `WInv`. The validity checks in `acceptsMempool` and
`acceptsBlockTx` exist to make these lemmas true: without `fresh`, `uniq`
fails; without `refsOk`, `ord` and `refs` fail; without the "confirmed,
unspent input" check, `noDouble` and `closed` fail.

`live_addChain` (`Formal/Wallet/WorldInv.lean:383`) is the key world lemma
for the block step: liveness only shrinks when a block transaction connects.
A transaction that was dead stays dead (`dead_addChain` in `BlockInv.lean`
restates it for the proofs).

### The store invariant: `Inv0` and `Inv`

`Formal/Wallet/StoreInv.lean:149-177`

```lean
/-- The store invariant that holds under every rule. -/
structure Inv0 (owned : List Script) (w : World) (s : Store) : Prop where
  world : WInv w
  rows : ∀ r ∈ s.rows, r.tx ∈ w.all
  uniq : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b
  conf : ∀ r ∈ s.rows, r.block.isSome = true → r.tx ∈ w.chain ∧ r.status = .published
  dead : ∀ r ∈ s.rows, r.status.isLive = false → w.live r.tx = false
  recorded : ∀ t ∈ w.seen, t.paysOwned owned = true → w.live t = true →
    ∃ r ∈ s.rows, r.tx.id = t.id
  /-- Confirmed completeness: a confirmed payment to the wallet is a
  confirmed row. -/
  ccPay : ∀ t ∈ w.chain, t.paysOwned owned = true →
    ∃ r ∈ s.rows, r.tx.id = t.id ∧ r.block.isSome = true
  /-- Confirmed completeness: a confirmed spend of a wallet coin is a
  confirmed row. -/
  ccSpend : ∀ d ∈ w.chain, ∀ op ∈ d.ins, (∃ r ∈ s.rows, op ∈ r.tx.ownedOutPoints owned) →
    ∃ q ∈ s.rows, q.tx.id = d.id ∧ q.block.isSome = true
  /-- A live unconfirmed spend of a wallet coin is a row. -/
  mpSpend : ∀ u ∈ w.seen, w.live u = true → ∀ op ∈ u.ins,
    (∃ r ∈ s.rows, op ∈ r.tx.ownedOutPoints owned) → ∃ q ∈ s.rows, q.tx.id = u.id
  /-- Each id has one row, at one position: the store never lists a row
  twice, so its views list each coin once. -/
  rowIds : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id

/-- The full store invariant: `Inv0` plus watch sufficiency on owned
branches. -/
structure Inv (owned : List Script) (w : World) (s : Store) : Prop extends Inv0 owned w s where
  main : ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    s.onOwnedBranch owned r = true → w.chainConflict r.tx = false
```

Each field, why it is there, and what breaks without it:

| Field | Says | Why it is needed |
|---|---|---|
| `world` | the world is valid | every world lemma |
| `rows` | every row's transaction is in the world | rows can be looked up in the world; liveness of a row is defined |
| `uniq` | rows with the same id are equal | lookup by id returns the row in question |
| `conf` | a confirmed row is on the chain and Published | a confirmed row's coins are live; a confirmed row is never bad (`Inv0.not_bad_of_confirmed`) |
| `dead` | a row with a non-live status is dead in the spec | an ineligible row is dead (`dead_of_not_eligible`), so dropping its claim is right. A disconnect breaks this field (section 7) |
| `recorded` | a live seen payment to the wallet has a row | the mempool step: the store holds every live owned transaction |
| `ccPay` | a confirmed payment to the wallet is a confirmed row | a confirmed coin is never missed and its row is confirmed |
| `ccSpend` | a confirmed spend of a wallet coin is a confirmed row | `not_spent`: a listed coin has no confirmed spender in the spec. Without it, a phantom from an undelivered confirmed spend |
| `mpSpend` | a live unconfirmed spend of a wallet coin is a row | `not_spent` for unconfirmed spenders |
| `rowIds` | ids do not repeat in the list | each coin is listed once (`Balance`) |
| `main` | an eligible unmined row on an owned branch has no chain conflict | watch sufficiency: the backend delivered every confirmed killer of an owned branch. Without it, example 1 and example 2 |

`Inv0` is what holds under any rule that covers credits; `main` is what
`BranchDelivery` adds. `main` is the field the scenarios break: in example 1
under master, `tx1` is an eligible unmined owned row and `tx2` is a chain
conflict of it.

### Preservation by the mempool step

`mempoolStepD_inv` (`Formal/Wallet/MempoolStep.lean:207`) needs only
`CreditDelivery`. Its skeleton:

`Formal/Wallet/MempoolStep.lean:207-240`

```lean
theorem mempoolStepD_inv {deliver : Delivery} (hD : CreditDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (t : Tx) :
    Inv owned (x.mempoolStepD deliver t).world (x.mempoolStepD deliver t).store := by
  unfold Sys.mempoolStepD
  cases ha : x.world.acceptsMempool t with
  | false => simpa using h
  | true =>
  simp only [ite_true]
  obtain ⟨_, hfr, hrefs, hl⟩ := (acceptsMempool_iff _ t).mp ha
  have hw' := addSeen_winv h.world ha
  have hnoref := h.noref hfr
  have hnc := h.not_confirmed_of_fresh hfr
  have hordt : ∀ op ∈ t.ins, op.txid < t.id := fun op hop => ((refsOk_iff _ t).mp hrefs op hop).1
  have hlt : (x.world.addSeen t).live t = true := by
    rw [live_addSeen h.world t t (refs_id' hrefs)]; exact hl
  have hold : ∀ r ∈ x.store.rows, (x.world.addSeen t).live r.tx = x.world.live r.tx :=
    fun r hr => live_addSeen_old h.world t (h.rows r hr)
  -- A row is never created by `t`, since nothing references a fresh id.
  have hnotchild : ∀ y ∈ x.world.all, ∀ op ∈ y.ins, op.txid ≠ t.id := by
    intro y hy op hop heq
    obtain ⟨p, hp, hid⟩ := refs_id h.world hy op hop
    exact (fresh_iff _ t.id).mp hfr p hp (hid.trans heq)
  -- The store does not change.
  have hsame : t.paysOwned owned = false →
      (∀ op ∈ t.ins, ∀ r ∈ x.store.rows, op ∉ r.tx.ownedOutPoints owned) →
      Inv owned (x.world.addSeen t) x.store := by
    intro hpo hns
    refine ⟨⟨hw', ?_, h.uniq, ?_, ?_, ?_, h.ccPay, h.ccSpend, ?_, h.rowIds⟩, ?_⟩
    · intro r hr; rw [addSeen_all]; exact List.mem_append_left _ (h.rows r hr)
    · intro r hr hb; exact h.conf r hr hb
    · intro r hr hs; rw [hold r hr]; exact h.dead r hr hs
    · intro u hu hpu hlu
      simp only [World.addSeen, List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | hu
```

The structure:

1. `unfold` the step and `cases` on the validity check. An invalid event
   changes nothing, and `simpa using h` closes it.
2. Collect facts about the new world: it is valid (`addSeen_winv`), `t` is
   live in it, every old transaction keeps its liveness (`live_addSeen_old`:
   no existing transaction references the fresh id, and liveness of an
   existing transaction reads only the chain and its own ancestors), and
   nothing references the fresh id.
3. Two branches for the store. `hsame` handles "not delivered": the store is
   unchanged, and each `Inv` field is rebuilt by `refine ⟨...⟩` with one
   goal per field. If `t` was not delivered, `CreditDelivery` shows it
   neither pays the wallet nor spends a wallet credit, so `recorded` and
   `mpSpend` hold with no new row. The other branch handles "delivered":
   `Inv0.recordUnmined_push` shows the insert always succeeds (neither SQL
   check fires on a live transaction in a state satisfying `Inv0`) and the
   push lemmas in the same file (`eligible_push`, `unminedAncF_push`,
   `badAncF_push`) show the new row does not change any old row's
   eligibility or walks, because no old row references the fresh id.
4. A final `cases hdel` on whether the delivery fired.

`main` is the subtle part. A new owned row puts its recorded unmined
ancestors on an owned branch, so `main` must now hold for rows it did not
cover before. `t` is live, so each of those ancestors is live
(a local induction `hwalk` over the walk, using `live_parent`), and a live
transaction has no chain conflict (`not_chainConflict_of_live`). No old row spends an output of `t`, so `t` does not
change any old row's eligibility.

### Preservation by the block step: weakening

The block step writes twice: it confirms or inserts `c`'s row, then demotes
its competitors. The proof of `main` must show that neither write puts a new
eligible unmined row on an owned branch with a chain conflict. Rather than
redo that for each write, `Weakens.lean` defines what such a write is:

`Formal/Wallet/Weakens.lean:57-68`

```lean
/-- `s'` is a weakening of `s`, where only ids satisfying `newConf` may become
confirmed or new. -/
structure Weakens (owned : List Script) (newConf : Nat → Prop) (s s' : Store) : Prop where
  fwd : ∀ id a, s.find id = some a → ∃ a', s'.find id = some a' ∧ a'.tx = a.tx ∧
    (a.status.isLive = false → a'.status.isLive = false) ∧
    (a.block.isSome = true → a'.block.isSome = true) ∧
    (a'.block.isSome = true → a.block = none → newConf id)
  bwd : ∀ id a', s'.find id = some a' → (∃ a, s.find id = some a) ∨ newConf id
  newConfirmed : ∀ id a', newConf id → s'.find id = some a' → a'.block.isSome = true
  newNotBad : ∀ id a, newConf id → s.find id = some a → a.block = none → s.bad a = false
  owns : ∀ id a a', s.find id = some a → s'.find id = some a' →
    s'.ownsSomething owned a' = true → s.ownsSomething owned a = true
```

A weakening keeps every row's transaction, never revives a status, never
unconfirms, and only confirms or adds the ids in `newConf`. Under these
conditions the monotonicity lemmas hold:

* `Weakens.bad_mono`: a bad row stays bad.
* `Weakens.eligible_mono`: an eligible unmined row after the write was an
  eligible unmined row before.
* `Weakens.unminedAnc_mono`: unmined ancestor walks only shrink.
* `Weakens.onOwnedBranch_mono`: owned-branch membership only shrinks.

These let the proof pull an eligible owned-branch row of the new store back
to the old store, apply the old `main`, and carry the "no chain conflict"
forward. The one new chain transaction is `c`; a row that conflicts `c` is
demoted by the conflict pass, so it is no longer eligible.

The confirmation write is a weakening with `newConf = (· = c.id)`
(`confirm_existing` for a reused row, `confirm_new` for a pushed row). The
conflict pass is a row map that only demotes statuses (`handleConflicts_eq`
rewrites `handleConflicts` as `mapRows conflictMap`), so `weakens_mapRows`
makes it a weakening with no new confirmations. `handleConflicts_inv`
chains the two weakenings.

That the demoted rows are dead is a property of the descendant walk, proved
once as an induction principle:

`Formal/Wallet/BlockStep.lean:197-221`

```lean
/-- Every id the descendant walk reaches satisfies a property that holds on
the start ids and passes from a parent to an unmined live-status child. -/
theorem descendantsF_closed (s : Store) (Q : Nat → Prop)
    (hstep : ∀ r ∈ s.rows, r.block = none → r.status.isLive = true →
      (∃ op ∈ r.tx.ins, Q op.txid) → Q r.tx.id) :
    ∀ n ids, (∀ id ∈ ids, Q id) → ∀ id ∈ descendantsF n s ids, Q id := by
  intro n
  induction n with
  | zero => intro ids h id hid; exact h id hid
  | succ n ih =>
    intro ids h id hid
    simp only [descendantsF] at hid
    split at hid
    · exact h id hid
    · apply ih _ _ id hid
      intro j hj
      rcases List.mem_append.mp hj with hj | hj
      · exact h j hj
      · obtain ⟨r, hrf, hrid⟩ := List.mem_map.mp hj
        have ⟨hr, hcond⟩ := List.mem_filter.mp hrf
        simp only [Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none,
          List.any_eq_true, List.contains_iff_mem] at hcond
        obtain ⟨⟨⟨hb, hl⟩, _⟩, op, hop, hin⟩ := hcond
        rw [← hrid]
        exact hstep r hr hb hl ⟨op, hop, h _ hin⟩
```

Instantiated with `Q id = "the transaction with this id is dead"`, it says
that everything the walk reaches from dead roots is dead, because a
transaction that spends an output of a dead one is dead (`live_parent`).
The proof also shows the membership pattern used throughout: `simp only`
with `List.mem_filter`, `List.mem_map`, `List.any_eq_true` and
`List.contains_iff_mem` turns Boolean list operations into existential
statements, then `obtain` destructures them.

`handleConflicts_inv` has this signature:

`Formal/Wallet/BlockInv.lean:219-226`

```lean
/-- After `c` is recorded as a confirmed row (store `s1`), handling its
conflicts yields a store satisfying the full invariant. -/
theorem handleConflicts_inv {w' : World} {s1 : Store} {c : Tx}
    (h : Inv owned w s) (h1 : Inv0 owned w' s1) (hcw : c ∈ w'.chain)
    (hchain : w'.chain = w.chain ++ [c])
    (hW : Weakens owned (· = c.id) s s1) :
    Inv owned w' (s1.handleConflicts c) := by
  rw [handleConflicts_eq]
```

The whole block-transaction step then splits on the same cases the Go code
does:

`Formal/Wallet/BlockInv.lean:699-737`

```lean
theorem blockTxStepD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (hgt : Nat) (c : Tx) :
    Inv owned (x.blockTxStepD deliver hgt c).world (x.blockTxStepD deliver hgt c).store := by
  unfold Sys.blockTxStepD
  cases ha : x.world.acceptsBlockTx c with
  | false => simpa using h
  | true =>
    simp only [ite_true]
    show Inv owned (x.world.addChain c) _
    cases hd : deliver x c with
    | false => simpa using blockTx_not_delivered hD h ha hd
    | true =>
      simp only [ite_true]
      have hcw : c ∈ (x.world.addChain c).chain := by rw [addChain_chain]; simp
      obtain ⟨hnc, _, _, hins⟩ := (acceptsBlockTx_iff _ c).mp ha
      cases hf : x.store.find c.id with
      | some e =>
        have ⟨hem, heid⟩ := Store.find_spec hf
        cases hb : e.block with
        | some k =>
          exfalso
          have := (h.conf e hem (by simp [hb])).1
          rw [(confirmed_iff _ c.id).mpr ⟨e.tx, this, heid⟩] at hnc
          cases hnc
        | none =>
          rw [recordMined_existing hf hb]
          obtain ⟨h1, hW⟩ := confirm_existing h ha hf hb hgt
          exact handleConflicts_inv h h1 hcw (addChain_chain c) hW
      | none =>
        cases hcc : x.store.confirmedConflict c with
        | true =>
          exfalso
          obtain ⟨o, ho, hob, hoc⟩ := (confirmedConflict_iff _ c).mp hcc
          obtain ⟨_, op, hop1, hop2⟩ := (Tx.conflicts_iff o.tx c).mp hoc
          exact (hins op hop2).2 o.tx (h.conf o ho hob).1 hop1
        | false =>
          rw [recordMined_new hf hcc]
          obtain ⟨h1, hW⟩ := confirm_new h ha hf hgt
          exact handleConflicts_inv h h1 hcw (addChain_chain c) hW
```

Reading it as a case table:

| Case | Outcome |
|---|---|
| block transaction invalid | no-op |
| valid, not delivered | `blockTx_not_delivered`: `BranchDelivery` shows `c` pays no owned script, spends no watched outpoint, so no row's coin, owned branch or chain-conflict status changes in a way the invariant sees |
| delivered, row exists and is confirmed | impossible: `conf` puts the row on the chain, but `acceptsBlockTx` says `c` is not confirmed |
| delivered, row exists and is unmined | `recordMined_existing`, `confirm_existing`, `handleConflicts_inv` |
| delivered, no row, a confirmed conflict | impossible: the conflicting row is on the chain and spends an input of `c`, but `acceptsBlockTx` says each input is unspent |
| delivered, no row, no confirmed conflict | `recordMined_new`, `confirm_new`, `handleConflicts_inv` |

The two `exfalso` cases show the invariant doing work: the Go code's
"already confirmed" and "confirmed conflict" checks are unreachable in a
valid world, and the proof says why. `cases h : e with ...` is the
standard way to case on a value while keeping the equation `h` for later
rewriting.

### Lifting to runs

`Formal/Wallet/BlockInv.lean:756-784`

```lean
/-- One basic event preserves the invariant. -/
theorem stepD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) (ev : Event) (hev : ev.basic = true) :
    Inv owned (x.stepD deliver ev).world (x.stepD deliver ev).store := by
  cases ev with
  | mempool t => exact mempoolStepD_inv hD.credit h t
  | block txs =>
    have := blockStepD_inv hD x.world.blocks.length txs x h
    simp only [Sys.stepD, Sys.stepMB, Sys.addBlockSize]
    exact Inv.congr_world (w := (txs.foldl (Sys.blockTxStepD deliver x.world.blocks.length) x).world) rfl rfl this
  | drop id =>
    simp only [Sys.stepD, Sys.stepMB]
    exact Inv.congr_world (w := x.world) rfl rfl h
  | _ => cases hev

/-- Every trace of basic events preserves the invariant, from any system
that satisfies it. -/
theorem runD_inv {deliver : Delivery} (hD : BranchDelivery owned deliver) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.basic = true) →
      Inv owned x.world x.store →
      Inv owned (evs.foldl (Sys.stepD deliver) x).world
        (evs.foldl (Sys.stepD deliver) x).store := by
  intro evs
  induction evs with
  | nil => intro x _ h; exact h
  | cons ev evs ih =>
    intro x hev h
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he))
      (stepD_inv hD h ev (hev ev List.mem_cons_self))
```

A basic event is a mempool, block or drop event (`Event.basic`,
`Formal/Wallet/BlockInv.lean:751-753`). Disconnects and rebroadcasts have
their own theorems because the invariant does not survive them in general.
`stepD_inv` dispatches on the event with `cases ev`. A block is a fold over
its transactions, handled by `blockStepD_inv` (induction on the transaction
list). A drop and the block-size bookkeeping change only `pool` and
`blocks`, which no invariant field reads; `Inv.congr_world` says so once.
`runD_inv` is induction on the event list, generalising over the starting
system (the `∀ x` after `intro evs`), which is what lets the induction
hypothesis apply to the next state.

`run_inv` (`Formal/Wallet/BlockInv.lean:788`) specialises it to a rule's
exact filter from the empty system, for every rule that `CoversBranches`.

### From the invariant to safety

`Formal/Wallet/Safety.lean:222-243`

```lean
/-- Safety from `Inv0` alone, given that owned rows are live: the watch
rule enters only through how `OwnedLive` is obtained. -/
theorem Inv0.utxos_safe (h : Inv0 owned w s) (hl : OwnedLive owned w s) :
    ∀ op ∈ s.utxos owned, op ∈ w.specUtxos owned := by
  intro op hop
  obtain ⟨r, hr, hrc, hro, hcl⟩ := (mem_utxos s owned op).mp hop
  refine (mem_specUtxos h.world owned op).mpr ⟨r.tx, h.rows r hr, ?_, hro,
    h.not_spent hr hro hcl⟩
  have hrc' := hrc
  simp only [claimCounts, Bool.and_eq_true, Bool.or_eq_true] at hrc'
  obtain ⟨_, hb | he⟩ := hrc'
  · exact live_of_chain r.tx (h.conf r hr hb).1
  · cases hb : r.block with
    | some _ => exact live_of_chain r.tx (h.conf r hr (by simp [hb])).1
    | none =>
      exact hl r hr hb he (by simp [ownsSomething, Tx.paysOwned_of_mem hro])

/-- Safety: under the invariant and closure, every wallet coin the store
lists is a spec wallet coin. -/
theorem Inv.utxos_safe (h : Inv owned w s) (hc : Closed w s) :
    ∀ op ∈ s.utxos owned, op ∈ w.specUtxos owned :=
  h.toInv0.utxos_safe (h.ownedLive_of_closed hc)
```

A listed coin `op` comes from a counting row `r` that owns it and no
counting row claims it. For `op` to be a spec coin, `r.tx` must be live and
`op` unspent in the spec. Unspent is `Inv0.not_spent`: a confirmed spender
would be a confirmed row (`ccSpend`), a live unconfirmed spender would be a
row (`mpSpend`), and either would claim `op`. Live is a case split: a
confirmed row is on the chain, hence live; an unmined eligible row that owns
`op` is live by `OwnedLive`.

`OwnedLive` is where the watch rule enters:

`Formal/Wallet/Safety.lean:208-210`

```lean
def OwnedLive (owned : List Script) (w : World) (s : Store) : Prop :=
  ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    s.ownsSomething owned r = true → w.live r.tx = true
```

`Inv.ownedLive_of_closed` derives it from `Inv` and `Closed` via
`Inv.live_of_branch`, an induction on the id bound: an eligible unmined row
on an owned branch has no chain conflict (`main`), its recorded unconfirmed
parents are on the same branch and live by the induction hypothesis, its
confirmed parents are live, and `Closed` rules out unrecorded unconfirmed
parents. By `live_unfold` the row is live.

The run-level statement composes the two halves:

`Formal/Wallet/Safety.lean:257-267`

```lean
/-- The run-level safety theorem: for every trace of mempool, block and drop
events, under every delivery that covers the owned-branch watch set, a store
closed over the unconfirmed parents of its eligible unmined rows lists no
phantom coin. -/
theorem runD_safe {deliver : Delivery} (hD : BranchDelivery owned deliver)
    (evs : List Event) (hev : ∀ ev ∈ evs, ev.basic = true)
    (hc : Closed (evs.foldl (Sys.stepD deliver) Sys.empty).world
      (evs.foldl (Sys.stepD deliver) Sys.empty).store) :
    ∀ op ∈ (evs.foldl (Sys.stepD deliver) Sys.empty).store.spendable owned,
      op ∈ (evs.foldl (Sys.stepD deliver) Sys.empty).world.specUtxos owned :=
  (runD_inv hD evs Sys.empty hev (inv_empty owned)).spendable_safe hc
```

Note that `Closed` is a hypothesis about the final state, not something the
theorem proves. Section 6 explains why.

### Techniques used

* **Structures as invariants.** `Inv0` and `Inv` are `structure`s of `Prop`
  fields. A proof of preservation is `refine ⟨..., ?_, ...⟩` with one goal
  per field, and a use is field access (`h.conf`, `h.main`). `extends`
  makes `Inv` reuse `Inv0`, and `h.toInv0` projects.
* **`cases h : e with`** on Booleans and options from the step function,
  mirroring each `if` and `match` in the code.
* **`simp only [...]` with a named set** of definitions and list lemmas,
  never bare `simp` where the goal shape matters. `simpa using h` closes a
  goal that matches `h` after simplification.
* **Unfolding lemmas** in place of fuel, and **strong induction on an id
  bound** for every walk.
* **Iff characterisations** of membership (`mem_utxos`, `mem_specUtxos`,
  `mem_creditArm`, `mem_foreignArm`, `onOwnedBranch_iff`,
  `confirmedConflict_iff`) proved once and used through `.mp` and `.mpr`.
* **`Weakens` and monotonicity** to transfer facts from a later store back
  to an earlier one.
* **Induction principles for walks** (`descendantsF_closed`) so callers do
  not repeat the fixpoint argument.
* **Congruence lemmas** (`Inv.congr_world`, `liveF_congr`) for steps that
  change fields no invariant reads.
* **`omega`** for every arithmetic side goal on ids.

## 6. The hypotheses

Every general theorem states its assumptions as hypotheses. This section
lists them, what each means in the running system, whether anything
discharges it, and the trace that shows it cannot be dropped.

### Ingest validity

**Says.** The world applies a mempool transaction only if
`acceptsMempool` holds and a block transaction only if `acceptsBlockTx`
holds (`Formal/Wallet/Spec.lean:197-209`). Otherwise the event is a no-op.

**Why.** It makes `WInv` true of every reachable world
(`addSeen_winv`, `addChain_winv`), and every proof needs `WInv`.

**Real-world condition.** The backend validates what it relays: no double
spend on the chain, no spend of a missing output, no mempool transaction
whose ancestry is already dead. The model also requires a fresh id for a
mempool transaction, which real txids give for free.

**Discharged.** By construction: the step functions check it. There is no
hypothesis to supply. `double_spend_block_tx_rejected` checks that a block
transaction spending a confirmed coin twice is ignored.

### `CreditDelivery`

`Formal/Wallet/StoreInv.lean:115-122`

```lean
/-- A delivery covers the credit arm: every transaction that pays an owned
script or spends a watched credit is delivered. Every rule satisfies it. -/
def CreditDelivery (owned : List Script) (deliver : Delivery) : Prop :=
  ∀ x t, relevant owned (x.store.creditArm owned) t = true → deliver x t = true

/-- A delivery covers the owned-branch arm. -/
def BranchDelivery (owned : List Script) (deliver : Delivery) : Prop :=
  ∀ x t, relevant owned (branchArm x.store owned) t = true → deliver x t = true
```

**Says.** Every transaction that pays an owned script or spends an output
in the credit arm (`outputs_to_watch`) is delivered.

**Why.** The mempool step. Without it a payment to the wallet could be
missed, breaking `recorded`, or a spend of a wallet coin could be missed,
breaking `mpSpend`.

**Real-world condition.** The backend watches the wallet's scripts and its
unspent credits. Every backend does.

**Discharged.** For every rule's exact filter, by `ruleDelivery_credit`. It
is not enough for the block step: master's rule satisfies it and still
leaves a phantom (example 1).

### `BranchDelivery`

**Says.** Every transaction that pays an owned script or spends an outpoint
in `branchArm` (the credit arm plus the foreign inputs of eligible unmined
rows on an owned branch) is delivered. Delivery is judged against the store
just before the transaction applies. Any delivery that delivers more,
including one computed from an older, larger watch set, satisfies it.

**Why.** The block step's proof of `main`. A confirmed transaction that
kills an owned branch spends one of the branch's inputs; if it is
delivered, `handleConflicts` demotes the branch, and if not, the branch
stays eligible with a chain conflict.

**Real-world condition.** The backend's filter includes the foreign inputs
of every owned unmined row and its unmined recorded ancestors, refreshed
before each transaction it filters. A watch set that lags the store (the
filter reloaded after the row was written) is outside the hypothesis; the
TLA+ lane models that timing.

**Discharged.** For the exact filter of every rule that `CoversBranches`:
`ownedBranch`, `allUnmined` and `ownedBranchConflicts`
(`covers_ownedBranch`, `covers_allUnmined`, `covers_ownedBranchConflicts`,
then `ruleDelivery_branch`). Not for `creditsOnly` (example 1 is the
counterexample) or `ownedOnly` (example 2). That the Go filter computes the
rule's watch set is not proved; it is what the vectors and the planned
refinement would check.

### `Closed`

`Formal/Wallet/Safety.lean:40-43`

```lean
/-- Every unconfirmed parent of an eligible unmined row is itself a row. -/
def Closed (w : World) (s : Store) : Prop :=
  ∀ r ∈ s.rows, r.block = none → s.eligible r = true →
    ∀ op ∈ r.tx.ins, w.confirmed op.txid = false → ∃ q ∈ s.rows, q.tx.id = op.txid
```

**Says.** The store holds every unconfirmed parent of its eligible unmined
rows.

**Why.** `Inv.live_of_branch` proves an owned row live by walking its
ancestors. A parent the store never recorded can die without the store
seeing anything, and then the owned row is dead while the store still lists
its coin.

**Real-world condition.** Fails routinely. A payer who pays the wallet from
the change of its own unconfirmed transaction sends a payment whose parent
does not pay the wallet, so the parent is never delivered.

**Discharged.** No. It is a hypothesis on the final state of `runD_safe`,
which is why the theorem is stated for closed stores.
`payment_parent_dies_all_overstate` shows every rule listing a phantom when
an unrecorded parent dies, and `unrecorded_parent_dies_owned_branch_overstates`
shows it for the owned-branch rule. The #1631 verdict repairs these traces
(both theorems also check the healed run), but not in general:
`recorded_parent_guard_keeps_phantom` shows a dead row the guard never
fails. For that reason the safety proof factors through `OwnedLive`
(section 5): `Inv0.utxos_safe` needs only `OwnedLive`, so any future
argument for `OwnedLive` that does not go through `Closed` plugs in there.

### `ParentsPooled`

`Formal/Wallet/Rebroadcast.lean:200-204`

```lean
/-- Every live unconfirmed parent of `t` that the store does not hold is in
the backend's mempool. The orphan scenarios violate this. -/
def ParentsPooled (w : World) (s : Store) (t : Tx) : Prop :=
  ∀ op ∈ t.ins, ∀ p ∈ w.seen, p.id = op.txid → s.find op.txid = none →
    w.confirmed p.id = false → w.live p = true → p ∈ w.pool
```

**Says.** The backend still holds every live unconfirmed parent the wallet
did not record.

**Why.** `verdict_dead`: a missing-inputs verdict means the transaction is
dead. Without it, the backend can report missing inputs for a live
transaction whose parent it merely forgot.

**Real-world condition.** No eviction (mempool full, expiry) and no restart
without a persisted mempool between the parent's acceptance and the
verdict.

**Discharged.** No; the `drop` event violates it. The counterexamples are
example 3 (`parent_dropped_verdict_fails_payment_then_confirm_heals`, an
understatement) and `parent_dropped_verdict_frees_spent_coin` (a phantom).

`rebroadcast_inv` also asks that the judged row be unconfirmed in the
world. Under the owned-branch rule a recorded row that is not on an owned
branch can confirm without being delivered, and then bitcoind answers
"already known" or "missing inputs" depending on whether its outputs are
spent; the model's verdict does not report "already confirmed", so the
condition is stated instead (`Formal/Wallet/Rebroadcast.lean:194-198`).

### `PoolOk`

`Formal/Wallet/Rebroadcast.lean:382-386`

```lean
/-- The backend's mempool holds only live unconfirmed world transactions.
Not proved to be maintained by the steps; it is the condition under which
the verdict is complete. -/
def PoolOk (w : World) : Prop :=
  ∀ t ∈ w.pool, t ∈ w.all ∧ w.confirmed t.id = false ∧ w.live t = true
```

**Says.** Nothing dead or confirmed sits in the backend's mempool.

**Why.** `verdict_complete`: every dead unconfirmed transaction then reads
as missing inputs, so the verdict misses nothing except what the guard
skips.

**Real-world condition.** The backend evicts conflicts and descendants of
confirmed transactions, which `poolConfirm` and `poolAccept` model.

**Discharged.** No. No trace in the tree violates it, but no theorem shows
the steps maintain it.

### Summary

| Hypothesis | Used by | Discharged by | Counterexample when dropped |
|---|---|---|---|
| ingest validity | everything | the step functions | `double_spend_block_tx_rejected` (rejection shown) |
| `CreditDelivery` | `mempoolStepD_inv` | `ruleDelivery_credit` | not sufficient alone: example 1 |
| `BranchDelivery` | `blockTxStepD_inv`, `runD_inv`, `runD_safe`, `heal_on_confirm` | `ruleDelivery_branch` for three rules | examples 1 and 2 |
| `Closed` | `Inv.utxos_safe`, `runD_safe` | nothing | `payment_parent_dies_all_overstate`, `unrecorded_parent_dies_owned_branch_overstates` |
| `ParentsPooled` | `verdict_dead`, `rebroadcast_inv` | nothing | `parent_dropped_verdict_frees_spent_coin` |
| `PoolOk` | `verdict_complete` | nothing | none in the tree |

## 7. Rebroadcast, balances, reorgs and late notices

### The #1631 rebroadcast verdict (`Rebroadcast.lean`)

The #1631 change (`invalidateDeadUnminedTx`, `wallet/tx_publisher.go:524`
on `origin/pr/1631`) marks an unmined Published row and its unmined
descendants Failed when the backend refuses its rebroadcast for missing
inputs, unless a recorded parent is still unconfirmed. On master the
rebroadcast loop is `handleRebroadcast` (`wallet/tx_publisher.go:118`). The
model is `Store.rebroadcast` with the verdict `World.missingInputs`.

The results:

* `inv_demote`: a row map that only demotes statuses, and only of unmined
  rows that are dead in the spec, preserves `Inv`. The proof reuses the
  block step's machinery: the map is a weakening (`weakens_mapRows`), so
  `main` transfers back, and `dead` holds for the demoted rows by
  assumption.
* `Inv0.desc_dead` and `invalidate_inv`: invalidating a dead row preserves
  `Inv`, because `descendantsF_closed` shows every descendant it fails is
  dead too.
* `verdict_dead`: under `Inv0`, for a world-unconfirmed row that passes the
  guard, a missing-inputs verdict implies the transaction is dead, given
  `ParentsPooled`. The proof assumes the transaction is live and takes the
  missing input. If its parent is confirmed, the output is unspent on the
  chain (a chain spender would conflict the live row), so it is available.
  If the parent is unconfirmed and recorded, the guard says it is
  confirmed, a contradiction. If it is unconfirmed and unrecorded,
  `ParentsPooled` puts it in the pool, so it is available. Each case
  contradicts the verdict.
* `rebroadcast_inv` and `stepD_rebroadcast_inv`: under those conditions the
  verdict preserves `Inv`, so `Inv.utxos_safe` still applies after it.
* `invalidate_then_confirm` and `heal_on_confirm`: when a wrongly failed
  transaction confirms, reusing its Failed row gives exactly the store the
  block would have produced without the verdict, so `Inv` holds again.

`Formal/Wallet/Rebroadcast.lean:350-362`

```lean
/-- Heal on confirm: a store that satisfied the invariant before a wrong
verdict failed a live transaction `c` satisfies it again once `c` confirms,
because the reused Failed row is confirmed in place and the result is the
store the block would have produced without the verdict. -/
theorem heal_on_confirm {deliver : Delivery} (hD : BranchDelivery owned deliver)
    {x : Sys} (h : Inv owned x.world x.store) {c : Tx} {r : Row}
    (hf : x.store.find c.id = some r) (hb : r.block = none) (hgt : Nat)
    (hnd : ∀ y ∈ x.store.rows, y.block = none → y.status.isLive = true →
      ∀ op ∈ y.tx.ins, op.txid ≠ c.id)
    (ha : x.world.acceptsBlockTx c = true) (hd : deliver x c = true) :
    Inv owned (x.world.addChain c) ((x.store.invalidate c.id).recordMined c hgt) := by
  rw [invalidate_then_confirm hf hb hgt hnd]
  have := blockTxStepD_inv hD h hgt c
```

The method is a rewrite: `invalidate_then_confirm` proves the two stores
equal, and then the block-step theorem applies unchanged. The hypothesis
`hnd` (no live unmined row spends `c`) is needed:
`parent_dropped_child_stays_failed_after_heal` shows that a Failed child is
not revived by its parent's confirmation.

Not proved: that any sequence of verdicts reaches `Closed` or `OwnedLive`
(`recorded_parent_guard_keeps_phantom` shows it does not), and that
`ParentsPooled` or `PoolOk` is maintained by the steps.

### Balances (`Balance.lean`)

`Safety` gives membership. A balance is a sum, so it also needs each coin
listed once.

`Formal/Wallet/Balance.lean:134-137`

```lean
/-- When the spendable views have the same members, the balances agree. -/
theorem balance_eq_of_views (h : Inv0 owned w s)
    (hv : ∀ op, op ∈ s.spendable owned ↔ op ∈ w.specSpendable owned) :
    s.balance owned = w.specBalance owned := by
```

`Formal/Wallet/Balance.lean:172-176`

```lean
/-- The total value of the store's coins is at most the total value of the
spec's coins, when the owned rows are live (as under `Closed`). -/
theorem utxoValue_le (h : Inv0 owned w s) (hl : OwnedLive owned w s) :
    ((s.utxos owned).map s.valueOf).sum ≤ ((w.specUtxos owned).map w.valueOf).sum := by
  rw [List.map_congr_left (fun op hop => h.valueOf_utxos hop)]
```

The method: `nodup_flatMap_keyed` shows a `flatMap` is duplicate-free when
each part is, every element of a part carries the part's key (the txid),
and keys differ. That gives `Inv0.utxos_nodup`, `Inv0.spendable_nodup`,
`specUtxos_nodup` and `specSpendable_nodup`. Two duplicate-free lists with
the same members are permutations (`List.perm_ext_iff_of_nodup`), and a sum
is invariant under permutation. `Inv0.valueOf_eq` shows store and spec
value each listed coin alike. `sum_le_of_subset` is the inequality version,
by induction with `List.erase`.

This file found a bug in the spec, now fixed: before `World.txs`, the spec
walked `chain ++ seen` and listed the coins of a seen-then-confirmed
transaction twice.

Not proved: an inequality on the spendable view. The store's spendable view
is not a subset of the spec's (the store can oversell a contested coin, as
in `replacement_first_every_rule_overselects`), so only `utxoValue_le` on
the coin view is true in general.

### Reorgs (`Reorg.lean`)

`Formal/Wallet/Reorg.lean:37-40`

```lean
/-- A disconnect changes blocks only: every row keeps its transaction and
its status. In particular a Replaced or Failed row is not revived. -/
theorem disconnect_keeps_status (h : Nat) :
    ∀ r' ∈ (s.disconnect h).rows, ∃ r ∈ s.rows, r'.tx = r.tx ∧ r'.status = r.status := by
```

`Store.disconnect` stands for
`trg_disconnect_transactions_before_block_delete`
(`000006_transactions.up.sql:156-175`). Because statuses are kept, a row the
disconnected block had Replaced stays Replaced while its transaction is
live again in the spec, which breaks the `dead` field of `Inv0`. That is why
`disconnect` is not a basic event. The consequences are shown by traces:

* `replacement_disconnected_payment_stays_replaced`: a revived payment
  stays hidden and its child is refused (`invalidParent_refuses`), until the
  payment confirms.
* `replacement_disconnected_revived_spend_phantom`: a wallet coin that the
  revived spend spends is listed, a phantom, until either side confirms.
  This is the one way a reorg makes the store overstate.

`Store.disconnect h` unmines every row confirmed at height `h` or above, not
only at `h`: `DisconnectBlockWithOps` (`txstore_common.go:1987`) removes
every stored height from the proven fork up whose hash is not canonical.
In an in-order run no row sits above the tip, so the range is the tip block,
and the vectors are unchanged by the range form.

Not proved: a convergence theorem after a reorg, or an invariant weaker
than `Inv0` that survives a disconnect.

### Store errors and the stall (`Errors.lean`)

On the mempool path the syncer swallows `ErrTxAlreadyExists`,
`ErrTxInputConflict` and `ErrTxInputInvalidParent` (`isStaleMempoolTxErr`,
`wallet/wallet_syncer.go:2643`). On the block path the same errors abort the
batch, and the syncer retries the same block, so any error there is a
permanent stall. Two theorems relate the `Except` writes to the plain ones:

* `recordUnmined_swallow`: `recordUnmined` is exactly
  `swallow (recordUnminedE t)`.
* `recordMined_ok`: if every confirmed row is on the chain (`Inv0.conf`) and
  the block transaction is valid, `recordMinedE` returns `.ok` with
  `recordMined`'s result. A valid block transaction spends only unspent
  confirmed outputs, so no confirmed row conflicts it, and it cannot
  already have a confirmed row. `Inv0.recordMined_ok` is the same under
  `Inv0`.

The hypothesis is the point. `missed_disconnect_stalls_block_path`
(`Scenarios.lean`, section 8) runs a disconnect that reaches the world and
not the store (`missedDisconnect`), which is what a stale-guarded or lost
notification would do. The store keeps tx1 confirmed at a height the chain
no longer has. A new block whose replacement of tx1 pays the wallet then
fails with `inputConflict`, and re-mining tx1 one block later fails with
`alreadyExists` (in Go the block write itself fails first, with
`ErrBlockMismatch`). A disconnect that does reach the store, at any height
at or below the orphan, unmines it through the range removal and the store
agrees with the spec again. The Go guards in `DisconnectBlockWithOps` skip
only events whose block the store does not hold or that are still
canonical, so this trace needs an upstream fault; it is not a Go bug on its
own.

### Confirmed coins are exact (`Exact.lean`)

The safety theorems bound the store's coins by the spec's under delivery,
closure and mempool hypotheses. `confirmed_exact` is an equality with
almost none: the store's confirmed coins (owned outputs of confirmed rows
that no confirmed row spends, `Store.confirmedCoins`) are the owned chain
outputs that no chain transaction spends (`World.chainCoins`).

`Formal/Wallet/Exact.lean:894-899`

```lean
theorem confirmed_exact {md bd : Delivery} (hb : CreditDelivery owned bd)
    (U : TxId → Tx) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true)
    (op : OutPoint) :
    op ∈ (evs.foldl (Sys.stepMB md bd) Sys.empty).store.confirmedCoins owned ↔
      op ∈ (evs.foldl (Sys.stepMB md bd) Sys.empty).world.chainCoins owned :=
  (XInv0.run (U := U) hb evs Sys.empty hev xinv0_empty).exact op
```

The step is `Sys.stepMB md bd`, which takes the mempool delivery and the
block delivery separately. Only the block delivery has a hypothesis, and it
is the weakest one in the tree: it covers the credits (`CreditDelivery`,
master's watch set). The mempool delivery is arbitrary. The trace may use
every event except `missedDisconnect`: the wallet's own `author`, `sendOk`,
`sendFail` and `remove`, rebroadcast verdicts fresh or stale, and
disconnects to any depth. There is no `Closed`, `PoolOk` or `ParentsPooled`.

Two hypotheses remain. `CreditDelivery` is needed because a chain
transaction that spends a credit has to reach the store. `ev.inU U` says
every transaction an event carries is `U` of its id, for one fixed
`U : TxId → Tx`. It stands for txids being hashes: without it, an authored
transaction (which never enters `seen`) and a different block transaction
could share an id, and confirming the row in place would confirm the wrong
transaction.

The invariant is `XInv` (`XInv0` between events adds `sum = length`):

`Formal/Wallet/Exact.lean:91-103`

```lean
structure XInv (U : TxId → Tx) (owned : List Script) (w : World) (s : Store) : Prop where
  world : WInv w
  pc : PrefixClosed w.chain
  sz : w.blocks.sum ≤ w.chain.length
  univ : ∀ r ∈ s.rows, U r.tx.id = r.tx
  rowIds : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id
  pub : ∀ r ∈ s.rows, r.block.isSome = true → r.status = .published
  hgt : ∀ r ∈ s.rows, ∀ h, r.block = some h → h ≤ w.blocks.length ∧
    ∃ i, w.chain[i]? = some r.tx ∧ w.start h ≤ i ∧
      (h < w.blocks.length → i < w.start (h + 1))
  comp : ∀ c ∈ w.chain, w.chainRel owned c →
    ∃ r ∈ s.rows, r.tx = c ∧ r.block.isSome = true

```

`hgt` is the height bookkeeping. The world keeps the chain flattened with
the block sizes, which is the same data as a list of blocks
(`World.blockList`); `World.start h` is the index where block `h` starts.
A confirmed row at height `h` holds the transaction at an index inside
block `h`'s range, or inside the open block while a block event is being
applied. A disconnect then unmines exactly the rows of the dropped block:
a row below the tip sits below the dropped range, and a row at the tip
holds a transaction of the dropped block, which by unique chain ids is not
also in the kept prefix (`idx_unique`). `comp` is confirmed completeness:
every chain transaction that pays the wallet or spends an owned chain
output is a confirmed row. A block transaction with that property is in
the credit arm's reach (`rel_delivered`), so `CreditDelivery` delivers it.

Every write other than a confirmation and a disconnect leaves the confirmed
rows exactly as they were (`XInv.stable`): the conflict pass, the
invalidation and the delete walk only unmined descendants
(`descendantsF_unmined`, `unminedDescF_unmined`, `not_mem_walk`).

`blockErr_none` is the corollary for `Errors`: after any such trace, every
delivered valid transaction of the next block records without error. The
block-path stall of `missed_disconnect_stalls_block_path` needs the one
excluded event.

Not covered: the unconfirmed side. `Inv0`'s `recorded` and `mpSpend` are
still stated against the world's `seen`, not against what the mempool
delivery handed the store.

### The wallet's own transactions (`Lifecycle.lean`)

`Wallet.Broadcast` records its transaction before sending it
(`wallet/tx_publisher.go:343-380`), so the model has `author` (record),
`sendOk` (the backend accepts), `sendFail t .invalid` (a malformed refusal,
which deletes the row and its descendants) and `sendFail t .retained`
(any other refusal, which keeps the row), plus the user's `remove`. Five
claims, two proved and three refuted:

| Claim | Result |
|---|---|
| `no_self_double_spend` | Proved: a transaction selected from `utxos` spends nothing a counting row claims. |
| `rbf_bounds` | Proved: a confirmation's conflict pass keeps every row's transaction and block, and changes the status only of unmined direct conflicters and their unmined descendants. `own_bump_replaces_only_its_branch` is the trace. |
| `authored_change_not_coin` | Fails (`authored_change_not_coin_fails`): the change of a recorded, unsent transaction is listed, and stays listed after a retained send. |
| `claim_release_sound` | Fails (`claim_release_sound_fails_on_user_remove`): the user's delete of a transaction the backend accepted lists the coin it spends, a phantom. The broadcast cleanup's delete agrees with the spec. |
| `EventuallyReleased` | Fails (`eventually_released_fails_unconfirmed_parent`): a retained child of an evicted, still-live parent is skipped by the #1631 guard forever. |

`Inv0` is not extended to authored rows: its `rows` field still says every
row is a world transaction, so `run_inv` covers the old events only.
`confirmed_exact` covers the new events without that field, because it
identifies transactions through `U` rather than through the world.

### A stale verdict across a disconnect (`Interleave.lean`)

The #1631 pass reads the backend's verdict and invalidates in a later
store write (`invalidateDeadUnminedTx`, `wallet/tx_publisher.go:524` on
`origin/pr/1631`), with no recheck in between. `applyVerdict id m` applies
a verdict `m` read earlier, so a trace can put events between the read and
the write.

| Theorem | Result |
|---|---|
| `step_dead`, `run_dead` | A dead transaction stays dead across mempool, block and drop events. |
| `stale_verdict_inv` | Proved: if the row was dead when the verdict was read, applying it after any such events preserves `Inv`. |
| `record_known_noop` | Proved: the broadcast's record step leaves the store unchanged for a known transaction, so splitting record from send adds no state. |
| `stale_verdict_after_disconnect_fails_live_payment` | Fails across a disconnect: a payment that was dead when read is live again after its killer's block disconnects, and the stale verdict marks it Failed. The store hides `220:0`, the spec lists it, and `Inv0.dead` breaks. A fresh verdict leaves it Published. |

The trace is vector `staleVerdict`. Go has the same window: a disconnect
can land between the verdict and `InvalidateUnminedTx`. The disconnect
returns `kv` to the pool (`disconnectStep`, `Run.lean:171`), so a fresh
check reports a mempool conflict, which `isMissingInputsErr` does not
match. `tv` is live only in the spec's sense that an unconfirmed race is
undecided, and the hidden coin matters only if `tv` confirms. Reuse then
heals its row, but not a wallet child the verdict also failed.

### Derive or store conflict deaths (`Derive.lean`)

An experiment, not a model of Go. A confirmation's conflict pass stores
a judgment (Replaced roots, Failed descendants) that a disconnect leaves
stale. `stepV` runs three variants on the same events: `master`;
`derive` (Variant A), where the conflict pass is the identity and the
store derives the death on every read through the confirmed-conflict arm
of `eligible_transactions`; and `revive` (Variant B), which replays the
`tx_replacements` edges (`InsertReplacementEdges`,
`wallet/internal/db/txstore_common.go:1220`) on disconnect and sets each
Replaced root whose winner is unmined back to Published. `runV_master`
checks that the harness runs master unchanged.

| Theorem | Result |
|---|---|
| `derive_dead` | Proved: under `derive`, after any trace without a #1631 verdict, every row has a live status, so `Inv0.dead` holds across disconnects to any depth. |
| `revive_fails_child` | `revive` brings back a replaced payment but not its child, which the same pass failed and which has no edge. The store lists the coin the live child spends, a phantom. Master understates; `derive` is exact. |
| `verdict_death_stays_stale` | A correct #1631 verdict followed by a disconnect leaves a live payment Failed under all three variants. |
| `derive_keeps_dead_rows_unmined` | The cost of `derive`: after 20 payer replacements and a confirmation, master has no unmined live-status row and `derive` has 19, each visited by every eligibility walk. After the disconnect master understates and both variants are exact. |

Over every vector trace and rule (471 steps), master agrees with the spec
at 334 steps and is phantom-free at 414; `derive` and `revive` both reach
342 and 416, and neither is worse than master at any step. They differ only
on traces where a revived root has a Failed child, which no vector has.
Go writes the `tx_replacements` edges but nothing reads them yet.

### Importing a kvdb wallet (`Import.lean`)

No importer exists in Go; a kvdb wallet stays on kvdb. This file specifies
the one lnd would need to move kvdb wallets to SQL, and asks whether the
wallet lane's guarantees hold for the imported store. A record (`KvRec`) is
the migration lane's `Migration.KvTx` plus the transaction body that
`mapTx` drops. `importStore` copies each record into a row with the same
transaction, block and status (`checkRec_mapTx` ties the status and block
to `mapTx`). It refuses a txid that differs from the body, a status entry
that does not map or maps to Orphaned, a repeated txid, and two confirmed
records spending one outpoint (K2).

The preconditions are two record-level invariants against a world. `KInv0`
is `Inv0` over records, with the kvdb fact that every status entry is none,
Pending or Published. `KX` is `XInv0` over records: confirmed records sit at
their block's chain positions and every chain transaction the wallet cares
about is a confirmed record.

| Theorem | Result |
|---|---|
| `import_inv0` | Proved: `KInv0` records import to a store satisfying `Inv0`. `dead` holds because kvdb has no non-live status. |
| `import_inv`, `import_safe` | Proved: with no unmined record in a chain conflict, the import satisfies `Inv`, and with `Closed` every SQL coin is a spec coin. |
| `import_ok` | Proved: under `KInv0` the importer's set checks pass, so K2 cannot occur against a valid world. |
| `import_confirmed_exact` | Proved: from `KX` records, SQL's confirmed coins equal the chain's after the import and after every later trace `confirmed_exact` covers. `import_confirmedCoins` keeps kvdb's confirmed coins at the import. |
| `import_utxos` | Proved: when every imported row is eligible, SQL lists kvdb's coins and the same balance. |
| `import_keeps_1620` | The #1620 kvdb state (a payment whose killer kvdb never saw) breaks the `import_inv` precondition. SQL lists the dead `2:0` as kvdb does. |
| `import_hides_dead_loser` | A loser whose confirmed winner is recorded but conflicts only on a foreign input stays in kvdb, which lists its coin. SQL's eligibility walk hides it, matching the spec. |
| `import_keeps_orphan_child` | K1: a child of a loser kvdb deleted imports as an eligible row whose parent is missing. Both stores list its dead coin; `Closed` fails. |
| `import_rejects_double_spend` | K2, a repeated txid, an id mismatch, Orphaned and a bad status byte are each refused. |

Imported rows carry no Replaced or Failed history, but that does not make
any row eligible that SQL would have marked. SQL's conflict pass marks a row
only when the confirmed winner is itself a row. The import's eligibility
walk sees that same recorded confirmed conflict and excludes the loser and
its descendants, as Variant A in `Derive.lean` does. The import is no worse than kvdb in any
case above and better in one. A #1631 verdict pass right after the import
would heal the #1620 and K1 phantoms. The cases are the `imports` vectors.

### Late mempool notices

Block events and mempool notices arrive on separate channels, so the
mempool notice for the losing side of a double spend can arrive after the
block. `Scenarios.lean` section 6 models this with a delivery that
withholds one transaction (`delayed`), runs the trace with `runD`, then
applies the late insert alone (`lateNotice` for SQL, `lateNoticeKvdb` for
kvdb). `confirmedConflict_refuses` is the general SQL statement.

| Theorem | SQL | kvdb |
|---|---|---|
| `late_notice_own_spend_both_refuse` | refuses | refuses (the input is a wallet credit) |
| `late_notice_bumped_payment_kvdb_phantom` | refuses | lists the dead `2:0`; a verdict clears it |
| `late_notice_unseen_killer_both_phantom` | lists the dead `160:0` (the winner was never delivered); a verdict clears it | lists it too |

kvdb's check is `checkConfirmedSpendConflict`
(`wallet/internal/db/kvdb/txstore.go:824` on branch `kvdb-stale-mempool`),
which only sees spends of wallet credits.

### The anchor invariant (`Anchor.lean`)

#1632 records a foreign row, one that creates and spends no credit, only
because it spends a watched foreign input of an owned branch. Every write
that ends that anchor used to leave the row behind, eligible and unmined,
while the watch set no longer covered it: a disconnect that unmines a
competitor whose claimant stays Replaced, the #1631 verdict, a confirmed
spend of the payment's other input, a delete, and a late mempool notice
that records the competitor after the payment is dead. When the row then
confirmed, nothing delivered it, so the store listed a confirmed
transaction as unmined and rebroadcast it (D1, found by the syncer DST).
`d1_raw_strands_competitor` and `d1_raw_late_notice_strands_competitor`
(`Scenarios.lean`, section 11) show each case under the raw step.

The fix is an invariant, not a check per write. `Store.stray` is an
eligible unmined row that owns nothing and is neither on an owned branch
nor a direct conflicter of one; `Anchored owned s` says no row is stray.
`Store.prune` deletes every stray row, and the anchored step
(`Sys.stepMBA`, `stepDA`, `runA` in `Run.lean`) applies it after every
event. The raw `stepMB` is unchanged, so the rule-comparison scenarios
still cite it. On branch `foreign-anchor` the Go stores run the same
deletion in the same database transaction as every transaction-graph
write (`ListUnanchoredForeignTransactions` with
`deleteUnanchoredForeignTxns` on SQL, `removeUnanchoredForeignTxns` on
kvdb).

| Theorem | Result |
|---|---|
| `anchored_prune`, `prune_of_anchored` | After `prune` no row is stray; on an anchored store it deletes nothing. |
| `utxos_prune`, `spendable_prune`, `balance_prune`, `mem_branchArm_prune` | `prune` changes no coin view, no balance and no part of the owned-branch watch set. |
| `Inv.prune`, `XInv.prune`, `XInv0.prune` | `prune` keeps every store invariant of the raw step. |
| `runDA_safe`, `confirmedA_exact`, `blockErrA_none` | `runD_safe`, `confirmed_exact` and `blockErr_none` hold for the anchored step. |
| `runMBA_anchored` | Every applied trace (disconnects, verdicts, deletes and the wallet's own sends included) leaves the store anchored. |
| `runMBA_watched`, `runDA_watched` | After every such trace, every eligible unmined row with inputs pays an owned script or spends an outpoint of the owned-branch watch set. |
| `delivered_of_anchored` | So under `BranchDelivery` a block that confirms such a row delivers it, and the store confirms it. |
| `d1_anchored_no_stale`, `d1_anchored_late_notice` | The five D1 traces under the anchored step: the competitor is deleted, and its confirmation lists nothing stale. |
| `d1_anchored_keeps_live_competitor` | While the anchor holds, the anchored store equals the raw one. |

The wallet vectors run the anchored step, with four traces `d1Rewind`,
`d1Verdict`, `d1Replace` and `d1Remove` that end with the competitor's
confirmation. Elsewhere the rows differ from the raw step only where an
anchor ends: `replacementDisconnected`, `revivedSpend` and `staleVerdict`
under `ownedBranch`, and the hop rows of the cascade traces under
`allUnmined`. The coin views of the store are unchanged (`utxos_prune`).

## 8. The migration lane

`Formal/Migration/` answers questions about moving wallet facts across
releases and backends. Release names: OLD is `v0.18.1`, NEW is master
(v0.19.0), LF is the `legacy-fingerprint` branch implementing ADR 0021.
`Formal/Migration/README.md` has the inventory, the Lean-to-Go table and
the conformance results; this section covers the method.

### Types and the writer/reader method

The kvdb bytes that decide an imported account's master fingerprint:

`Formal/Migration/Accounts.lean:52-56`

```lean
structure KvFp where
  native : Nat
  fpBucket : Option (List Nat)
  omitted : Bool
  deriving DecidableEq, Repr
```

Each release has a writer from the caller's intent to a layout, and a
reader from a layout to the reported fact:

`Formal/Migration/Accounts.lean:69-84`

```lean
def writeOld (fp : Nat) : KvFp := ⟨fp, none, false⟩

/-- NEW writer: `writeWatchOnlyImportedAccount` (NEW
`kvdb/accountstore_createimported.go:555-600`) stores `fp.getD 0` natively
(`:560-563`) and the side-bucket value only when the caller supplied one
(`:587-596`). -/
def writeNew (fp : Option Nat) : KvFp := ⟨fp.getD 0, fp.map enc32, false⟩

/-- LF writer (ADR 0021 section 3): as NEW, plus the omission marker when the
caller supplied no fingerprint (LF `accountstore_createimported.go:587-593`). -/
def writeLF (fp : Option Nat) : KvFp := ⟨fp.getD 0, fp.map enc32, fp.isNone⟩

/-- The rejected ADR 0021 alternative (section 5): an empty value in the
fingerprint bucket marks omission. -/
def writeEmptyMarker (fp : Option Nat) : KvFp :=
  ⟨fp.getD 0, some ((fp.map enc32).getD []), false⟩
```

`Formal/Migration/Accounts.lean:102-113`

```lean
def readNew (l : KvFp) : Res (Option Nat) :=
  match l.fpBucket with
  | some bs => readBucket bs
  | none => if l.native ≠ 0 then .ok (some l.native) else .ok none

/-- LF reader: `readAccountMasterFingerprint` then
`resolveImportedMasterFingerprint` (LF `accountstore_fingerprints.go:122-203`):
present wins, the marker means nil, otherwise the native value, zero included. -/
def readLF (l : KvFp) : Res (Option Nat) :=
  match l.fpBucket with
  | some bs => readBucket bs
  | none => if l.omitted then .ok none else .ok (some l.native)
```

Round trip, cross-backend agreement, upgrade and downgrade are then
compositions: a writer from one release and a reader from another. Each is
a short theorem, most by `rfl` or `decide`:

`Formal/Migration/Accounts.lean:179-194`

```lean
/-- S1 on NEW: an OLD row reads back as its fingerprint exactly when that
fingerprint is non-zero. -/
theorem upgrade_new_iff (fp : Nat) :
    readNew (writeOld fp) = .ok (some fp) ↔ fp ≠ 0 := by
  by_cases h : fp = 0
  · subst h; decide
  · simp [readNew, writeOld, h]

/-- S1 counterexample: lnd's remote-signer import (fingerprint 0) reads as
absent on NEW, so `derivationForAddressInfo` (NEW
`wallet/address_manager.go:2002-2006`) fails with
`ErrDerivationPathNotFound`. -/
theorem s1_counterexample : readNew (writeOld 0) = .ok none := rfl

/-- ADR 0021 fixes S1: every OLD row reads as what OLD meant. -/
theorem upgrade_lf (fp : Nat) : readLF (writeOld fp) = .ok (some fp) := rfl
```

`rfl` works when both sides reduce to the same value by unfolding
definitions; `upgrade_lf` holds for every `fp` without case analysis
because `readLF` never inspects `native` when `omitted` is false.
`upgrade_new_iff` needs `by_cases` because `readNew` branches on
`native ≠ 0`.

Integers that are `uint32` in Go are `Nat`, with the range stated as a
hypothesis `v < U32` where a theorem needs it. The constants 2^31, 2^32 and
`MaxAccountNumber` are sealed:

`Formal/Migration/Basic.lean:32-38`

```lean
structure Sealed (n : Nat) where
  val : Nat
  eq : val = n

opaque sealedH : Sealed 2147483648 := ⟨2147483648, rfl⟩
opaque sealedU32 : Sealed 4294967296 := ⟨4294967296, rfl⟩
opaque sealedMax : Sealed 2147483646 := ⟨2147483646, rfl⟩
```

`H`, `U32` and `MaxAccountNumber` are the `val` fields, and `H_eq`,
`U32_eq` and `Max_eq` expose the values to proofs that need them. The
kernel cannot unfold an `opaque`, so `decide` and `simp` never expand
`x - 2^31` one unit at a time; the compiled code still sees the real number,
so the vectors are correct.

### The migrate driver (A6)

`Formal/Migration/MigrateDriver.lean` transcribes golang-migrate's `Up`
loop with the `schema_migrations` row and the applied DDL as state, and the
outcome of the `Version()` read as an input:

`Formal/Migration/MigrateDriver.lean:130-136`

```lean
/-- A6 counterexample: one failed `Version()` read on SQLite turns a fully
migrated database into a dirty one at version 1, and the next start refuses
to open it. -/
theorem a6_counterexample :
    up .sqlite .fail latestSQL migrated = (⟨some (1, true), 9⟩, some .ddlExists) ∧
    (up .sqlite .normal latestSQL ⟨some (1, true), 9⟩).2 = some .dirty := by
  decide
```

`a6_general` lifts it to every database with at least one migration
applied, by `simp` over the definitions after `pending_nil` fixes the first
pending migration. `SafeOnReadError` is the property the fix must have, a
failed read leaves the state unchanged; `safe_postgres` and `safe_fixed`
prove it by `rfl` and `unsafe_sqlite` refutes it for the current driver.

### The importer mapping

`Formal/Migration/Mapping.lean` specifies the kvdb-to-SQL importer:
`mapAccount`, `mapTxStatus`, `mapTx`, `mapCredits`, `mapLeases`. The
theorems say what survives the mapping (`mapAccount_facts`,
`mapTx_history`, `mapCredits_utxos`, `mapCredits_balance`), what is
dropped (`mapAccount_drops`, `mapLeases_observable`), where it fails
(`mapAccount_total`), and the labels mismatch (`kv_label_fits_sql` one way,
`sql_label_not_kv` the other). The import is modelled as upserts into a
table seen as a function from key to row:

`Formal/Migration/Mapping.lean:349-355`

```lean
/-- Import a list of records. The list is applied from its end, so the head
is written last and on a duplicate key the first record in the list wins
(`importAll_apply`); kvdb keys are unique, which `resume_from_cursor`
assumes. -/
def importAll {α β : Type} (key : α → Nat) (f : α → β) : List α → Table β → Table β
  | [], t => t
  | a :: as, t => upsert key f a (importAll key f as t)
```

`importAll_apply` gives the closed form (the first record with the key, or
the old value), and `import_idempotent`, `resume_rerun` and
`resume_from_cursor` follow by `funext` and that closed form: rerunning an
interrupted import gives the same tables.

`mapTx` drops a transaction's inputs and outputs, and `mapCredits` keeps
credits as bare values, so neither can say whether the imported store keeps
the wallet lane's guarantees. `Formal/Wallet/Import.lean` extends them to a
row copy of full records and proves that it does (section 7, "Importing a
kvdb wallet").

### Vectors and the Go conformance tests

`Formal/Migration/Vectors.lean` evaluates the same writers, readers and
mappings on sample inputs and prints JSON. Nothing in it is a hand-written
expected value.

```
lake build && lake env lean --run scripts/EmitMigrationVectors.lean
```

The output has five arrays: `fingerprints` (15 layouts), `accountNumbers`
(30), `mapping` (9), `txStatus` (7) and `migrate` (18). The Go tests that
consume it are on branch `lean-migration-conformance`, reading
`wallet/testdata/lean_migration_vectors.json`:

| Test | File | What it replays |
|---|---|---|
| `TestLeanFingerprintReaders` | `wallet/internal/db/kvdb/lean_fingerprint_conformance_test.go` | writes each layout byte for byte into kvdb, reads it back, compares with `readNew` or `readLF` (`LEAN_FP_RULE=new` or `lf`) |
| `TestLeanFingerprintWriter` | same | checks the Store's writer produces the modelled layout |
| `TestLeanMappingCandidates` | `wallet/internal/db/kvdb/lean_mapping_candidates_test.go` | the Goose-translatable importer candidates against the mapping vectors |
| `TestLeanMigrateVersionReadFailure` | `wallet/internal/sql/sqlite/lean_migrate_conformance_test.go` | the failed `Version()` read, the dirty row and the blocked restart |
| `TestLeanAccountNumberConformance`, `TestLeanFingerprintCrossBackend`, `TestLeanDerivedChildFingerprint` | `wallet/lean_migration_conformance_test.go` | numbers and nil versus zero fingerprints on kvdb, SQLite and PostgreSQL (`LEAN_PG_DSN`) |

`TestLeanDerivedChildFingerprint` fails on kvdb, which is finding D1
(`d1_child_vs_account`). The rest pass on master and on LF.

## 9. The transaction-builder lane

`Formal/Basic.lean` through `Formal/Counterexamples.lean` check audit F7
and E7/E8 against transcriptions of the transaction-size, fee and dust code.
Paths below: NEW is the repository root, OLD is `v0.18.1`, lnd is the lnd
tree the audit used, btcd is `btcd@v0.26.0`.

### Lean definition to Go source

| Lean | Go |
|---|---|
| `varIntSize` | btcd `wire.VarIntSerializeSize` |
| `txOutSize` | btcd `wire.TxOut.SerializeSize` |
| `sumOutputSerializeSizes` | NEW/OLD `txsizes/size.go:171` |
| `RedeemP2PKHInputSize` … `RedeemP2TRInputWitnessWeight` | `txsizes/size.go:14-168` (identical in OLD) |
| `estimateNew` | NEW `txsizes/size.go:216-272` |
| `estimateOld` | OLD `txsizes/size.go:203-245` |
| `witnessWeightNew` / `witnessWeightOld` | NEW `size.go:259-266` / OLD `size.go:231-243` |
| `ActualTx`, `weight`, `vsize` | BIP 141/144 serialization (comment in `Actual.lean`) |
| `ActualTx.ChangeFits` | NEW `txauthor/author.go:433` (`Complete` checks script info); OLD contract `author.go:85-86` |
| `lndWeight` | lnd `input/size.go:1137-1148` plus `Add*Input`/`AddTxOutput` (604, 611, 991-1000, 1053-1060, 1076-1081) |
| `checkedFee` | NEW `txauthor/amounts.go:159-193` (`CheckedFeeForSerializeSize`) |
| `feeForSerializeSizeOld` | OLD `txrules/rules.go:57-69` |
| `satPerKVByteVal` | NEW `pkg/btcunit/rates.go:270-284, 292-294, 152-156, 88-110`; `txsize.go:85-87` |
| `4 * kw` | lnd `lnwallet/chainfee/rates.go:95-97` → `btcwallet.go:1311`, `psbt.go:95` |
| `getDustThreshold`, `isDustOld` | btcd `mempool/policy.go:235-307, 314-332`; OLD `txrules/rules.go:24-31`; OLD `author.go:154-155` |
| `isDustChangeNew` | NEW `txauthor/author.go:482-506`, used at `:416-419` |
| `ChangeType.info` | NEW `waddrmgr/addr_type.go:291-329`, `wallet/tx_creator.go:583-601`; OLD `createtx.go:468-476` |

Integer modelling: sizes and counts are `Nat`. Go `int` is 64-bit, and
`estimateNew_lt_int64` shows the estimate stays below 2^63 for up to 2^32
inputs and 2^40 output bytes. Fee and dust arithmetic is `Int` with explicit
int64 two's-complement wrap (`wrapInt64`). Go's signed `/` is `Int.tdiv`,
and `big.Int.Div` is Euclidean `/`.

### Method

The bounds are universally quantified over input counts, signature lengths
and output sets, so they are proved, not evaluated. The pattern in
`Formal/UpperBound.lean`: bound each per-input witness by its maximum with
`sum_le_length_mul`, unfold the estimator and the actual size with
`simp only`, abstract each compact-size term with
`generalize varIntSize ... = v` so the goal becomes linear, split on the
compact-size cases with `repeat' split`, and close every case with
`all_goals omega`. The counterexamples are concrete transactions checked by
`decide` (`ce1_old_underestimates` uses `decide +kernel`).

### Claim 1: vsize upper bound (`UpperBound.lean`)

- `upper_bound_new`: for every count of P2PKH, P2TR key-path, P2WPKH and
  P2SH-P2WPKH inputs (the four classes `countInputTypes` maps prevouts to),
  every per-input signature length up to the consensus maximum (ECDSA at
  most 73 bytes including the sighash byte, so high-S too; Schnorr at most
  65), every output set, and change kept or dropped with `ChangeFits`,
  `actual vsize ≤ estimateNew`. NEW is an upper bound, and F7 is confirmed.
- `upper_bound_new_slack`: with low-S ECDSA (at most 72 bytes),
  `4·vsize + 4·nP2PKH ≤ 4·estimateNew + 3`.
- `upper_bound_old`: OLD is an upper bound only under two extra hypotheses,
  low-S ECDSA and "change does not widen the output-count compact int". Both
  are necessary (CE1, CE2).
- `new_old_difference` gives the exact identity:
  `estOld + vi(nOut+chg) + ⌈Wnew/4⌉ = estNew + vi(len txOuts) + ⌈Wold/4⌉`, with
  `Wnew = 2 + nP2PKH + Σ` and `Wold = 2 + vi(nWitIns) + Σ`.
- `f7_new_within_one_of_old`: with no P2PKH inputs, at most 65535 witness
  inputs, and no output compact-int boundary,
  `estNew ≤ estOld ≤ estNew + 1`. That is the audit's "at most 1 vB lower"
  claim, stated exactly.
- `new_le_old_plus`: with P2PKH inputs, NEW can be larger than OLD, by at
  most `⌈nP2PKH/4⌉ + 8`.
- `estimateNew_eq_lnd` (`Lnd.lean`): NEW equals lnd's
  `TxWeightEstimator.VSize()` exactly, with taproot sized for an explicit
  sighash. `lnd_default_sighash_le_new` shows lnd's default-sighash estimate
  is at most NEW's.

### Claim 2: fee (`Fee.lean`)

- `overflow_check_exact`: the overflow test at `amounts.go:178` passes iff
  `rate·size < 2^63`.
- `checkedFee_spec` and `fee_new_eq_old`: on the no-overflow domain, NEW's
  fee is `max-floor(rate·size/1000)` (or `rate` when that is 0), and it equals
  OLD's whenever NEW succeeds. Where NEW reports out of range, OLD clamps to
  MaxSatoshi.
- `fee_domain_no_overflow`: for every rate the builder admits (at most
  `DefaultMaxFeeRate` = 1,000,000 sat/kvB, `tx_creator.go:118, :485`) and
  every size up to 2^40, the computation never errors.
- `val_exact`: `NewSatPerKVByte(x).Val() = x` whenever `x·1000` fits in
  int64. E7 holds on that domain.
- `fee_covers_actual`: for a lnd rate of `kw` sat/kw, the NEW fee for
  `estimateNew + extra` satisfies
  `fee ≥ ⌊kw·actualWeight/1000⌋` and `fee ≥ ⌊4kw·actualVSize/1000⌋`
  for every actual transaction under `upper_bound_new`'s hypotheses. There
  is no underpayment at floor rounding, which is the rounding lnd itself
  uses (`SatPerKWeight.FeeForWeight`).

### Claim 3: dust (`Dust.lean`)

- `dust_new_eq_old`: `isDustChange` (NEW) equals OLD's
  `IsDustOutput → mempool.IsDust` for every amount, script size, witness flag
  and relay fee. The int64 wrap is modelled the same way on both sides.
- `dust_no_wrap`: `amount·1000` does not wrap for any amount up to
  MaxSatoshi.
- `dust_limits`: at 1000 sat/kvB the smallest non-dust change is P2PKH 546,
  NP2WPKH 540, P2WPKH 294, P2WSH 330 and P2TR 330. Both sides of each
  boundary are checked.
- Assumption (not arithmetic): wallet change scripts are never NullData or
  unspendable, and the address-type witness flag matches
  `IsWitnessProgram` of the derived script. NEW's `Complete` enforces the
  second point for kept change.

### Counterexamples (`Counterexamples.lean`)

- **CE1 (OLD bug, fixed in NEW).** One P2TR input, 252 P2WPKH outputs, and
  P2TR change kept as the 253rd output. Actual vsize is 7925 (64-byte sig) or
  7926 (65-byte), OLD estimates 7924, and NEW estimates 7926. At 1 sat/vB, OLD
  pays 7924 sat for at least 7925 vB.
- **CE2 (OLD needs low-S).** Five P2PKH inputs with 73-byte sigs and one P2TR
  input. Actual vsize is 846, OLD gives 845 and NEW gives 846. This cannot
  happen with btcec, which always signs low-S.
- **CE3 (`rate × weight / 1000` is not met exactly).** 253 sat/kw, two P2TR
  inputs with 64-byte sigs, and one P2WPKH output. NEW estimates 157 vB and
  charges 158 sat. Actual weight is 626, so `253·626/1000 = 158.378`. The
  shortfall is under 1 sat and comes from truncating division, the same
  rounding as OLD and lnd. OLD estimates 158 vB here and charges 159, so this
  is F7 showing up in the fee.
- **CE4 (int64 wrap in `NewSatPerKVByte`).** `Val(18446744073709553) = 1` and
  `Val(18446744073710000) = 448`. The wrap happens before the
  `DefaultMaxFeeRate` check, so an absurd requested rate (lnd
  `sat_per_vbyte = 18446744073710`, which has no cap in
  `lnrpc/rpc_utils.go:273`) is silently turned into a tiny one. Low severity:
  it needs garbage user input.
- **CE5 (`ChangeFits` is necessary).** In legacy `NewUnsignedTransaction`,
  `ScriptSize = 0` with an empty kept change script gives actual vsize 108
  against an estimate of 100. OLD behaves the same. lnd does not use this
  path in NEW.

### Scope not covered

The proofs assume compressed pubkeys only. The estimator treats every
non-P2SH, non-P2WPKH, non-P2TR prevout as P2PKH and every P2SH prevout as
nested P2WPKH. An imported P2WSH or script-path UTXO would be misestimated in
both versions, apart from the `witnessSizes` bound for taproot. That bound
(`extra`) appears in `fee_covers_actual` only as an additive term and is not
checked against real script witnesses.

## 10. Methods

### Executable specifications, two kinds of proof

Every model is a set of computable functions. That buys two kinds of proof
from one definition:

* **Evaluation for traces.** A concrete trace is a closed proposition, and
  `decide` evaluates it in the kernel. This is cheap to write (state the
  outcome, write `by decide`) and checks exactly what the functions compute.
  It says nothing beyond the trace.
* **Induction for general theorems.** The invariant, preservation and
  safety theorems quantify over all traces and all deliveries. They are
  proved by induction on the event list, case analysis on each step, and
  strong induction on id bounds for the walks.

The two agree because they are about the same functions. When a general
theorem needs a hypothesis, a trace usually shows why.

### Counterexamples as theorems

A finding is stated as a theorem about a concrete trace: "under this rule,
after these events, the store lists this coin and the spec does not". The
theorem is checked on every build, so a model change that removes the
finding breaks the build, and the trace is a ready-made regression test.
Theorems that heal a finding (a verdict, a confirmation) are stated on the
extended trace in the same theorem.

### Vectors for Go conformance

The theorems are about Lean functions. They say something about Go only if
the Go code computes the same thing. Each lane prints its functions' outputs
on its traces as JSON, and Go tests replay the inputs against the real
stores and compare.

* Migration: `scripts/EmitMigrationVectors.lean`, consumed by the tests in
  section 8.
* Wallet: `scripts/EmitWalletVectors.lean` prints `vectorsJson`
  (`Formal/Wallet/Vectors.lean:219-220`), extended with the import cases as
  `walletVectorsJson` (`Formal/Wallet/Import.lean`): 29 traces under three rules
  (`creditsOnly`, `allUnmined`, `ownedBranch`), each step with the watch set
  before the event, the delivered ids, and after the event the rows, both
  views and the balance on each side; three late-notice entries; and four
  `imports` entries, each with the world's events, the kvdb `records`
  (`tx`, `block`, `statusEntry`), and either the importer's `error` or the
  imported `rows`, `utxos`, `utxosKvdb`, `specUtxos`, `confirmedCoins` and
  `chainCoins`. About
  220 KB. The six traces added for the wallet's own events and the missed
  disconnect use the event kinds `author`, `sendOk`, `sendFail`, `remove`
  and `missedDisconnect`; the first 18 traces are unchanged. Trace
  `staleVerdict` uses `applyVerdict` with a verdict read before a
  disconnect (section 7). The Go test
  that consumes them is `wallet/lean_wallet_conformance_test.go` (commit
  `ca2c754df` on branch `lean-wallet-conformance`, not yet merged).

```
lake build && lake env lean --run scripts/EmitWalletVectors.lean > wallet_vectors.json
```

* Wallet oracle: `lake build wallet-oracle` builds
  `.lake/build/bin/wallet-oracle` (`scripts/WalletOracle.lean`), for a Go
  property test that generates its own traces. It reads one JSON object on
  stdin, `{"rule": R, "events": [E]}`, where `R` is `creditsOnly`,
  `allUnmined` or `ownedBranch` (`ownedOnly` and `ownedBranchConflicts` are
  also accepted) and each `E` is a vector event object as below. It writes
  one vector trace to stdout, named `oracle`, with the same `steps` fields.
  Script `1` is the owned script. Exit status 1 means the input is not JSON
  of that shape. Exit status 2 means an event is outside the model's
  alphabet in the state it reaches; the message names the event index and
  the reason. The model itself ignores such an event, but the oracle refuses
  it so a generator learns its alphabet. The rules: a `mempool` or `sendOk`
  tx needs inputs, a fresh id, inputs that are existing outputs of smaller
  ids, and must be live; each `block` tx, in order, must be unconfirmed,
  match any seen tx with its id, and spend only confirmed unspent outputs;
  `disconnect` and `missedDisconnect` need a block; `drop` needs the id in
  the pool; `rebroadcast`, `remove` and `applyVerdict` need an id the world
  or the store knows; `author` and `sendFail` need inputs that are existing
  outputs and an id no different transaction uses. Every vector trace
  replays through the oracle to identical steps except `doubleSpendBlock`,
  whose block deliberately holds a transaction the model rejects at ingest.

```
echo '{"rule":"creditsOnly","events":[{"kind":"disconnect"}]}' | .lake/build/bin/wallet-oracle
# wallet-oracle: invalid event: event 0: no block to disconnect (exit 2)
```

The Go property test that drives the oracle is
`wallet/lean_wallet_oracle_test.go` (branch `lean-wallet-conformance`,
commit `dbe139a45`; `eeb6ac987` on the #1632 variant). It is skipped unless
`LEAN_WALLET_ORACLE` names the binary. A rapid generator tracks the model's
world, so the oracle refuses only 0.2 to 0.3% of cases, and weights the
generator toward replacement then disconnect, a parent dying with a child,
and stale verdicts. Each oracle trace replays through the same step
comparison as the vectors. On 10,000 cases per backend, plus 500 on
PostgreSQL, SQLite and PostgreSQL match the model on every step. kvdb
differs only in three known ways: K1 (a revived child of a deleted parent),
K2 (an import it refuses) and K3, found by this test: kvdb's `CreateTx`
skips the input-conflict check, so it records an authored transaction that
spends a credit a confirmed transaction already spent, which the model and
the SQL stores refuse with `ErrTxInputConflict`. The shrunk K3 trace is kept
in `wallet/testdata/lean_wallet_oracle_cases.json`.

### Goose and Perennial refinement

Vectors test the correspondence on chosen inputs. A refinement proof would
make it a theorem. The approach is the one `roasbeef/btclean` uses for
btcd's script engine: Goose translates a Go package into Perennial's Go
semantics in Lean, and a Perennial weakest-precondition proof shows the
translated function returns exactly what a Lean function returns. In
btclean, Perennial is a Lake dependency, the Go proofs are a separate
library built with `lake build GoProof`, and one end-to-end theorem
(`wpIsFinalizedTransaction_isLockTimeSatisfied`) is checked by the same
kernel as the rule. The trusted base becomes the Go compiler and runtime,
Goose's translation, and Perennial's model of Go; the results are partial
correctness.

For this tree the candidates are the small pure kernels the Lean functions
describe: `Store.shouldInvalidate` (the #1631 decision), eligibility, the
fingerprint resolver, and the importer's `MapAccount` and `MapTxStatus`.
The plan is to write each as a plain Go function without interfaces,
translate it, and prove it refines the Lean definition.
`Formal/Migration/README.md` lists the Go candidates. The SQL views stay
outside it: a refinement covers Go code, so the SQL correspondence remains a
reviewed transcription tested by vectors.

The first step is done on branch `pure-core` (not merged; see ADR 0023
there). Package `wallet/internal/txgraph` is a pure transcription of
`Store.lean` and the store half of `Sys.stepMB`, with one function per Lean
definition and a comment naming it: `Step(State, Event) -> (State, []Effect)`.
A purity test keeps the package inside the Goose subset (no imports, maps,
interfaces, closures, goroutines or panics). `scripts/txgraph-goose.sh`
translates all 67 function bodies and 8 structs, and the output elaborates
against Perennial 4b18a8f4, the commit btclean pins. The Go core matches the
compiled `wallet-oracle` on 20,000 random traces (608,404 steps) and on all
vector traces, and a mutant suite (19 of 19 caught) shows the comparison
detects a dropped rule. The #1631 verdict in the wallet now runs through
`Step`. The Perennial proofs that `Step` refines the Lean definitions are not
started.

### Adding a scenario

1. Define the transactions in `Formal/Wallet/Scenarios.lean`, with ids
   larger than every id they spend and unused elsewhere in the trace.
   Reuse `owned`, `fund`, `A` and `B`.
2. Define the trace as a `List Event`.
3. State the outcome per rule with `Sys.run`, `agrees`, `phantomFree`,
   `unsound`, or the views directly, and prove it `by decide`. Use
   `decide +kernel` if `decide` is slow.
4. Print the states while developing: a scratch file with
   `import Formal`, `open Formal.Wallet Formal.Wallet.Scenarios`, and
   `#eval` of the views on each prefix, run with `lake env lean file.lean`.
5. Add the trace to `traces` in `Formal/Wallet/Vectors.lean` so it reaches
   the vectors.

If `decide` fails, the stated outcome is wrong: evaluate the views to see
what the model computes.

### Adding a general theorem

State it over `Inv` or `Inv0` and a `Delivery` with the weakest coverage
hypothesis that works. Reuse the membership iff lemmas and unfolding lemmas
rather than unfolding fuel. If the theorem is about a new store write,
show the write is a `Weakens` or a demote-only row map (`inv_demote`) first:
most of the invariant then transfers. If a hypothesis is needed, look for a
trace that shows it is, and add that trace as a scenario.

### Printing axioms

`Formal/Wallet/Axioms.lean` prints the wallet headline theorems on every
build; add a new headline theorem there. For a one-off check, write a
scratch file outside the tree:

```lean
import Formal
open Formal.Wallet Formal.Wallet.Scenarios
#print axioms runD_safe
#print axioms replaced_payment_confirms_master_phantom
```

and run `lake env lean scratch.lean` from this directory after `lake build`.
Acceptable output is a subset of `propext`, `Classical.choice` and
`Quot.sound`. `sorryAx` means an unfinished proof; `Lean.ofReduceBool`
means `native_decide`.

## 11. Open items

See `../README.md` for the full list. For the Lean models:

* `PoolOk` and `ParentsPooled`, the hypotheses behind #1631's soundness
  (`Formal/Wallet/Rebroadcast.lean`), are assumed, not shown to hold after
  the steps.
* `Closed` is not reached by an invalidate pass in general
  (`recorded_parent_guard_keeps_phantom`); the safety theorem factors
  through `OwnedLive` instead.
* Reorgs are covered by traces (`Formal/Wallet/Reorg.lean`), not by a
  general convergence theorem, and `Inv0.dead` does not survive a
  disconnect.
* The block-path stall needs a confirmed row off the chain, which only a
  disconnect the store never applies produces (`blockErr_none` in
  `Exact.lean` covers every other event).
* `creditsOnly` (master's rule) has no run-level theorem, and no theorem
  proves the block step under `CreditDelivery` alone. The kvdb model covers
  the insert check and the coin view, not hard delete.
* The wallet vectors exist (`scripts/EmitWalletVectors.lean`); the Go tests
  that consume them (`wallet/lean_wallet_conformance_test.go` and the
  oracle property test `wallet/lean_wallet_oracle_test.go`, branch
  `lean-wallet-conformance`) are not yet merged.
* kvdb divergences K1, K2 and K3 (section 10) are open Go-side gaps, not
  model changes.
* Goose translates the `txgraph` core (branch `pure-core`); the Perennial
  refinement proofs are not started.
* The anchor invariant (`Anchor.lean`) is proved for the anchored step; the
  Go stores that run it (branch `foreign-anchor`) are not yet merged, and
  kvdb's `RemoveUnminedTx` also removes a stray row's descendants, which
  are foreign too, where the model deletes only stray rows.

## 12. Theorem index

Every theorem in the tree, by file in reading order, with names relative to
the file's namespace (`Formal.Wallet`, `Formal.Wallet.Scenarios`,
`Formal.Migration` or `Formal`). The line is the `theorem` line.

### `Formal/Wallet/Facts.lean` (20)

| Theorem | Meaning | Line |
|---|---|---|
| `all_congr'` | `List.all` agrees for two predicates that agree on the list's members. | 25 |
| `any_congr'` | `List.any` agrees for two predicates that agree on the list's members. | 33 |
| `flatMap_congr'` | `List.flatMap` agrees for two functions that agree on the list's members. | 41 |
| `Tx.spends_iff` | `t.spends op` is list membership `op ∈ t.ins`. | 49 |
| `Tx.conflicts_iff` | Two transactions conflict iff their ids differ and they share an input. | 52 |
| `Tx.conflicts_comm` | `conflicts` is symmetric. | 56 |
| `Tx.mem_ownedOutPoints` | An owned outpoint of `t` has `t`'s txid and indexes an output paying an owned script. | 63 |
| `World.find_spec` | A successful world lookup returns a world transaction with that id. | 91 |
| `World.find_none` | A failed world lookup means no world transaction has that id. | 97 |
| `World.find_of_mem` | With unique ids, looking up a world transaction's id returns it. | 103 |
| `World.liveF_stable` | In an ordered world any fuel above the id gives the same `liveF` answer. | 112 |
| `World.live_unfold` | `live` satisfies its one-step defining equation, with `live` on the parents. | 136 |
| `Store.find_spec` | A successful store lookup returns a row with that id. | 172 |
| `Store.find_none` | A failed store lookup means no row has that id. | 178 |
| `Store.find_of_mem` | With unique ids, looking up a row's id returns that row. | 184 |
| `Store.badAncF_stable` | In an ordered store any fuel above the id gives the same `badAncF` answer. | 193 |
| `Store.bad_unfold` | `bad` satisfies the one-step equation of the `eligible_transactions` walk. | 220 |
| `Store.eligible_eq` | `eligible` is "live status, and confirmed or not `bad`" (by `rfl`). | 242 |
| `Store.unminedAncF_stable` | In an ordered store any fuel above the id gives the same `unminedAncF` list. | 245 |
| `Store.mem_unminedAnc` | Membership in the unmined ancestor walk: the row itself, or the walk of an unmined live-status recorded parent. | 272 |

### `Formal/Wallet/WorldInv.lean` (30)

| Theorem | Meaning | Line |
|---|---|---|
| `World.confirmed_iff` | `confirmed w id` iff some chain transaction has that id. | 39 |
| `World.chainConflict_iff` | `chainConflict w t` iff some chain transaction conflicts `t`. | 43 |
| `World.mem_all` | Membership in `all` is membership in `chain` or `seen`. | 47 |
| `World.empty_winv` | The empty world satisfies `WInv`. | 50 |
| `World.mem_chain_of_confirmed` | A world transaction whose id is confirmed is on the chain. | 56 |
| `World.live_of_chain` | Every chain transaction is live. | 62 |
| `World.refs_id` | Every input of a world transaction names a world transaction. | 68 |
| `World.ins_lt` | Every input of a world transaction names a smaller id. | 74 |
| `World.not_chainConflict_of_live` | A live world transaction has no confirmed competitor. | 78 |
| `World.live_parent` | A parent of a live world transaction is live. | 95 |
| `World.live_parent_unconf` | A parent of a live unconfirmed transaction, in the world or not, is live. | 116 |
| `World.not_chainConflict_unconf` | A live unconfirmed transaction has no confirmed competitor. | 130 |
| `World.addSeen_all` | `addSeen` appends the new transaction to `all`. | 147 |
| `World.find_addSeen` | `addSeen` does not change the lookup of an id already in the world. | 150 |
| `World.fresh_iff` | `fresh` iff no world transaction has the id. | 161 |
| `World.refsOk_iff` | `refsOk` iff every input names a smaller id with an existing output. | 165 |
| `World.liveF_addSeen` | Adding a mempool transaction does not change `liveF` of a transaction whose parents are already in the world. | 175 |
| `World.live_addSeen` | `live` form of `liveF_addSeen`. | 197 |
| `World.live_addSeen_old` | Adding a mempool transaction does not change the liveness of an existing world transaction. | 202 |
| `World.refs_of_refsOk` | `refsOk` gives, for each input, a world parent with that output index. | 206 |
| `World.refs_id'` | `refsOk` gives, for each input, a world parent with that id. | 213 |
| `World.acceptsMempool_iff` | Propositional form of `acceptsMempool`. | 219 |
| `World.addSeen_winv` | An accepted mempool transaction preserves `WInv`. | 224 |
| `World.acceptsBlockTx_iff` | Propositional form of `acceptsBlockTx`. | 270 |
| `World.addChain_all_mem` | Membership in `all` after `addChain c`: an old transaction or `c`. | 289 |
| `World.addChain_chain` | `addChain` appends `c` to the chain (by `rfl`). | 293 |
| `World.live_of_acceptsBlockTx` | A transaction accepted into a block is live just before it confirms. | 296 |
| `World.addChain_winv` | An accepted block transaction preserves `WInv`. | 316 |
| `World.live_addChain` | Liveness only shrinks when a block transaction connects (induction on an id bound). | 383 |
| `World.live_addChain'` | `live_addChain` for a single transaction, with the bound supplied. | 439 |

### `Formal/Wallet/StoreInv.lean` (23)

| Theorem | Meaning | Line |
|---|---|---|
| `Store.confirmedConflict_iff` | Propositional form of `confirmedConflict`. | 41 |
| `Store.mem_eligibleRows` | Membership in `eligibleRows`. | 45 |
| `Store.mem_ownedUnmined` | Membership in `ownedUnmined`: an eligible unmined row that owns something. | 49 |
| `Store.onOwnedBranch_iff` | `onOwnedBranch` iff some owned unmined row's ancestor walk contains a row with the same id. | 54 |
| `Store.mem_foreignArm` | Membership in `foreignArm` for a claimant predicate. | 59 |
| `Store.mem_creditArm` | Membership in `creditArm`: an owned output of an eligible row that no confirmed row spends. | 65 |
| `covers_ownedBranch` | The owned-branch rule covers `branchArm` (it is `branchArm`). | 92 |
| `covers_allUnmined` | The #1632 rule covers `branchArm`. | 95 |
| `covers_ownedBranchConflicts` | The owned-branch-plus-conflicters rule covers `branchArm`. | 105 |
| `relevant_mono` | `relevant` is monotone in the watched outpoint list. | 124 |
| `BranchDelivery.credit` | `BranchDelivery` implies `CreditDelivery`. | 132 |
| `ruleDelivery_branch` | A rule that covers branches gives a `BranchDelivery` exact filter. | 136 |
| `ruleDelivery_credit` | Every rule's exact filter is a `CreditDelivery`. | 140 |
| `inv_empty` | The empty world and empty store satisfy `Inv`. | 179 |
| `Inv0.ordered` | Under `Inv0` the store is topologically ordered. | 191 |
| `Inv0.ins_lt` | Under `Inv0` every input of a row names a smaller id. | 194 |
| `Inv0.find_world` | Under `Inv0` a recorded row's transaction is the world's transaction with that id. | 198 |
| `Inv0.not_bad_of_confirmed` | Under `Inv0` a confirmed row is never `bad`. | 204 |
| `Inv0.dead_of_not_eligible` | Under `Inv0` an ineligible row is dead in the spec (induction on an id bound). | 213 |
| `Inv0.dead_of_not_eligible'` | `dead_of_not_eligible` for a single row. | 261 |
| `Inv0.creditArm_of_live_spender` | A wallet coin spent by a live unconfirmed transaction is in the credit arm. | 267 |
| `Inv0.live_unminedAnc` | Every unmined ancestor row of a live row is live. | 292 |
| `Inv0.mem_unminedAnc_rows` | Every row of an unmined ancestor walk is a store row. | 308 |

### `Formal/Wallet/MempoolStep.lean` (15)

| Theorem | Meaning | Line |
|---|---|---|
| `Store.recordUnmined_cases` | `recordUnmined` either leaves the store alone or pushes one Published unmined row after passing both checks. | 29 |
| `Store.find_push_ne` | Pushing a row does not change the lookup of a different id. | 44 |
| `Store.find_push_self` | After pushing a row with a fresh id, its id finds it. | 54 |
| `Store.confirmedConflict_push` | Pushing an unmined row does not change `confirmedConflict`. | 59 |
| `Store.badAncF_push` | Pushing an unreferenced unmined row does not change `badAncF` of existing rows. | 64 |
| `Store.eligible_push` | Pushing an unreferenced unmined row does not change eligibility of existing rows. | 82 |
| `Store.unminedAncF_push` | Pushing an unreferenced unmined row does not change existing ancestor walks. | 88 |
| `Store.isCredit_push` | Pushing a row does not change `isCredit` of an outpoint of another txid. | 106 |
| `Store.ownsSomething_push` | Pushing an unreferenced row does not change `ownsSomething` of existing rows. | 113 |
| `Store.rowIds_push` | Pushing a row with a fresh id keeps row ids pairwise distinct. | 123 |
| `Inv0.noref` | No row references a fresh id. | 138 |
| `Inv0.no_row_of_fresh` | A fresh id has no row. | 144 |
| `Inv0.recordUnmined_push` | Under `Inv0`, recording a transaction the backend accepted always pushes it: neither SQL check fires. | 153 |
| `Inv0.not_confirmed_of_fresh` | A fresh id is not confirmed. | 196 |
| `mempoolStepD_inv` | A valid mempool event preserves `Inv` under any `CreditDelivery`. | 207 |

### `Formal/Wallet/Weakens.lean` (8)

| Theorem | Meaning | Line |
|---|---|---|
| `Store.find_mapRows` | Lookup in a mapped store is the mapped lookup, for a map that keeps transactions. | 26 |
| `Store.rowIds_mapRows` | A transaction-keeping row map keeps row ids pairwise distinct. | 35 |
| `Store.setStatus_eq` | `setStatus` is a `mapRows` (by `rfl`). | 43 |
| `Weakens.back` | An unmined row of the weakened store has an unmined row with the same transaction before, live if it is live. | 85 |
| `Weakens.bad_mono` | Badness only grows across a weakening. | 105 |
| `Weakens.eligible_mono` | An eligible unmined row after a weakening was an eligible unmined row before. | 157 |
| `Weakens.unminedAnc_mono` | The unmined ancestor walk only shrinks across a weakening, up to ids. | 179 |
| `Weakens.onOwnedBranch_mono` | Owned-branch membership only shrinks across a weakening. | 206 |

### `Formal/Wallet/BlockStep.lean` (18)

| Theorem | Meaning | Line |
|---|---|---|
| `Store.isCredit_mapRows` | A transaction-keeping row map does not change `isCredit`. | 24 |
| `Store.ownsSomething_mapRows` | A transaction-keeping row map does not change `ownsSomething`. | 31 |
| `Store.mem_mapRows` | Membership in a mapped store is membership of a preimage. | 40 |
| `Store.weakens_mapRows` | A row map that keeps tx and block and only demotes statuses is a `Weakens` with no new confirmations. | 45 |
| `Store.demote_tx` | `demote` keeps the transaction. | 80 |
| `Store.demote_block` | `demote` keeps the block. | 83 |
| `Store.demote_status` | `demote` to a non-live status either demotes or leaves the status unchanged. | 87 |
| `Store.demote_changed` | A row whose status `demote` changed has its id in the list. | 93 |
| `Store.demote_nil` | `demote []` is the identity. | 111 |
| `Store.descendantsF_nil` | The descendant walk from no ids is empty. | 114 |
| `Store.handleConflicts_eq` | `handleConflicts` equals one `mapRows` of `conflictMap`. | 120 |
| `Store.conflictMap_tx` | `conflictMap` keeps the transaction. | 150 |
| `Store.conflictMap_block` | `conflictMap` keeps the block. | 153 |
| `Store.conflictMap_status` | `conflictMap` leaves a status alone or makes it non-live. | 157 |
| `Store.conflictMap_changed` | A row whose status `conflictMap` changed is a root or in the descendant walk. | 167 |
| `Store.mem_roots` | Membership in `roots`: unmined live-status rows that conflict `c`. | 180 |
| `Store.conflictMap_root` | Every unmined live-status competitor of `c` loses its live status. | 186 |
| `Store.descendantsF_closed` | Induction principle for `descendantsF`: a property of the start ids that passes to unmined live-status children holds of every id reached. | 199 |

### `Formal/Wallet/BlockInv.lean` (20)

| Theorem | Meaning | Line |
|---|---|---|
| `Inv0.branchArm_of_branch` | Every input of an eligible unmined owned-branch row is in `branchArm`. | 44 |
| `rows_addChain` | After `addChain c` every row's transaction is still in the world. | 108 |
| `dead_addChain` | A world transaction dead before a block transaction is dead after it. | 115 |
| `blockTx_not_delivered` | The block step preserves `Inv` when the backend does not deliver `c`. | 124 |
| `descendantsF_sub` | The descendant walk contains its start ids. | 207 |
| `handleConflicts_inv` | After `c`'s row is written (a weakening with only `c.id` newly confirmed), the conflict pass yields a store satisfying `Inv`. | 221 |
| `Tx.paysOwned_of_mem` | A transaction with an owned outpoint pays an owned script. | 365 |
| `same_id_of_accepts` | A world transaction with the id of an accepted block transaction is that transaction. | 373 |
| `recordMined_existing` | `recordMined` on an existing unmined row is `mapRows (confirmRow ..)` then `handleConflicts`. | 384 |
| `recordMined_new` | `recordMined` of a new transaction without a confirmed conflict is a push then `handleConflicts`. | 392 |
| `confirm_existing` | Case E: confirming an existing unmined row in place gives `Inv0` in the new world and a weakening. | 401 |
| `no_spender_of_new` | Case N: no world transaction spends an owned output of a block transaction that has no row. | 528 |
| `confirm_new` | Case N: pushing a confirmed row for `c` gives `Inv0` in the new world and a weakening. | 543 |
| `liveF_congr` | `liveF` depends only on the chain and the seen set. | 659 |
| `Inv.congr_world` | `Inv` depends only on the chain and the seen set, not on `pool` or `blocks`. | 670 |
| `blockTxStepD_inv` | One valid block transaction preserves `Inv` under any `BranchDelivery`. | 699 |
| `blockStepD_inv` | A whole block (a fold of block transactions) preserves `Inv`. | 740 |
| `stepD_inv` | One mempool, block or drop event preserves `Inv` under any `BranchDelivery`. | 757 |
| `runD_inv` | Every trace of basic events preserves `Inv` from any state that has it. | 773 |
| `run_inv` | `Inv` holds after every basic trace from empty, under every rule that covers branches. | 788 |

### `Formal/Wallet/Safety.lean` (12)

| Theorem | Meaning | Line |
|---|---|---|
| `mem_utxos` | Membership in `Store.utxos`. | 45 |
| `mem_txs` | In a valid world, membership in `txs` is membership in `all`. | 51 |
| `mem_specUtxos` | Membership in `specUtxos`: an owned output of a live world transaction that is not spent. | 65 |
| `Inv0.anc_parent` | An unmined live-status parent of a row on an unmined walk is on the same walk. | 79 |
| `Inv.live_of_branch` | Under `Inv` and `Closed`, every eligible unmined owned-branch row is live. | 103 |
| `Inv0.not_spent` | Under `Inv0`, an owned output the store lists as unclaimed is unspent in the spec. | 170 |
| `Inv.ownedLive_of_closed` | `Inv` and `Closed` give `OwnedLive`. | 213 |
| `Inv0.utxos_safe` | `Inv0` and `OwnedLive` give `store.utxos ⊆ world.specUtxos`. | 224 |
| `Inv.utxos_safe` | `Inv` and `Closed` give `store.utxos ⊆ world.specUtxos`. | 241 |
| `mem_spendable_utxos` | The spendable view is a subset of the utxo view. | 245 |
| `Inv.spendable_safe` | `Inv` and `Closed` give `store.spendable ⊆ world.specUtxos`. | 253 |
| `runD_safe` | Run-level safety: every basic trace under `BranchDelivery`, ending closed, has no phantom spendable coin. | 261 |

### `Formal/Wallet/Rebroadcast.lean` (9)

| Theorem | Meaning | Line |
|---|---|---|
| `inv_demote` | A status-demoting row map whose changed rows are unmined and dead preserves `Inv`. | 63 |
| `Inv0.desc_dead` | The descendant walk from dead ids reaches only dead ids. | 124 |
| `invalidate_inv` | Invalidating a row whose transaction is dead preserves `Inv`. | 143 |
| `verdict_dead` | A missing-inputs verdict on a world-unconfirmed row that passes the guard means the transaction is dead, given `ParentsPooled`. | 209 |
| `rebroadcast_inv` | The #1631 verdict preserves `Inv` when the judged row is world-unconfirmed and `ParentsPooled` holds. | 269 |
| `stepD_rebroadcast_inv` | `rebroadcast_inv` as a step of `Sys.stepD`. | 290 |
| `invalidate_then_confirm` | Invalidating then confirming a transaction equals confirming it alone, when no live unmined row spends it. | 311 |
| `heal_on_confirm` | After a wrong verdict, confirming the failed transaction restores `Inv`. | 354 |
| `verdict_complete` | Under `PoolOk`, a dead unconfirmed world transaction always reads as missing inputs. | 389 |

### `Formal/Wallet/Balance.lean` (14)

| Theorem | Meaning | Line |
|---|---|---|
| `nodup_flatMap_keyed` | A `flatMap` of duplicate-free parts keyed by distinct keys is duplicate-free. | 35 |
| `ownedOutPoints_nodup` | `ownedOutPoints` has no duplicates. | 57 |
| `txid_of_owned` | An owned outpoint of `t` has `t`'s txid. | 68 |
| `Inv0.utxos_nodup` | Under `Inv0` the store's utxo view has no duplicates. | 73 |
| `Inv0.spendable_nodup` | Under `Inv0` the store's spendable view has no duplicates. | 81 |
| `txs_ids` | In a valid world, `txs` has pairwise distinct ids. | 91 |
| `specUtxos_nodup` | In a valid world, `specUtxos` has no duplicates. | 99 |
| `specSpendable_nodup` | In a valid world, `specSpendable` has no duplicates. | 107 |
| `Inv0.valueOf_eq` | Under `Inv0` the store and the spec value an outpoint of a row alike. | 121 |
| `Inv0.valueOf_utxos` | Under `Inv0` the store and the spec value every listed coin alike. | 127 |
| `balance_eq_of_views` | If the two spendable views have the same members, the store balance equals the spec balance. | 135 |
| `balance_eq_of_agrees` | `agrees` implies equal balances. | 146 |
| `sum_le_of_subset` | A duplicate-free sublist (by membership) has a sum at most the larger list's. | 156 |
| `utxoValue_le` | Under `Inv0` and `OwnedLive`, the store's coin value is at most the spec's. | 174 |

### `Formal/Wallet/Reorg.lean` (3)

| Theorem | Meaning | Line |
|---|---|---|
| `disconnect_keeps_status` | A disconnect keeps every row's transaction and status. | 39 |
| `invalidParent_refuses` | A new transaction spending an output of an ineligible recorded row is refused (`has_invalid_parent`). | 48 |
| `confirmedConflict_refuses` | A new transaction that conflicts a recorded confirmed row is refused. | 67 |

### `Formal/Wallet/Errors.lean` (5)

| Theorem | Meaning | Line |
|---|---|---|
| `recordUnmined_swallow` | The plain unconfirmed write is the swallowed `Except` write. | 30 |
| `no_confirmed_conflict` | If confirmed rows are on the chain, none conflicts a valid block transaction. | 54 |
| `no_confirmed_conflict_confirmInPlace` | The same after confirming the row of the block transaction in place. | 69 |
| `recordMined_ok` | If confirmed rows are on the chain, the block write of a valid transaction succeeds with `recordMined`'s result. | 87 |
| `Inv0.recordMined_ok` | The same under `Inv0`. | 110 |

### `Formal/Wallet/Exact.lean` (41)

| Theorem | Meaning | Line |
|---|---|---|
| `xinv0_empty` | The empty system satisfies `XInv0`. | 111 |
| `XInv.conf` | Under `XInv` a confirmed row's transaction is on the chain. | 117 |
| `paysOwned_of_owned` | A transaction with an owned outpoint pays an owned script. | 123 |
| `XInv.exact` | Under `XInv` the store's confirmed coins are the chain's. | 131 |
| `eq_of_rowIds` | Rows with pairwise distinct ids are equal when their ids are. | 158 |
| `Row.ext'` | Rows with equal transaction, status and block are equal. | 171 |
| `descendantsF_unmined` | The conflict pass's descendant walk adds only ids of unmined rows. | 176 |
| `unminedDescF_unmined` | The delete's descendant walk adds only ids of unmined rows. | 196 |
| `not_mem_walk` | A confirmed row's id is not reached by a walk from unmined rows. | 216 |
| `XInv.stable` | A write that keeps exactly the confirmed rows preserves `XInv`. | 229 |
| `XInv.mapRows` | A row map that fixes confirmed rows and keeps transactions and blocks preserves `XInv`. | 242 |
| `XInv.handleConflicts` | The conflict pass preserves `XInv`. | 258 |
| `XInv.invalidate` | The #1631 invalidation preserves `XInv`. | 279 |
| `XInv.rebroadcast` | A rebroadcast verdict, fresh or stale, preserves `XInv`. | 302 |
| `XInv.remove` | The hard delete preserves `XInv`. | 310 |
| `XInv.recordUnmined` | The mempool insert preserves `XInv`. | 337 |
| `getElem?_append_some` | An index of a list keeps its element after an append. | 362 |
| `sum_take_le` | A prefix of a list of naturals sums to at most the whole. | 366 |
| `start_mono` | Block start indices are monotone in the height. | 371 |
| `PrefixClosed.append` | Appending a transaction whose inputs are on the chain keeps it prefix-closed. | 377 |
| `rel_old` | A chain-relevant transaction of the old chain was relevant before the new block transaction. | 402 |
| `rel_delivered` | A chain-relevant block transaction is delivered by any delivery covering the credits. | 417 |
| `XInv.confirmStep` | The shape of every block write before its conflict pass preserves `XInv`. | 440 |
| `XInv.blockTx` | One block transaction preserves `XInv` at the open height. | 476 |
| `WInv.congr` | `WInv` depends only on the chain and `seen`. | 550 |
| `blockTxStepD_blocks` | A block transaction step keeps the block sizes. | 570 |
| `blockTxStepD_len` | A block transaction step never shortens the chain. | 574 |
| `XInv.blockFold` | A block's transactions preserve `XInv`, the block sizes, and grow the chain. | 581 |
| `XInv.closeBlock` | Closing a block restores `XInv0`. | 600 |
| `ite_t` | Rewrite an `if` whose condition holds. | 637 |
| `ite_f` | Rewrite an `if` whose condition fails. | 640 |
| `idx_unique` | In a list with distinct ids, an element has one index. | 643 |
| `XInv0.disconnect` | A disconnect of the tip block preserves `XInv0`. | 653 |
| `XInv0.world_congr` | `XInv0` survives a world change that keeps the chain and the block sizes. | 813 |
| `XInv0.store` | `XInv` of a new store between events is `XInv0`. | 825 |
| `XInv0.mempool` | A mempool event under any delivery preserves `XInv0`. | 828 |
| `XInv0.step` | Every event except `missedDisconnect` preserves `XInv0`. | 843 |
| `XInv0.run` | Every trace of such events preserves `XInv0`. | 873 |
| `confirmed_exact` | From the empty system, the store's confirmed coins are the chain's after any trace, under any mempool delivery and a block delivery covering the credits. | 894 |
| `XInv.blockErr_none` | Under `XInv` every delivered valid block transaction records without error. | 903 |
| `blockErr_none` | After any such trace the next block records without error. | 923 |

### `Formal/Wallet/Lifecycle.lean` (3)

| Theorem | Meaning | Line |
|---|---|---|
| `no_self_double_spend` | A transaction selected from the store's coins spends nothing a counting row claims. | 44 |
| `rbf_bounds` | The conflict pass changes the status only of unmined direct conflicters and their unmined descendants, and keeps transactions and blocks. | 60 |
| `mem_roots_iff` | The conflict pass's roots are the unmined live-status rows that conflict the confirmed transaction. | 89 |

### `Formal/Wallet/Interleave.lean` (5)

| Theorem | Meaning | Line |
|---|---|---|
| `step_dead` | A dead transaction stays dead across a mempool, block or drop event. | 40 |
| `run_dead` | A dead transaction stays dead across a trace of such events. | 85 |
| `stale_verdict_inv` | A verdict read while the row was dead preserves `Inv` when applied after any trace of such events. | 104 |
| `stale_verdict_inv_of_fresh` | The same, for a verdict that was correct when read. | 131 |
| `record_known_noop` | Recording a known transaction leaves the store unchanged. | 146 |

### `Formal/Wallet/Derive.lean` (14)

| Theorem | Meaning | Line |
|---|---|---|
| `blockTxV_master_fold` | Master's block fold under the harness is `blockTxStepD`'s. | 122 |
| `stepV_master` | One master step under the harness is `stepD`. | 129 |
| `runV_master` | A master run under the harness is `Sys.run`. | 135 |
| `AllLive.push` | Appending a Published row keeps every status live. | 154 |
| `AllLive.recordUnmined` | The unconfirmed write keeps every status live. | 161 |
| `AllLive.recordMinedA` | Variant A's block write keeps every status live. | 170 |
| `AllLive.disconnect` | A disconnect keeps every status live. | 186 |
| `AllLive.remove` | The delete keeps every status live. | 195 |
| `AllLive.blockFold` | A block under Variant A keeps every status live. | 206 |
| `AllLive.stepV` | Every event but a verdict keeps every status live under Variant A. | 222 |
| `derive_dead` | Under Variant A, `Inv0.dead` holds after any trace without a verdict. | 267 |
| `revive_fails_child` | Variant B revives a payment but not its Failed child: a phantom. | 302 |
| `verdict_death_stays_stale` | A verdict's Failed status survives a disconnect under every variant. | 315 |
| `derive_keeps_dead_rows_unmined` | Variant A keeps 19 dead rows unmined where master keeps none; both variants are exact after the disconnect. | 329 |

### `Formal/Wallet/Import.lean` (19)

| Theorem | Meaning | Line |
|---|---|---|
| `checkRec_mapTx` | A record that passes the checks maps through `Migration.mapTx` with its txid, block and status. | 133 |
| `importStore_rows` | A successful import is the row copy. | 170 |
| `rowIds_of_nodup` | Distinct record txids give distinct row ids. | 202 |
| `rowStatus_live` | None, Pending and Published entries map to live statuses. | 207 |
| `KInv0.allLive` | The import of `KInv0` records has only live statuses. | 212 |
| `import_inv0` | `KInv0` records import to a store satisfying `Inv0`. | 220 |
| `import_inv` | With no unmined record in a chain conflict, the import satisfies `Inv`. | 260 |
| `doubleSpendOf_none` | Under `KInv0` no two confirmed records conflict. | 272 |
| `import_ok` | Under `KInv0` the importer succeeds on well-formed records. | 286 |
| `import_xinv0` | `KX` records import to a store satisfying `XInv0`. | 312 |
| `import_confirmed_exact` | Confirmed coins equal the chain's after the import and every later covered trace. | 332 |
| `import_confirmedCoins` | The import keeps kvdb's confirmed coins. | 348 |
| `utxos_eq_utxosKvdb` | With live statuses and every row eligible, SQL's coins are kvdb's. | 359 |
| `import_utxos` | The import lists kvdb's coins and balance when every row is eligible. | 378 |
| `import_safe` | Under `import_inv`'s hypotheses and `Closed`, every SQL coin is a spec coin. | 391 |
| `import_keeps_1620` | The #1620 kvdb state imports with the dead `2:0` listed. | 431 |
| `import_hides_dead_loser` | SQL hides a dead loser's coin that kvdb lists. | 454 |
| `import_keeps_orphan_child` | K1: an orphaned child's dead coin is listed by both stores. | 479 |
| `import_rejects_double_spend` | The importer refuses K2 and malformed records. | 492 |

### `Formal/Wallet/Scenarios.lean` (35)

| Theorem | Meaning | Line |
|---|---|---|
| `Scenarios.replaced_payment_confirms_master_phantom` | #1620 on master: after the replacement confirms, the store lists `2:0` and the spec lists nothing. | 81 |
| `Scenarios.replaced_payment_confirms_input_watch_exact` | The same trace under the four input-watching rules agrees with the spec. | 89 |
| `Scenarios.replacement_in_mempool_master_overselects` | Before the replacement confirms, master has no phantom but oversells the contested `2:0`; depth 1 agrees. | 99 |
| `Scenarios.replacement_first_every_rule_overselects` | When the replacement arrives first, every rule oversells `2:0` and none lists a phantom. | 120 |
| `Scenarios.rbf_cascade_grows_only_1632` | An 8-hop foreign RBF cascade grows #1632 to 9 rows and 10 watched outpoints; the other rules stay at 1 to 3. | 167 |
| `Scenarios.rbf_cascade_20_hops` | At 20 hops #1632 holds 21 rows and watches 22 outpoints; the owned rules stay at 2 or 3 rows. | 180 |
| `Scenarios.rbf_cascade_all_exact` | The 8-hop cascade agrees with the spec under every input-watching rule. | 191 |
| `Scenarios.rbf_cascade_confirms_1632_keeps_foreign_rows` | After the last hop confirms, #1632 keeps ids 2 and 11 to 16 eligible, owned branches keep 2 and 11; both agree with the spec. | 214 |
| `Scenarios.payer_rbf_chain_grows_all_rules_equally` | A payer that replaces its own payment 20 times grows depth 1, owned branches and #1632 equally (20 rows, 41 outpoints). | 240 |
| `Scenarios.conflicter_dies_by_other_input_depth1_understates` | A conflicter that dies through its other input: #1632 and owned-branch-conflicters exact; depth 1 and owned branches understate. | 277 |
| `Scenarios.conflicter_dies_by_other_input_verdict_heals` | A #1631 verdict on that conflicter makes depth 1 exact. | 291 |
| `Scenarios.two_hop_residue_all_exact` | A two-hop residue that stays live agrees with the spec under every input-watching rule. | 315 |
| `Scenarios.conflicter_parent_dies_all_understate` | A conflicter that dies through a foreign unconfirmed parent: every input-watching rule understates. | 346 |
| `Scenarios.payment_parent_dies_all_overstate` | A payment that dies through a foreign unconfirmed parent: every rule lists a phantom; the #1631 verdict heals depth 1. | 380 |
| `Scenarios.owned_parent_dies_depth1_overstates` | U3: depth 1 overstates when an owned row's recorded non-owned parent dies; the branch rules and #1632 are exact. | 422 |
| `Scenarios.owned_parent_dies_verdict_on_parent_heals` | The verdict on the dead parent `d1` heals depth 1 (the guard skips the child). | 433 |
| `Scenarios.unrecorded_parent_dies_owned_branch_overstates` | Owned branches overstate when an unrecorded parent dies; #1632 is exact by luck; a verdict heals owned branches. | 469 |
| `Scenarios.parent_dropped_verdict_fails_payment_then_confirm_heals` | A verdict after the backend dropped a live parent fails a live payment; its confirmation heals the row. | 505 |
| `Scenarios.parent_dropped_verdict_frees_spent_coin` | A wrong verdict frees a wallet coin the live joint transaction spends: a phantom under owned branches and #1632. | 541 |
| `Scenarios.parent_dropped_child_stays_failed_after_heal` | After a wrong verdict, the parent's confirmation does not revive a Failed wallet child; its own confirmation does. | 574 |
| `Scenarios.recorded_parent_guard_keeps_phantom` | The guard skips a dead child of a live recorded unconfirmed parent: a phantom until the parent confirms. | 621 |
| `Scenarios.replacement_disconnected_payment_stays_replaced` | A disconnect leaves a revived payment Replaced: its coin is hidden, its child refused; confirmation heals. | 660 |
| `Scenarios.replacement_disconnected_revived_spend_phantom` | A disconnect revives a spend the store marked Replaced: the wallet coin it spends is a phantom until either side confirms. | 697 |
| `Scenarios.late_notice_own_spend_both_refuse` | A late notice for the wallet's own bumped spend is refused by both SQL and kvdb. | 754 |
| `Scenarios.late_notice_bumped_payment_kvdb_phantom` | A late notice for a bumped incoming payment: SQL refuses it, kvdb lists the dead `2:0`; a verdict clears kvdb. | 780 |
| `Scenarios.late_notice_unseen_killer_both_phantom` | A late notice whose killer was never delivered: SQL and kvdb both list the dead `160:0`; a verdict clears SQL. | 810 |
| `Scenarios.double_spend_block_tx_rejected` | A block transaction that double-spends a confirmed coin is rejected at ingest. | 833 |
| `Scenarios.authored_change_not_coin_fails` | An authored, unsent transaction's change is listed; a malformed refusal or an accepted send restores agreement. | 930 |
| `Scenarios.claim_release_sound_fails_on_user_remove` | The user's delete of an accepted transaction lists the coin it spends, a phantom. | 957 |
| `Scenarios.own_bump_replaces_only_its_branch` | The wallet's confirmed fee bump replaces its original and fails the original's child, and leaves an unrelated spend Published. | 983 |
| `Scenarios.eventually_released_fails_unconfirmed_parent` | A retained child of an evicted live parent keeps its claim through every rebroadcast pass. | 1016 |
| `Scenarios.missed_disconnect_stalls_block_path` | After a disconnect the store never applied, the block path fails (`inputConflict`, `alreadyExists`); a disconnect at or below the orphan heals it. | 876 |
| `Scenarios.stale_verdict_after_disconnect_fails_live_payment` | A verdict read before a disconnect and applied after it fails a live payment and hides `220:0`; a fresh verdict leaves it Published. | 1061 |
| `Scenarios.d1_raw_strands_competitor` | D1: a rewind, a verdict, a confirmed spend of the payment's other input and a delete each leave the competitor stray, and its confirmation leaves it listed as unmined. | 1132 |
| `Scenarios.d1_raw_late_notice_strands_competitor` | D1: a late notice records the competitor stray, and its confirmation leaves it listed as unmined. | 1151 |

### `Formal/Wallet/Anchor.lean` (63)

| Theorem | Meaning | Line |
|---|---|---|
| `allAnchored_iff` | `Store.allAnchored` decides `Anchored`. | 47 |
| `Store.mem_prune` | A row survives `prune` iff it is in the store and not stray. | 57 |
| `Store.stray_spec` | A stray row is unmined, eligible, owns nothing and has no anchor. | 61 |
| `Store.stray_of_confirmed` | A confirmed row is never stray. | 69 |
| `Store.stray_of_owns` | A row that creates or spends a credit is never stray. | 76 |
| `Store.stray_of_onOwnedBranch` | A row on an owned branch is never stray. | 81 |
| `Store.ordered_prune` | `prune` keeps the store ordered. | 85 |
| `Store.rowIds_prune` | `prune` keeps row ids distinct. | 88 |
| `Store.find?_filter_ids` | With distinct ids, `find?` on a filtered list finds a kept row and misses a dropped one. | 97 |
| `Store.find_prune` | `find` after `prune` is `find` filtered by not stray. | 117 |
| `Store.confirmedConflict_prune` | `prune` leaves the confirmed-conflict check unchanged. | 123 |
| `Store.outAt_not_owned` | A transaction that pays no owned script has no owned output. | 132 |
| `Store.isCredit_prune` | `prune` leaves every credit check unchanged. | 141 |
| `Store.ownsSomething_prune` | `prune` leaves ownership unchanged. | 159 |
| `Store.bad_prune` | `prune` leaves every ancestor check unchanged: a stray row never made a descendant bad. | 166 |
| `Store.eligible_prune` | `prune` leaves eligibility unchanged. | 196 |
| `Store.head_mem_unminedAncF` | An unmined ancestor walk starts with its row. | 201 |
| `Store.unminedAncF_prune` | An unmined ancestor walk that meets no stray row is the same after `prune`. | 206 |
| `Store.ownedUnmined_prune` | `prune` keeps the owned unmined rows. | 245 |
| `Store.ownedBranches_prune` | `prune` keeps the owned branches. | 258 |
| `Store.onOwnedBranch_prune` | `prune` leaves `onOwnedBranch` unchanged. | 268 |
| `Store.conflictsOwnedBranch_prune` | `prune` leaves `conflictsOwnedBranch` unchanged. | 273 |
| `Store.stray_prune` | `prune` leaves `stray` unchanged on every row. | 279 |
| `Store.isCredit_of_owned` | An owned output of a recorded row is a credit. | 291 |
| `Store.ownedOutPoints_of_stray` | A stray row creates no owned outpoint. | 303 |
| `Store.not_spends_of_stray` | A stray row spends no credit. | 312 |
| `Store.flatMap_filter_congr` | `flatMap` over a filter is unchanged when dropped elements map to nothing. | 322 |
| `Store.claimCounts_prune` | `prune` leaves the claim counts of credits unchanged. | 334 |
| `Store.claimed_prune` | `prune` leaves the claimed check unchanged. | 339 |
| `Store.utxos_prune` | `prune` leaves the wallet coins (`ListUnspent`) unchanged. | 356 |
| `Store.conflictAffected_prune` | `prune` leaves the conflict-affected check unchanged. | 376 |
| `Store.spendable_prune` | `prune` leaves the spendable coins unchanged. | 408 |
| `Store.balance_prune` | `prune` leaves the balance unchanged. | 433 |
| `Store.mem_creditArm_prune` | `prune` leaves the credit arm of the watch set unchanged. | 452 |
| `Store.mem_foreignArm_prune` | `prune` leaves the foreign arm of the owned-branch watch set unchanged. | 470 |
| `Store.mem_branchArm_prune` | `prune` leaves the owned-branch watch set (`LoadWatchSet`, `ListOutputsToWatch`) unchanged. | 485 |
| `anchored_prune` | After `prune`, no row is stray. | 498 |
| `prune_of_anchored` | On an anchored store `prune` deletes nothing. | 507 |
| `eligible_of_unminedAnc` | The unmined ancestors of an eligible unmined row are recorded, unmined and eligible. | 528 |
| `creditArm_of_spender` | A credit spent by an eligible unmined row is in the credit arm. | 555 |
| `watched_of_anchored` | In an anchored store every eligible unmined row with inputs pays an owned script or spends a watched outpoint. | 615 |
| `delivered_of_anchored` | Under `BranchDelivery`, a block that confirms an eligible unmined row of an anchored store delivers it. | 662 |
| `Inv.prune` | `prune` keeps `Inv`. | 676 |
| `XInv.prune` | `prune` keeps `XInv`. | 713 |
| `XInv0.prune` | `prune` keeps `XInv0`. | 718 |
| `stepDA_inv` | The anchored step keeps `Inv` on mempool, block and drop events. | 726 |
| `stepDA_rebroadcast_inv` | The anchored step keeps `Inv` on a sound rebroadcast verdict. | 731 |
| `stepDA_anchored` | After an anchored step from an `Inv` state, the store is anchored. | 740 |
| `runDA_inv_anchored` | Every basic trace of the anchored step keeps `Inv` and leaves the store anchored. | 746 |
| `anchored_empty` | The empty store is anchored. | 761 |
| `runDA_inv` | Every basic trace of the anchored step keeps `Inv`. | 765 |
| `runDA_safe` | `runD_safe` for the anchored step: no phantom coin under `Closed`. | 772 |
| `runDA_watched` | After every basic trace of the anchored step, every eligible unmined row with inputs is watched. | 782 |
| `XInv.ordered` | Under `XInv` over an ordered universe, the store is ordered. | 802 |
| `XInv0.stepA` | The anchored step keeps `XInv0` on every applied event. | 807 |
| `runMBA_xinv_anchored` | Every applied trace of the anchored step keeps `XInv0` and leaves the store anchored. | 813 |
| `confirmedA_exact` | `confirmed_exact` for the anchored step. | 831 |
| `blockErrA_none` | `blockErr_none` for the anchored step. | 850 |
| `runMBA_anchored` | After every applied trace (disconnects, verdicts, deletes and own sends included), the store is anchored. | 871 |
| `runMBA_watched` | After every applied trace, every eligible unmined row with inputs pays an owned script or spends a watched outpoint. | 878 |
| `Scenarios.d1_anchored_no_stale` | D1 under the anchored step: rewind, verdict, replacement and delete each delete the competitor, and its confirmation lists nothing stale. | 909 |
| `Scenarios.d1_anchored_keeps_live_competitor` | While the anchor holds, the anchored run's store equals the raw run's. | 928 |
| `Scenarios.d1_anchored_late_notice` | The late notice under the anchored store changes nothing, and the competitor's confirmation lists nothing stale. | 937 |

### `Formal/Migration/Basic.lean` (5)

| Theorem | Meaning | Line |
|---|---|---|
| `H_eq` | The sealed `H` is 2^31. | 50 |
| `U32_eq` | The sealed `U32` is 2^32. | 51 |
| `Max_eq` | The sealed `MaxAccountNumber` is 2^31 - 2. | 52 |
| `dec32_enc32` | Four-byte big-endian decode inverts encode on the `uint32` range. | 108 |
| `enc32_length` | `enc32` always produces four bytes. | 113 |

### `Formal/Migration/Accounts.lean` (24)

| Theorem | Meaning | Line |
|---|---|---|
| `readNew_writeNew` | NEW kvdb reads back what NEW wrote, for every `uint32` fingerprint and for none. | 139 |
| `readLF_writeLF` | LF kvdb reads back what LF wrote. | 145 |
| `sql_roundtrip` | SQL reads back what SQL wrote. | 151 |
| `cross_new_sql` | Fresh NEW kvdb and SQL writes report the same fingerprint. | 165 |
| `cross_lf_sql` | Fresh LF kvdb and SQL writes report the same fingerprint. | 169 |
| `upgrade_new_iff` | S1: an OLD row reads correctly on NEW iff its fingerprint is non-zero. | 181 |
| `s1_counterexample` | S1: lnd's zero fingerprint reads as absent on NEW. | 191 |
| `upgrade_lf` | ADR 0021 (LF) reads every OLD row as OLD meant. | 194 |
| `lf_reads_new_nil_as_zero` | LF reads a nil written by NEW as `&0` (the documented cost). | 198 |
| `lf_reads_new_some` | LF keeps a fingerprint NEW wrote. | 201 |
| `upgrade_old_new_lf` | OLD, then NEW, then LF reads as OLD meant. | 208 |
| `lf_bucket_shape` | LF writes only four-byte values into the shared bucket. | 220 |
| `downgrade_lf_to_new` | NEW reads exactly what LF wrote (downgrade). | 227 |
| `downgrade_lf_to_old` | OLD reads the caller's fingerprint or 0 from an LF row. | 236 |
| `downgrade_empty_marker_breaks` | The rejected empty-marker design makes NEW fail on the account. | 240 |
| `empty_marker_value_is_not_four_bytes` | The empty marker is a zero-length bucket value. | 245 |
| `kv_num_roundtrip_declared` | A declared kvdb account number reads back as declared. | 295 |
| `store_numberless_diverges` | A numberless depth-3 import reads numbered on kvdb and NULL on SQL (Store level only). | 302 |
| `wallet_number_agree` | Through `importAccountParams`, kvdb and SQL report the same number for every import kvdb admits. | 339 |
| `admission_diverges` | A declared-scope import of account 2^31 - 1 fails on kvdb and succeeds on SQL. | 360 |
| `l1_psbt_path_preserved` | L1: the PSBT path element is unchanged between OLD and NEW. | 397 |
| `l1_family_differs` | L1: lnd's key family differs for every account, OLD's at or above 2^31. | 404 |
| `l1_bip86_default_is_multisig_family` | L1: on NEW, account 0 maps to key family 0. | 409 |
| `d1_child_vs_account` | D1: a kvdb child of a default account reports fingerprint 0 while the account reports the root. | 440 |

### `Formal/Migration/MigrateDriver.lean` (12)

| Theorem | Meaning | Line |
|---|---|---|
| `a6_counterexample` | A6: one failed version read on SQLite leaves `(1, dirty)` and the next start fails with `ErrDirty`. | 133 |
| `pending_nil_eq` | From `NilVersion` every migration `1..L` is pending. | 138 |
| `pending_nil` | From `NilVersion` with at least one migration, migration 1 is pending first. | 145 |
| `a6_general` | A6 for every database with at least one migration applied and any source length. | 153 |
| `pg_no_write_on_error` | PostgreSQL writes nothing on a failed version read. | 161 |
| `fixed_no_write_on_error` | The fixed SQLite driver writes nothing on a failed version read. | 165 |
| `safe_postgres` | PostgreSQL satisfies `SafeOnReadError`. | 174 |
| `safe_fixed` | The fixed SQLite driver satisfies `SafeOnReadError`. | 175 |
| `unsafe_sqlite` | The current SQLite driver does not satisfy `SafeOnReadError`. | 176 |
| `up_normal_clean` | With normal reads every clean version 0 to 9 migrates to clean 9 on every driver. | 190 |
| `up_fresh` | With normal reads a fresh database migrates to clean 9 on every driver. | 197 |
| `kvdbGate_same` | The kvdb version gate passes in both directions between OLD and NEW. | 221 |

### `Formal/Migration/Mapping.lean` (19)

| Theorem | Meaning | Line |
|---|---|---|
| `mapAccount_facts` | A successful account mapping preserves every reported account fact. | 105 |
| `mapAccount_total` | The account mapping fails only where the kvdb read fails. | 125 |
| `mapAccount_drops` | The mapping drops an imported account's slot and a shadowed native fingerprint. | 132 |
| `s1_migration` | An importer on NEW's rule writes NULL for lnd's zero; on LF's rule it writes 0. | 141 |
| `mapTxStatus_preserves` | The status a kvdb reader reports is the mapped code (by `rfl`). | 167 |
| `length_le_bytes` | A label of valid UTF-8 widths has at most as many characters as bytes. | 200 |
| `kv_label_fits_sql` | Every label kvdb accepts fits the SQL constraint. | 211 |
| `labelBytes_replicate` | A label of `n` characters of width `w` has `n * w` bytes. | 218 |
| `sql_label_not_kv` | 500 two-byte characters pass SQL and fail kvdb. | 228 |
| `mapTx_history` | A successful transaction mapping keeps txid, block, status and label. | 241 |
| `downgrade_status_published` | OLD reads a missing status entry as published, as NEW does. | 259 |
| `downgrade_status_pending_differs` | A `Pending` entry reads as pending on NEW and as published on OLD. | 262 |
| `mapCredits_utxos` | Mapping credits keeps the UTXO set. | 296 |
| `mapCredits_balance` | Mapping credits keeps the balance. | 299 |
| `mapLeases_observable` | Dropping leases on non-UTXO outpoints leaves the listed leases unchanged. | 322 |
| `importAll_apply` | A table after `importAll` maps a key to the first record with that key, or to the old value. | 357 |
| `import_idempotent` | Importing twice equals importing once. | 372 |
| `resume_rerun` | A crash after any prefix followed by a full rerun equals an uninterrupted import. | 380 |
| `resume_from_cursor` | With unique keys, resuming from a cursor equals an uninterrupted import. | 396 |

### `Formal/Basic.lean` (8)

| Theorem | Meaning | Line |
|---|---|---|
| `varIntSize_mono` | `varIntSize` is monotone. | 43 |
| `varIntSize_pos` | `varIntSize` is at least 1. | 49 |
| `varIntSize_le_nine` | `varIntSize` is at most 9. | 53 |
| `varIntSize_small` | `varIntSize` is 1 below 0xfd. | 57 |
| `varIntSize_le_three` | `varIntSize` is at most 3 up to 0xffff. | 60 |
| `txOutSize_mono` | `txOutSize` is monotone in the script length. | 74 |
| `consts` | The `txsizes` constants evaluate to the byte counts in the Go comments. | 111 |
| `sum_le_length_mul` | A list bounded elementwise by `m` sums to at most `length * m`. | 124 |

### `Formal/Estimator.lean` (1)

| Theorem | Meaning | Line |
|---|---|---|
| `estimateNew_lt_int64` | NEW's estimate stays below 2^63 for realistic inputs, so the `Nat` model matches Go's `int`. | 124 |

### `Formal/UpperBound.lean` (7)

| Theorem | Meaning | Line |
|---|---|---|
| `change_facts` | `ChangeFits` gives the output count, change size and `cs > 0` facts the bounds use. | 40 |
| `upper_bound_new` | NEW's vsize estimate is at least the signed vsize, for consensus-maximum signatures. | 69 |
| `upper_bound_new_slack` | With low-S signatures NEW over-counts by at least one vbyte per P2PKH input. | 92 |
| `upper_bound_old` | OLD's estimate is an upper bound only with low-S signatures and no output-count compact-int widening. | 121 |
| `new_old_difference` | The exact algebraic difference between OLD's and NEW's estimates. | 163 |
| `f7_new_within_one_of_old` | F7: with witness inputs only and no boundary crossing, NEW is OLD or OLD minus 1. | 183 |
| `new_le_old_plus` | With P2PKH inputs NEW can exceed OLD by at most `ceil(nP2PKH/4) + 8`. | 203 |

### `Formal/Lnd.lean` (2)

| Theorem | Meaning | Line |
|---|---|---|
| `estimateNew_eq_lnd` | NEW's estimate equals lnd's `TxWeightEstimator.VSize()` with explicit-sighash taproot inputs. | 44 |
| `lnd_default_sighash_le_new` | With default-sighash taproot inputs lnd's estimate is at most NEW's. | 58 |

### `Formal/Fee.lean` (7)

| Theorem | Meaning | Line |
|---|---|---|
| `tdiv_nonpos_of_neg` | Truncating division of a negative by a positive is non-positive. | 79 |
| `overflow_check_exact` | The overflow test at `amounts.go:178` passes iff the true product fits in int64. | 88 |
| `checkedFee_spec` | On the no-overflow domain NEW's fee is the truncated product, floored at the rate, or out of range. | 116 |
| `fee_new_eq_old` | NEW's and OLD's fees agree wherever NEW succeeds. | 138 |
| `fee_domain_no_overflow` | For every admitted rate and size up to 2^40 the fee computation never errors. | 164 |
| `val_exact` | `NewSatPerKVByte(x).Val() = x` when `x * 1000` fits in int64. | 199 |
| `fee_covers_actual` | For lnd's sat/kw rate, NEW's fee on its estimate covers the real weight at floor rounding. | 229 |

### `Formal/Dust.lean` (3)

| Theorem | Meaning | Line |
|---|---|---|
| `dust_new_eq_old` | NEW's change dust rule equals btcd's `IsDust` for every input. | 85 |
| `dust_no_wrap` | `amount * 1000` does not wrap for any valid amount. | 90 |
| `dust_limits` | The dust limits 546, 540, 294, 330, 330 hold on both sides of each boundary. | 123 |

### `Formal/Counterexamples.lean` (6)

| Theorem | Meaning | Line |
|---|---|---|
| `ce1_old_underestimates` | CE1: OLD underestimates by 1 to 2 vB when change is the 253rd output. | 31 |
| `ce1_old_fee_below_rate` | CE1: OLD's fee then pays below the requested rate. | 38 |
| `ce2_old_needs_low_s` | CE2: with high-S signatures OLD underestimates by 1 vB. | 52 |
| `fee_rational_shortfall` | CE3: the fee misses the exact rational bound by under 1 sat. | 70 |
| `val_wraps` | CE4: an absurd rate wraps in int64 to 1 or 448 sat/kvB. | 92 |
| `ce5_change_size_zero` | CE5: a kept change output larger than declared breaks the bound. | 107 |
