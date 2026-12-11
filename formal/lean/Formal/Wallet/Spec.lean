import Formal.Wallet.Basic
/-!
# 2. The world and the ideal wallet view (the spec)

`Basic` gave transactions; this file gives the world they live in and the
view of it an ideal wallet would hold. `Store` (next) models what the
wallet actually holds, and everything after compares the two. The spec has
no Go counterpart: it is the reference the store's SQL is judged against,
following the definitions of ADR 0018
(`docs/developer/adr/0018-unconfirmed-transaction-candidates.md`).

The spec is a pure function of the world: the canonical chain (flattened, in
block order) and the set of unconfirmed transactions the network has shown
the backend (`seen`, the mempool history, which may hold mutually
conflicting transactions, because a replaced transaction is still a fact the
backend saw). It does not depend on what the wallet recorded.

* A transaction is *live* when it is confirmed, or when no confirmed
  transaction spends one of its inputs and every input's funding transaction
  is known (confirmed or seen) and itself live. A transaction that is not live
  can never confirm on an extension of this chain.
* Unconfirmed competition does not kill anything (ADR 0018): two live
  unconfirmed transactions may conflict.
* A wallet coin (`specUtxos`) is an owned output of a live transaction that no
  confirmed transaction and no live unconfirmed transaction spends.
* A coin is *contested* when its creator is unconfirmed and the creator or one
  of its unconfirmed ancestors shares an input with another live unconfirmed
  transaction. `specSpendable` (automatic coin selection at minconf 0 and the
  balance) drops contested coins, mirroring `HasConflictingTx` in the stores.

Transaction ids are numbered in topological order: every input refers to a
smaller id. Real txids are hashes; any valid history can be renumbered this
way, because a transaction is only accepted after its parents. The ordering
bounds every ancestry walk by the id, which is the fuel the walks use.

The world also tracks the backend's current mempool (`pool`), which is what a
`testmempoolaccept` verdict is judged against, and the sizes of the connected
blocks, so that a block can be disconnected.
-/
namespace Formal.Wallet

/-! ## The world

The world has four parts. `chain` and `seen` are the facts: what confirmed,
and every unconfirmed transaction the backend ever accepted. `seen` is
append-only, because a transaction that left the mempool is still a
transaction that may confirm; dropping it would make the spec forget a
spend that can still happen. `pool` and `blocks` are the backend's
bookkeeping: the current mempool (used only for rebroadcast verdicts, see
the end of this file) and the block sizes (used only to disconnect). -/

/-- The world the wallet observes. -/
structure World where
  /-- The canonical chain, flattened in block order. -/
  chain : List Tx
  /-- Every transaction the backend ever accepted to its mempool. -/
  seen : List Tx
  /-- The backend's current mempool. -/
  pool : List Tx
  /-- The number of transactions in each connected block, oldest first. -/
  blocks : List Nat
deriving DecidableEq, Repr

namespace World

/-- The empty world. -/
def empty : World := ⟨[], [], [], []⟩

/-! ## Lookups -/

/-- `confirmed w id` holds when a transaction with this id is on the chain. -/
def confirmed (w : World) (id : TxId) : Bool := w.chain.any (·.id == id)

/-- The unconfirmed transactions the backend has seen. -/
def unconf (w : World) : List Tx := w.seen.filter fun t => !w.confirmed t.id

/-- Every transaction known to the world, chain first. -/
def all (w : World) : List Tx := w.chain ++ w.seen

/-- Look up a transaction by id. -/
def find (w : World) (id : TxId) : Option Tx := w.all.find? (·.id == id)

/-- A confirmed transaction other than `t` spends one of `t`'s inputs. -/
def chainConflict (w : World) (t : Tx) : Bool :=
  w.chain.any fun c => c.conflicts t

/-! ## Liveness

A transaction is live when it can still confirm on some extension of the
current chain. It is confirmed, or no chain transaction spends one of its
inputs and every parent is known and live. Two live unconfirmed
transactions may conflict: the network has not decided between them yet,
so neither is dead. Killing the loser of an unconfirmed race early would
make the spec drop a coin that may yet confirm.

The recursion follows parents, whose ids are smaller, so `t.id + 1` is
enough fuel; `Facts.live_unfold` removes the fuel. -/

/-- Liveness with explicit fuel. -/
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

/-! ## The ideal views

A wallet coin is an owned output of a live transaction that nothing live
spends. Spends by dead transactions do not count, which is exactly what
the store gets wrong in #1620: a replaced spend keeps claiming the coin.
The spendable view also drops coins whose unconfirmed creator is in a race
(`contested`), which mirrors `HasConflictingTx` in the stores. The balance
sums the spendable view. Both views walk `txs`, which lists every
transaction once; a transaction seen in the mempool and then confirmed is
in both `chain` and `seen`, and walking both would count its coins twice. -/

/-- The live unconfirmed transactions. -/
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

/-- The value of an outpoint, looked up in the world. -/
def valueOf (w : World) (op : OutPoint) : Nat :=
  match w.find op.txid with
  | some t => (t.outs[op.idx]?.map (·.value)).getD 0
  | none => 0

/-- Spec balance: the sum of the spendable coins. -/
def specBalance (w : World) (owned : List Script) : Nat :=
  ((w.specSpendable owned).map w.valueOf).sum

/-! ## Ingest-time validity

The step function in `Run` applies an event only when the world would
accept it, so every reachable world is a valid Bitcoin history (`WInv` in
`WorldInv`). Without this, a trace could confirm two spends of one coin,
and no store could agree with the spec, so every theorem would need a
validity hypothesis of its own.

* A mempool transaction needs inputs, a fresh id, inputs that refer to
  existing outputs of smaller ids, and must be live. It may conflict a
  pool transaction: that is a replacement, and both stay in `seen`.
* A block transaction must not be confirmed yet, must be the transaction
  `seen` holds under its id (if any), and must spend only confirmed,
  unspent outputs. A block whose transactions spend each other is applied
  transaction by transaction in block order, which is the same thing. -/

/-- No transaction in the world has this id. -/
def fresh (w : World) (id : TxId) : Bool := !w.all.any (·.id == id)

/-- Every input refers to a smaller id and to an existing output. -/
def refsOk (w : World) (t : Tx) : Bool :=
  t.ins.all fun op => op.txid < t.id &&
    match w.find op.txid with
    | some p => op.idx < p.outs.length
    | none => false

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

/-! ## The backend's mempool

`pool` follows the backend's mempool policy closely enough for the
rebroadcast verdict: accepting a transaction evicts its conflicts and their
descendants (`removeRecursive` in Bitcoin Core), confirming one evicts it and
its conflicts, and `drop` stands for an eviction or a restart that loses an
unconfirmed transaction. Only `drop` can remove a live transaction without
a replacement, which is how the orphan scenarios arise. -/

/-- Remove pool transactions matching `bad` and, transitively, their pool
descendants (`removeRecursive`). -/
def evictF : Nat → List Tx → (Tx → Bool) → List Tx
  | 0, pool, bad => pool.filter fun t => !bad t
  | n + 1, pool, bad =>
    let gone := pool.filter bad
    if gone.isEmpty then pool
    else
      evictF n (pool.filter fun t => !bad t) fun t =>
        t.ins.any fun op => gone.any (·.id == op.txid)

/-- Pool after accepting `t`: conflicts and their descendants leave. -/
def poolAccept (w : World) (t : Tx) : List Tx :=
  evictF w.pool.length w.pool (·.conflicts t) ++ [t]

/-- Pool after confirming `c`: `c`, its conflicts and their descendants
leave. -/
def poolConfirm (w : World) (c : Tx) : List Tx :=
  evictF w.pool.length w.pool fun t => t.id == c.id || t.conflicts c

/-- The backend drops `id` and its descendants (eviction or a restart). -/
def poolDrop (w : World) (id : TxId) : List Tx :=
  evictF w.pool.length w.pool (·.id == id)

/-! ## The backend's `testmempoolaccept` verdict

`chain/bitcoind_client.go:324` (`TestMempoolAccept`) maps the backend's
refusal to `chain.ErrMissingInputs` or `ErrMissingInputsOrSpent` when an
input is neither an unspent confirmed output nor an output of a mempool
transaction. The verdict reads `pool`, not `seen`: the backend does not
know about transactions it dropped. That difference between `pool` and the
live part of `seen` is the whole reason the #1631 verdict can be wrong
(`Rebroadcast`). -/

/-- The backend can see `op` as spendable: an unspent confirmed output, or an
output of a mempool transaction. -/
def available (w : World) (op : OutPoint) : Bool :=
  (w.chain.any fun c => c.id == op.txid && op.idx < c.outs.length) &&
      !w.chain.any (·.spends op) ||
    w.pool.any fun p => p.id == op.txid && op.idx < p.outs.length

/-- `chain.ErrMissingInputs` / `ErrMissingInputsOrSpent`: some input is not
available to the backend. -/
def missingInputs (w : World) (t : Tx) : Bool := t.ins.any fun op => !w.available op

end World
end Formal.Wallet
