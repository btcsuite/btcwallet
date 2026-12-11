import Formal.Wallet.Basic
/-!
# The ideal wallet view (the spec)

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

/-- Spec wallet coins: owned, live, unspent outputs. -/
def specUtxos (w : World) (owned : List Script) : List OutPoint :=
  (w.all.filter w.live).flatMap fun t =>
    (t.ownedOutPoints owned).filter fun op => !w.spent op

/-- Spec spendable coins (minconf 0 selection and the balance). -/
def specSpendable (w : World) (owned : List Script) : List OutPoint :=
  (w.all.filter fun t => w.live t && !w.contested t).flatMap fun t =>
    (t.ownedOutPoints owned).filter fun op => !w.spent op

/-- The value of an outpoint, looked up in the world. -/
def valueOf (w : World) (op : OutPoint) : Nat :=
  match w.find op.txid with
  | some t => (t.outs[op.idx]?.map (·.value)).getD 0
  | none => 0

/-- Spec balance: the sum of the spendable coins. -/
def specBalance (w : World) (owned : List Script) : Nat :=
  ((w.specSpendable owned).map w.valueOf).sum

/-! ## Ingest-time validity -/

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

/-! ## The backend's `testmempoolaccept` verdict -/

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
