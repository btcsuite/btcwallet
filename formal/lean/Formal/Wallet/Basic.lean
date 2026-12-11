/-!
# 1. The Bitcoin layer

This is the first file of the wallet transaction-graph model. The model asks
one question: given everything the network showed the backend, and the
subset of it the backend delivered to the wallet, does the wallet's store
list the coins it should? Reading order:

1. `Basic`: transactions, outpoints and outputs (this file).
2. `Spec`: the world and the ideal wallet view computed from it.
3. `Store`: the wallet's SQL store and the queries that derive its view.
4. `Run`: events, delivery and the step function that ties world and store.
5. `Scenarios`: concrete traces, checked by evaluation.
6. `Facts`, `WorldInv`, `StoreInv`: unfolding lemmas and the invariants.
7. `MempoolStep`, `Weakens`, `BlockStep`, `BlockInv`: each step preserves
   the invariant.
8. `Safety`: the invariant implies that the store lists no phantom coin.
9. `Rebroadcast`: when the #1631 verdict keeps the invariant.
10. `Balance`: the store's balance equals the spec's when the views agree.
11. `Reorg`: what a disconnect does to the store.
12. `Vectors`: the scenarios emitted as JSON conformance vectors.

The section numbers in each file's title count files, not the groups
above: `Balance`, `Reorg` and `Vectors` are files 15, 16 and 17.

Here a transaction is `wire.MsgTx` (`wire/msgtx.go` in btcd) reduced to what
the wallet's bookkeeping reads: its txid, the outpoints it spends and the
outputs it creates. Signatures, witnesses, sequence numbers and fees do not
appear, because none of the store queries look at them. An output script is
a number and the wallet owns a fixed list of them, which stands for the
address manager's answer to "is this script mine".

Everything is a computable Boolean function, so the scenarios in
`Scenarios.lean` are closed by `decide` and can be emitted as test vectors.
-/
namespace Formal.Wallet

/-! ## Identifiers, outpoints and outputs

Txids are natural numbers. Real txids are hashes with no order, but the
model numbers transactions so that every input refers to a smaller id
(see `Spec`); this turns every ancestor walk into a recursion bounded by
the id. A structure field typed `TxId` would hide the `Nat` from `omega`,
so the fields below use `Nat` directly. -/

/-- A transaction id. It stands for `chainhash.Hash` (the txid). -/
abbrev TxId := Nat

/-- An output script, abstracted to a number. -/
abbrev Script := Nat

/-- `wire.OutPoint`: the txid of the funding transaction and an output index. -/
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

/-! ## Spending, conflicts and ownership

Two transactions conflict when they spend a common outpoint. The definition
excludes a transaction conflicting with itself; without the id check every
transaction would conflict itself and every "has a conflict" query in the
store would be true. Ownership is per output: `ownedOutPoints` lists the
outpoints of `t` paying an owned script, which is what the `utxos` table
holds for a wallet transaction. -/

/-- `spends t op` holds when `t` has an input spending `op`. -/
def Tx.spends (t : Tx) (op : OutPoint) : Bool := t.ins.contains op

/-- Two distinct transactions conflict when they spend a common outpoint. -/
def Tx.conflicts (a b : Tx) : Bool :=
  a.id != b.id && a.ins.any b.spends

/-- The outpoints created by `t` whose script is in `owned`. -/
def Tx.ownedOutPoints (owned : List Script) (t : Tx) : List OutPoint :=
  (List.range t.outs.length).filterMap fun i =>
    match t.outs[i]? with
    | some o => if owned.contains o.script then some ⟨t.id, i⟩ else none
    | none => none

/-- `t` pays an owned script. -/
def Tx.paysOwned (owned : List Script) (t : Tx) : Bool :=
  t.outs.any fun o => owned.contains o.script

/-- The output at `op`, if `t` is its funding transaction. -/
def Tx.outAt (t : Tx) (op : OutPoint) : Option TxOut :=
  if t.id == op.txid then t.outs[op.idx]? else none

/-! ## List comparisons

Views are lists of outpoints in whatever order the defining query produces.
The model compares them as sets, which matches how the Go tests compare
`ListUnspent` output. -/

/-- Set equality on lists, as a decidable Boolean. -/
def setEq {α} [BEq α] (a b : List α) : Bool :=
  a.all b.contains && b.all a.contains

/-- Set inclusion on lists, as a decidable Boolean. -/
def subset {α} [BEq α] (a b : List α) : Bool := a.all b.contains

end Formal.Wallet
