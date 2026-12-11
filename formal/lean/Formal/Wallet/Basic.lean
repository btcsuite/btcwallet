/-!
# Bitcoin layer for the wallet transaction-graph model

Transactions are identified by a natural-number id (standing for the txid),
spend a list of outpoints and create a list of outputs. Scripts are natural
numbers; the wallet owns a fixed list of scripts. Everything here is a plain
computable function so that every scenario can be checked by the kernel with
`decide` and emitted as a test vector.
-/
namespace Formal.Wallet

/-- A transaction id. It stands for `chainhash.Hash` (the txid). -/
abbrev TxId := Nat
-- Fields use `Nat` directly so `omega` sees them.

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

/-- Set equality on lists, as a decidable Boolean. -/
def setEq {α} [BEq α] (a b : List α) : Bool :=
  a.all b.contains && b.all a.contains

/-- Set inclusion on lists, as a decidable Boolean. -/
def subset {α} [BEq α] (a b : List α) : Bool := a.all b.contains

end Formal.Wallet
