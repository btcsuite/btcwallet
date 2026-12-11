import Lean.Data.Json
import Formal.Wallet.Vectors
/-! The wallet-lane oracle for a Go property test.

It reads one trace from stdin, `{"rule": R, "events": [E]}`, where `R` is a
watch-rule name and each `E` is a vector event object (see
`Formal/Wallet/Vectors.lean`). It writes the trace in the vector format to
stdout, with `name` set to `"oracle"`. Script `1` is the only owned script,
as in the vectors.

It exits with status 1 and a message on stderr when the input is not JSON
of that shape, and with status 2 when an event is outside the model's
alphabet in the state it reaches: the model would ignore such an event, so
the oracle refuses it rather than skip it. Build it with
`lake build wallet-oracle` and run `.lake/build/bin/wallet-oracle`. -/
open Lean (Json)
open Formal.Wallet Formal.Wallet.Vectors Formal.Wallet.Scenarios

/-! ## Parsing -/

/-- Reads field `k` of `j` with reader `f`, naming the field on failure. -/
def field (j : Json) (k : String) (f : Json → Except String α) : Except String α :=
  match j.getObjVal? k with
  | .ok v => match f v with
    | .ok a => .ok a
    | .error e => .error s!"field {k}: {e}"
  | .error _ => .error s!"missing field {k}"

def pNat (j : Json) : Except String Nat := j.getNat?

def pList (f : Json → Except String α) (j : Json) : Except String (List α) := do
  let a ← j.getArr?
  a.toList.mapM f

def pOutPoint (j : Json) : Except String OutPoint :=
  return ⟨← field j "txid" pNat, ← field j "idx" pNat⟩

def pOut (j : Json) : Except String TxOut :=
  return ⟨← field j "script" pNat, ← field j "value" pNat⟩

def pTx (j : Json) : Except String Tx :=
  return ⟨← field j "id" pNat, ← field j "ins" (pList pOutPoint),
    ← field j "outs" (pList pOut)⟩

def pEvent (j : Json) : Except String Event := do
  match ← field j "kind" Json.getStr? with
  | "mempool" => return .mempool (← field j "tx" pTx)
  | "block" => return .block (← field j "txs" (pList pTx))
  | "disconnect" => return .disconnect
  | "drop" => return .drop (← field j "id" pNat)
  | "rebroadcast" => return .rebroadcast (← field j "id" pNat)
  | "author" => return .author (← field j "tx" pTx)
  | "sendOk" => return .sendOk (← field j "tx" pTx)
  | "sendFail" =>
    let t ← field j "tx" pTx
    match ← field j "why" Json.getStr? with
    | "invalid" => return .sendFail t .invalid
    | "retained" => return .sendFail t .retained
    | w => throw s!"field why: unknown value {w}"
  | "remove" => return .remove (← field j "id" pNat)
  | "applyVerdict" => return .applyVerdict (← field j "id" pNat) (← field j "missing" Json.getBool?)
  | "missedDisconnect" => return .missedDisconnect
  | k => throw s!"unknown event kind {k}"

def pRule (j : Json) : Except String WatchRule := do
  match ← j.getStr? with
  | "creditsOnly" => return .creditsOnly
  | "allUnmined" => return .allUnmined
  | "ownedOnly" => return .ownedOnly
  | "ownedBranch" => return .ownedBranch
  | "ownedBranchConflicts" => return .ownedBranchConflicts
  | r => throw s!"unknown rule {r}"

/-! ## The model's alphabet

`Sys.stepDA` (the anchored step) ignores a transaction the world would
not accept. The oracle
names the reason instead. -/

def showOp (op : OutPoint) : String := s!"{op.txid}:{op.idx}"

/-- Why the backend would refuse `t` to its mempool, if it would. -/
def mempoolWhy (w : World) (t : Tx) : Option String :=
  if t.ins.isEmpty then some "has no inputs"
  else if !w.fresh t.id then some "reuses a known id"
  else if !w.refsOk t then some "has an input that is not an existing output of a smaller id"
  else if !w.live t then some "cannot confirm (an input is spent on chain or a parent is dead)"
  else none

/-- Why `c` cannot extend the chain, if it cannot. -/
def blockWhy (w : World) (c : Tx) : Option String :=
  if w.confirmed c.id then some "is already confirmed"
  else if !(w.seen.all fun x => x.id != c.id || x == c) then
    some "differs from the seen transaction with its id"
  else if !w.refsOk c then some "has an input that is not an existing output of a smaller id"
  else match c.ins.find? fun op => !(w.confirmed op.txid && !w.chain.any (·.spends op)) with
    | some op => some s!"spends {showOp op}, which is not a confirmed unspent output"
    | none => none

/-- The id names a different transaction in the world or the store. -/
def clash (x : Sys) (t : Tx) : Bool :=
  (x.world.all.any fun y => y.id == t.id && y != t) ||
    x.store.rows.any fun r => r.tx.id == t.id && r.tx != t

/-- Why an authored transaction is malformed, if it is. -/
def authoredWhy (x : Sys) (t : Tx) : Option String :=
  if t.ins.isEmpty then some "has no inputs"
  else if clash x t then some "reuses the id of a different transaction"
  else if !x.world.refsOk t then some "has an input that is not an existing output of a smaller id"
  else none

def known (x : Sys) (id : TxId) : Bool :=
  x.world.all.any (·.id == id) || x.store.rows.any (·.tx.id == id)

/-- Why event `ev` is outside the alphabet in `x`, if it is. -/
def eventWhy (x : Sys) : Event → Option String
  | .mempool t | .sendOk t => (mempoolWhy x.world t).map (s!"tx {t.id} " ++ ·)
  | .block txs =>
    let rec go (y : Sys) : List Tx → Option String
      | [] => none
      | c :: cs => match blockWhy y.world c with
        | some e => some s!"block tx {c.id} {e}"
        | none => go (y.blockTxStepD (fun _ _ => false) 0 c) cs
    go x txs
  | .disconnect | .missedDisconnect =>
    if x.world.blocks.isEmpty then some "no block to disconnect" else none
  | .drop id =>
    if x.world.pool.any (·.id == id) then none else some s!"tx {id} is not in the pool"
  | .rebroadcast id | .remove id | .applyVerdict id _ =>
    if known x id then none else some s!"tx {id} is unknown"
  | .author t | .sendFail t _ => (authoredWhy x t).map (s!"tx {t.id} " ++ ·)

/-! ## Running -/

def runChecked (rule : WatchRule) (evs : List Event) : Except String String := do
  let mut x := Sys.empty
  let mut i := 0
  for ev in evs do
    if let some e := eventWhy x ev then throw s!"event {i}: {e}"
    x := x.stepDA owned (ruleDelivery rule owned) ev
    i := i + 1
  return jTrace "oracle" rule evs

def parseInput (s : String) : Except String (WatchRule × List Event) := do
  let j ← Json.parse s
  return (← field j "rule" pRule, ← field j "events" (pList pEvent))

def main : IO UInt32 := do
  let input ← (← IO.getStdin).readToEnd
  match parseInput input with
  | .error e =>
    IO.eprintln s!"wallet-oracle: malformed input: {e}"
    return 1
  | .ok (rule, evs) =>
    match runChecked rule evs with
    | .error e =>
      IO.eprintln s!"wallet-oracle: invalid event: {e}"
      return 2
    | .ok out =>
      IO.println out
      return 0
