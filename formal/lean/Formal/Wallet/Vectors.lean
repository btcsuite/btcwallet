import Formal.Wallet.Scenarios
/-!
# 17. Conformance vectors

The theorems are about Lean functions; they say something about the Go
stores only if those functions compute what the Go code computes. This file
runs the model on every trace of `Scenarios` and prints, step by step, what
the model's store and spec hold, as JSON. `scripts/EmitWalletVectors.lean`
prints `vectorsJson`. A Go conformance test replays each vector against
the kvdb and SQL stores and compares (`wallet/lean_wallet_conformance_test.go`,
commit `ca2c754df` on branch `lean-wallet-conformance`, not yet merged).
SQLite and PostgreSQL match this model on every step; kvdb differs where it
hard-deletes Replaced and Failed rows. Nothing here is hand-written expected
output: every expected value is computed by the same functions the
theorems are about.

The vectors run the anchored step (`Sys.stepDA`, `Run`), which deletes the
foreign rows whose anchor ended after every event, as the stores on branch
`foreign-anchor` do in the same write. The coin views are the raw step's
(`Anchor.utxos_prune`); the rows differ where a rewind, a verdict, a
replacement or a delete ends a foreign row's anchor.

## Format

The top level is an object with two arrays.

`traces`: one entry per trace and watch rule.

* `name`, `rule` (`creditsOnly`, `allUnmined`, `ownedBranch`), and
  `owned`, the owned scripts.
* `events`: `{"kind": "mempool", "tx": T}`, `{"kind": "block", "txs":
  [T]}`, `{"kind": "disconnect"}`, `{"kind": "drop", "id": n}`,
  `{"kind": "rebroadcast", "id": n}`, and the wallet's own events
  `{"kind": "author", "tx": T}` (record before send, no delivery),
  `{"kind": "sendOk", "tx": T}` (the backend accepts the send; applied like
  a mempool event), `{"kind": "sendFail", "tx": T, "why": "invalid" |
  "retained"}` (`invalid` deletes the row and its descendants),
  `{"kind": "remove", "id": n}` (`DeleteUnminedTx`),
  `{"kind": "applyVerdict", "id": n, "missing": b}` and
  `{"kind": "missedDisconnect"}` (the world disconnects its tip and the
  store is not told), where a transaction `T` is
  `{"id": n, "ins": [{"txid": n, "idx": n}], "outs": [{"script": n,
  "value": n}]}`.
* `steps`: one entry per event, holding the event index, the watched
  outpoints before the event (`watch`), the ids the model delivered to the
  store (`delivered`, in order), and after the event the rows (`id`,
  `status`, `block`), `utxos`, `spendable`, `balance`, and the spec's
  `specUtxos`, `specSpendable` and `specBalance`.

A Go test can check the watch-set derivation against `watch`, feed exactly
`delivered` to the store (so the store is tested apart from the backend's
filter), and compare rows and views after every step.

`late`: one entry per late-notice trace (`Scenarios`, section 6): the
events, the `delayed` id the delivery withholds, and the views of the SQL
store (`utxos`) and of the kvdb store (`utxosKvdb`) after the late notice,
with the spec's `specUtxos`.

Transaction ids are the model's small numbers; a Go harness maps each to a
real transaction with the same inputs and outputs, and script `1` to a
wallet address.
-/
namespace Formal.Wallet.Vectors
open Formal.Wallet Formal.Wallet.Scenarios

/-! ## JSON helpers -/

def jNat (n : Nat) : String := toString n
def jStr (s : String) : String := "\"" ++ s ++ "\""
def jList (xs : List String) : String := "[" ++ ", ".intercalate xs ++ "]"
def jObj (kvs : List (String × String)) : String :=
  "{" ++ ", ".intercalate (kvs.map fun (k, v) => jStr k ++ ": " ++ v) ++ "}"
def jOpt : Option Nat → String
  | none => "null"
  | some n => toString n

def jOutPoint (op : OutPoint) : String :=
  jObj [("txid", jNat op.txid), ("idx", jNat op.idx)]

def jTx (t : Tx) : String :=
  jObj [("id", jNat t.id), ("ins", jList (t.ins.map jOutPoint)),
    ("outs", jList (t.outs.map fun o =>
      jObj [("script", jNat o.script), ("value", jNat o.value)]))]

def jEvent : Event → String
  | .mempool t => jObj [("kind", jStr "mempool"), ("tx", jTx t)]
  | .block txs => jObj [("kind", jStr "block"), ("txs", jList (txs.map jTx))]
  | .disconnect => jObj [("kind", jStr "disconnect")]
  | .drop id => jObj [("kind", jStr "drop"), ("id", jNat id)]
  | .rebroadcast id => jObj [("kind", jStr "rebroadcast"), ("id", jNat id)]
  | .author t => jObj [("kind", jStr "author"), ("tx", jTx t)]
  | .sendOk t => jObj [("kind", jStr "sendOk"), ("tx", jTx t)]
  | .sendFail t why => jObj [("kind", jStr "sendFail"), ("tx", jTx t),
      ("why", jStr (match why with | .invalid => "invalid" | .retained => "retained"))]
  | .remove id => jObj [("kind", jStr "remove"), ("id", jNat id)]
  | .applyVerdict id m => jObj [("kind", jStr "applyVerdict"), ("id", jNat id),
      ("missing", if m then "true" else "false")]
  | .missedDisconnect => jObj [("kind", jStr "missedDisconnect")]

def jStatus : Status → String
  | .pending => jStr "pending"
  | .published => jStr "published"
  | .replaced => jStr "replaced"
  | .failed => jStr "failed"

def jRow (r : Row) : String :=
  jObj [("id", jNat r.tx.id), ("status", jStatus r.status), ("block", jOpt r.block)]

def jRule : WatchRule → String
  | .creditsOnly => jStr "creditsOnly"
  | .allUnmined => jStr "allUnmined"
  | .ownedOnly => jStr "ownedOnly"
  | .ownedBranch => jStr "ownedBranch"
  | .ownedBranchConflicts => jStr "ownedBranchConflicts"

/-! ## Which transactions a step delivers

The same decisions `Sys.stepD` makes, recorded instead of applied: a valid
mempool transaction the delivery accepts, and each valid block transaction
the delivery accepts against the store the previous one produced. -/

def deliveredBlock (deliver : Delivery) (h : Nat) :
    Sys → List Tx → List Nat
  | _, [] => []
  | x, c :: cs =>
    let mine := if x.world.acceptsBlockTx c && deliver x c then [c.id] else []
    mine ++ deliveredBlock deliver h (x.blockTxStepD deliver h c) cs

def delivered (deliver : Delivery) (x : Sys) : Event → List Nat
  | .mempool t | .sendOk t =>
    if x.world.acceptsMempool t && deliver x t then [t.id] else []
  | .block txs => deliveredBlock deliver x.world.blocks.length x txs
  | _ => []

/-! ## One step, one trace -/

def jStep (rule : WatchRule) (i : Nat) (x : Sys) (ev : Event) : String × Sys :=
  let d := ruleDelivery rule owned
  let y := x.stepDA owned d ev
  (jObj [("event", jNat i),
    ("watch", jList ((x.store.watchSet owned rule).eraseDups.map jOutPoint)),
    ("delivered", jList ((delivered d x ev).map jNat)),
    ("rows", jList (y.store.rows.map jRow)),
    ("utxos", jList ((y.store.utxos owned).map jOutPoint)),
    ("spendable", jList ((y.store.spendable owned).map jOutPoint)),
    ("balance", jNat (y.store.balance owned)),
    ("specUtxos", jList ((y.world.specUtxos owned).map jOutPoint)),
    ("specSpendable", jList ((y.world.specSpendable owned).map jOutPoint)),
    ("specBalance", jNat (y.world.specBalance owned))], y)

def jSteps (rule : WatchRule) : Nat → Sys → List Event → List String
  | _, _, [] => []
  | i, x, ev :: evs =>
    let (s, y) := jStep rule i x ev
    s :: jSteps rule (i + 1) y evs

def jTrace (name : String) (rule : WatchRule) (evs : List Event) : String :=
  jObj [("name", jStr name), ("rule", jRule rule), ("owned", jList (owned.map jNat)),
    ("events", jList (evs.map jEvent)),
    ("steps", jList (jSteps rule 0 Sys.empty evs))]

/-! ## The traces

Every trace of `Scenarios` with its extensions, under master's rule, #1632's
and the owned-branch rule. -/

def traces : List (String × List Event) :=
  [("replacedPayment", replacedPayment),
   ("replacementFirst", [.block [fund 0], .mempool tx2, .mempool tx1]),
   ("rbfCascade8", rbfCascade 8),
   ("rbfCascade8Confirm", rbfCascade 8 ++ [.block [c 8]]),
   ("payerRbfChain5", payerRbfChain 5),
   ("conflicterDies", conflicterDies ++ [.rebroadcast (c 1).id]),
   ("twoHopResidue", twoHopResidue),
   ("conflicterParentDies", conflicterParentDies),
   ("paymentParentDies", paymentParentDies ++ [.rebroadcast tx1'.id]),
   ("ownedParentDies", ownedParentDies ++ [.rebroadcast d1.id]),
   ("unrecordedParentDies", unrecordedParentDies ++ [.rebroadcast t4.id]),
   ("parentDropped", parentDropped ++ [.block [p5, t5]]),
   ("parentDroppedSpend", parentDroppedSpend ++ [.block [p7, t7]]),
   ("parentDroppedChild", parentDroppedChild ++ [.block [p5, t5], .block [t6]]),
   ("recordedParentGuard", recordedParentGuard ++ [.block [q8], .rebroadcast r8.id]),
   ("replacementDisconnected",
     replacementDisconnected ++ [.mempool k1, .block [tx1, k1]]),
   ("revivedSpend", revivedSpend ++ [.block [j2]]),
   ("doubleSpendBlock", [.block [fund 0], .mempool tx1, .block [tx2], .block [tx1]]),
   ("authoredChangeRetained", [.block [wa], .author a1, .sendFail a1 .retained]),
   ("authoredInvalid", [.block [wa], .author a1, .sendFail a1 .invalid]),
   ("userRemoveSent", [.block [wa], .author a1, .sendOk a1, .remove a1.id]),
   ("ownBump", ownBump),
   ("retainedChild", retainedChild ++ [.rebroadcast k2.id, .rebroadcast pp.id]),
   ("missedDisconnect", missedTip ++ [.disconnect, .block [fund 0], .block [tx3]]),
   ("staleVerdict", staleVerdictPre ++ [.disconnect, .applyVerdict tv.id true]),
   ("d1Rewind", d1Rewind ++ [.block [tx2]]),
   ("d1Verdict", d1Verdict ++ [.block [tx2]]),
   ("d1Replace", d1Replace ++ [.block [d1c]]),
   ("d1Remove", d1Remove ++ [.block [tx2]])]

def rules : List WatchRule := [.creditsOnly, .allUnmined, .ownedBranch]

def jLate (name : String) (evs : List Event) (t : Tx) : String :=
  let x := runD (delayed .ownedBranch t.id) evs
  jObj [("name", jStr name), ("owned", jList (owned.map jNat)),
    ("events", jList (evs.map jEvent)), ("delayed", jNat t.id),
    ("utxos", jList ((((lateNotice x t).store.prune owned).utxos owned).map jOutPoint)),
    ("utxosKvdb", jList (((lateNoticeKvdb x t).store.utxosKvdb owned).map jOutPoint)),
    ("specUtxos", jList ((x.world.specUtxos owned).map jOutPoint))]

def tracesJson : String :=
  jList (traces.flatMap fun (n, evs) => rules.map fun r => jTrace n r evs)

def lateJson : String :=
  jList [jLate "ownSpendBumped" ownSpendBumped s1,
    jLate "paymentBumped" paymentBumped tx1,
    jLate "unseenKiller" unseenKiller tl]

/-- The traces and late notices. `Import.walletVectorsJson` adds the
import cases. -/
def vectorsJson : String :=
  jObj [("traces", tracesJson), ("late", lateJson)]

end Formal.Wallet.Vectors
