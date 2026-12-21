import Formal.Migration.Mapping
import Formal.Migration.MigrateDriver
/-!
# Conformance vectors

The theorems in `Accounts`, `MigrateDriver` and `Mapping` are about Lean
functions. They say something about the Go code only if those functions
compute what the Go code computes. This file closes that gap by running the
model functions on chosen inputs and printing the results as JSON.
`scripts/EmitMigrationVectors.lean` prints `vectorsJson`; the Go tests on
branch `lean-migration-conformance`
(`wallet/testdata/lean_migration_vectors.json`) replay each vector against
the real stores. Nothing here is hand-written expected output.

The vector families: fingerprint layouts from every writer read by every
reader, account numbers by backend and scope, account mappings, status
mappings, and the migrate loop on each driver with each read outcome. The
inputs are boundary values: absent, zero, a typical value and the maximum
`uint32` for fingerprints, and the account indices around `MaxAccountNumber`.
-/
namespace Formal.Migration

/-! ## JSON helpers

A minimal JSON printer, enough for the flat objects below. Core Lean has no
JSON library that avoids extra dependencies, and the vectors need nothing
more. -/

def jNat (n : Nat) : String := toString n
def jOpt : Option Nat → String
  | none => "null"
  | some n => toString n
def jBool (b : Bool) : String := if b then "true" else "false"
def jStr (s : String) : String := "\"" ++ s ++ "\""
def jList (xs : List String) : String := "[" ++ ", ".intercalate xs ++ "]"
def jObj (kvs : List (String × String)) : String :=
  "{" ++ ", ".intercalate (kvs.map fun (k, v) => jStr k ++ ": " ++ v) ++ "}"

def jErr : Err → String
  | .badWidth => jStr "badWidth"
  | .outOfRange => jStr "outOfRange"
  | .invalidParam => jStr "invalidParam"
  | .dirty => jStr "dirty"
  | .dbError => jStr "dbError"
  | .ddlExists => jStr "ddlExists"
  | .reversion => jStr "reversion"

def jResOpt : Res (Option Nat) → String
  | .ok v => jObj [("ok", jOpt v)]
  | .err e => jObj [("err", jErr e)]

def jFp (l : KvFp) : String :=
  jObj [("native", jNat l.native),
        ("fpBucket", match l.fpBucket with
          | none => "null"
          | some bs => jList (bs.map jNat)),
        ("omitted", jBool l.omitted)]

/-! ## Vector families -/

/-- Fingerprints worth testing: absent, zero, a typical value, the maximum. -/
def fpSamples : List (Option Nat) := [none, some 0, some 3235822814, some 4294967295]

/-- One fingerprint vector: a writer, the caller's fingerprint, the layout
the writer produces, and what each reader returns. -/
def fpVector (writer : String) (supplied : Option Nat) (l : KvFp) : String :=
  jObj [("writer", jStr writer), ("supplied", jOpt supplied), ("layout", jFp l),
        ("readNew", jResOpt (readNew l)), ("readLF", jResOpt (readLF l)),
        ("readOld", jNat (readOld l)),
        ("sql", jResOpt (sqlReadFp (sqlWriteFp supplied)))]

def fpVectors : List String :=
  (fpSamples.filterMap id).map (fun v => fpVector "old" (some v) (writeOld v)) ++
  fpSamples.map (fun v => fpVector "new" v (writeNew v)) ++
  fpSamples.map (fun v => fpVector "lf" v (writeLF v)) ++
  fpSamples.map (fun v => fpVector "emptyMarker" v (writeEmptyMarker v))

def jBackend : Backend → String
  | .kvdb => jStr "kvdb"
  | .sqlite => jStr "sqlite"
  | .postgres => jStr "postgres"

/-- Public-import account numbers: backend, declared scope or not, the XPub's
hardened account index, and the number `GetAccount` reports. -/
def numberVectors : List String := Id.run do
  let mut out := []
  for b in [Backend.kvdb, .sqlite, .postgres] do
    for sg in [false, true] do
      for idx in [0, 1, 7, 2147483646, 2147483647] do
        let x : XPub := ⟨3, idx + H⟩
        out := out ++ [jObj [("backend", jBackend b), ("scopeGiven", jBool sg),
          ("accountIndex", jNat idx), ("read", jResOpt (walletReadNum b sg x))]]
  return out

def jAccount (a : KvAccount) : String :=
  jObj [("purpose", jNat a.purpose), ("coin", jNat a.coin), ("slot", jNat a.slot),
        ("name", jStr a.name), ("imported", jBool a.imported), ("fp", jFp a.fp),
        ("declared", jOpt a.declared), ("xpubDepth", jNat a.xpub.depth),
        ("xpubChild", jNat a.xpub.child)]

def jSqlAccount : Res SqlAccount → String
  | .ok r => jObj [("ok", jObj [("purpose", jNat r.purpose), ("coin", jNat r.coin),
      ("name", jStr r.name), ("isDerived", jBool r.isDerived),
      ("accountNumber", jOpt r.accountNumber), ("masterFingerprint", jOpt r.masterFingerprint)])]
  | .err e => jObj [("err", jErr e)]

/-- The root fingerprint the mapping vectors use for derived accounts. -/
def sampleRoot : Nat := 2864434397

def sampleAccounts : List KvAccount :=
  [ ⟨84, 0, 0, "default", false, ⟨0, none, false⟩, none, ⟨3, H⟩⟩,
    ⟨84, 0, 1, "lnd-remote", true, writeOld 0, none, ⟨3, H⟩⟩,
    ⟨86, 0, 1, "lnd-taproot", true, writeOld 0, none, ⟨3, H + 0⟩⟩,
    ⟨84, 0, 2, "new-nil", true, writeNew none, none, ⟨3, H + 2⟩⟩,
    ⟨84, 0, 3, "new-zero", true, writeNew (some 0), some 3, ⟨3, H + 3⟩⟩,
    ⟨84, 0, 4, "lf-nil", true, writeLF none, none, ⟨3, H + 4⟩⟩,
    ⟨84, 0, 5, "lf-some", true, writeLF (some 3235822814), some 9, ⟨3, H + 9⟩⟩,
    ⟨84, 0, 6, "corrupt", true, writeEmptyMarker none, none, ⟨3, H + 6⟩⟩,
    ⟨1017, 0, 7, "shallow", true, writeOld 5, none, ⟨2, 7⟩⟩ ]

def mappingVectors : List String :=
  sampleAccounts.map fun a =>
    jObj [("record", jAccount a), ("root", jNat sampleRoot),
          ("mapNew", jSqlAccount (mapAccount .new sampleRoot a)),
          ("mapLF", jSqlAccount (mapAccount .lf sampleRoot a))]

def jResNat : Res Nat → String
  | .ok v => jObj [("ok", jNat v)]
  | .err e => jObj [("err", jErr e)]

def statusVectors : List String :=
  [none, some 0, some 1, some 2, some 3, some 4, some 5].map fun e =>
    jObj [("entry", jOpt e), ("status", jResNat (mapTxStatus e))]

def jMig (s : MigState) : String :=
  jObj [("row", match s.row with
          | none => "null"
          | some (v, d) => jObj [("version", toString v), ("dirty", jBool d)]),
        ("schema", jNat s.schema)]

def jOptErr : Option Err → String
  | none => "null"
  | some e => jErr e

def jDriver : Driver → String
  | .sqlite => jStr "sqlite"
  | .postgres => jStr "postgres"
  | .sqliteFixed => jStr "sqliteFixed"

def migrateVectors : List String := Id.run do
  let mut out := []
  for d in [Driver.sqlite, .postgres, .sqliteFixed] do
    for o in [ReadOutcome.normal, .fail] do
      for s in [migrated, (⟨none, 0⟩ : MigState), ⟨some (4, false), 4⟩] do
        let (s', e) := up d o latestSQL s
        let next := up d .normal latestSQL s'
        out := out ++ [jObj [("driver", jDriver d),
          ("read", jStr (if o == .normal then "normal" else "fail")),
          ("before", jMig s), ("after", jMig s'), ("err", jOptErr e),
          ("nextStartErr", jOptErr next.2)]]
  return out

def vectorsJson : String :=
  jObj [("fingerprints", jList fpVectors), ("accountNumbers", jList numberVectors),
        ("mapping", jList mappingVectors), ("txStatus", jList statusVectors),
        ("migrate", jList migrateVectors)]

/-! ## Spot checks

The emitted data is computed by the same functions the theorems are about.
These two examples pin that down for the two headline counterexamples: if a
function changed so that the vectors no longer showed S1 or A6, the build
would fail here. -/

example : readNew (writeOld 0) = .ok none := s1_counterexample
example : (up .sqlite .fail latestSQL migrated).1 = ⟨some (1, true), 9⟩ :=
  congrArg Prod.fst a6_counterexample.1

end Formal.Migration
