import Formal.Migration.Accounts
/-!
# A reference kvdb to SQL importer

No importer exists in the tree. The backend is fixed when a Manager is
created (`wallet/manager_config.go:41-59`), kvdb is deprecated pending "kvdb
wallet migration" (`wallet/manager_kvdb.go:22`,
`internal/db/kvdb/driver.go:40`), and no code reads a kvdb wallet into a SQL
store. This file is therefore a specification that such an importer must
refine, written before the importer.

Each mapping function is pure, total on plain records, and named after the
Go candidate listed in the README (`MapAccount`, `MapTxStatus`, `MapTx`,
`MapCredits`, `MapLease`). Three of them already exist as Go functions on
branch `lean-migration-conformance` and pass the vectors from `Vectors`. For
each record kind the file states what the mapping preserves and, where it
loses information, exactly what is lost. The last section shows the import
is idempotent and resumable after a crash, which is what lets an importer
run as a sequence of small transactions.

The mapping reuses the readers from `Accounts`, so an importer built on
NEW's fingerprint rule inherits S1 (`s1_migration`).
-/
namespace Formal.Migration

/-! ## Accounts

The importer maps what the wallet reports for a kvdb account to an SQL row
that reports the same thing. `kvFacts` and `sqlFacts` are the two reports;
`mapAccount_facts` says they match after mapping. -/

/-- The kvdb state of one account, as the Store reads it. `slot` is
waddrmgr's internal account number (the adapter `AccountID`, ADR 0013 "Store
Adapter Identity"). -/
structure KvAccount where
  purpose : Nat
  coin : Nat
  slot : Nat
  name : String
  imported : Bool
  fp : KvFp
  declared : Option Nat
  xpub : XPub
  deriving DecidableEq, Repr

/-- One `accounts` row (`sqlite/migrations/000004_accounts.up.sql:5-70`),
without the row ID, the scope foreign key's ID, indexes, timestamps and
`no_chain_sync` (kvdb always reports false). -/
structure SqlAccount where
  purpose : Nat
  coin : Nat
  name : String
  isDerived : Bool
  accountNumber : Option Nat
  masterFingerprint : Option Nat
  deriving DecidableEq, Repr

/-- The fingerprint rule an importer applies to imported rows. -/
inductive FpRule where
  /-- NEW `resolveImportedMasterFingerprint`. -/
  | new
  /-- LF / ADR 0021. -/
  | lf
  deriving DecidableEq, Repr

def readFp : FpRule → KvFp → Res (Option Nat)
  | .new => readNew
  | .lf => readLF

/-- The public account facts (`wallet.AccountInfo` fields that are not
backend identity). -/
structure AccountFacts where
  purpose : Nat
  coin : Nat
  name : String
  imported : Bool
  number : Option Nat
  fingerprint : Option Nat
  deriving DecidableEq, Repr

/-- What the wallet reports for a kvdb account. Derived accounts take the
wallet's root fingerprint (`canonicalStoreAccountInfo`,
`wallet/account_manager.go:468-482`) and their slot as number
(`kvdb/accountstore_getaccount.go:283-285`). -/
def kvFacts (rule : FpRule) (root : Nat) (a : KvAccount) : Res AccountFacts :=
  if a.imported then
    match readFp rule a.fp with
    | .ok fp => .ok ⟨a.purpose, a.coin, a.name, true, kvReadNum ⟨a.declared, a.xpub⟩, fp⟩
    | .err e => .err e
  else .ok ⟨a.purpose, a.coin, a.name, false, some a.slot, some root⟩

/-- What the wallet reports for an SQL account row (the same override applies
to derived rows). -/
def sqlFacts (root : Nat) (r : SqlAccount) : AccountFacts :=
  ⟨r.purpose, r.coin, r.name, !r.isDerived, r.accountNumber,
    if r.isDerived then some root else r.masterFingerprint⟩

/-- Go candidate `MapAccount`. -/
def mapAccount (rule : FpRule) (root : Nat) (a : KvAccount) : Res SqlAccount :=
  match kvFacts rule root a with
  | .ok f => .ok ⟨f.purpose, f.coin, f.name, !f.imported, f.number, f.fingerprint⟩
  | .err e => .err e

/-- Account observables survive the mapping whenever it succeeds. -/
theorem mapAccount_facts (rule : FpRule) (root : Nat) (a : KvAccount) (r : SqlAccount)
    (h : mapAccount rule root a = .ok r) : kvFacts rule root a = .ok (sqlFacts root r) := by
  unfold mapAccount at h
  split at h
  · rename_i f hf
    cases h
    rw [hf]
    cases f with
    | mk p c n imp num fp =>
      cases imp
      · -- A derived account: kvFacts set fingerprint to the root.
        unfold kvFacts at hf
        split at hf
        · split at hf <;> simp_all
        · simp_all [sqlFacts]
      · simp [sqlFacts]
  · cases h

/-- The mapping fails only where the kvdb read itself fails (a corrupt
side-bucket width), never on a readable account. -/
theorem mapAccount_total (rule : FpRule) (root : Nat) (a : KvAccount) (f : AccountFacts)
    (h : kvFacts rule root a = .ok f) : ∃ r, mapAccount rule root a = .ok r := by
  simp [mapAccount, h]

/-- What is dropped: the waddrmgr slot of an imported account, and, once a
side-bucket entry exists, the native fingerprint. Records that differ only in
those map to the same row. -/
theorem mapAccount_drops (rule : FpRule) (root : Nat) (a : KvAccount) (slot native : Nat)
    (bs : List Nat) (himp : a.imported = true) (hb : a.fp.fpBucket = some bs) :
    mapAccount rule root { a with slot := slot, fp := { a.fp with native := native } } =
    mapAccount rule root a := by
  cases rule <;> simp [mapAccount, kvFacts, himp, readFp, readNew, readLF, hb]

/-- S1 as a migration bug: importing an lnd remote-signer row (OLD layout,
fingerprint 0) under NEW's rule writes `master_fingerprint = NULL`, losing the
fingerprint every PSBT origin was built with; ADR 0021's rule writes 0. -/
theorem s1_migration :
    let a : KvAccount := ⟨84, 0, 1, "default", true, writeOld 0, none, ⟨3, H⟩⟩
    (∃ r, mapAccount .new 7 a = .ok r ∧ r.masterFingerprint = none) ∧
    (∃ r, mapAccount .lf 7 a = .ok r ∧ r.masterFingerprint = some 0) := by
  constructor <;> exact ⟨_, rfl, rfl⟩

/-! ## Transactions

Transaction history is txid, block, status and label. Status codes are
shared between kvdb's side bucket and the SQL column, so the status mapping
is the identity with a default. Labels are the one place the stores
disagree: kvdb limits bytes, SQL limits characters. -/

/-- The kvdb status byte under `db-tx-status` (`kvdb/txstore.go:30-32`), or
none. kvdb writes only `Pending` there and deletes the entry for `Published`
(`kvdb/txstore.go:942-962`). -/
def mapTxStatus : Option Nat → Res Nat
  | none => .ok 1
  | some b => if b ≤ 4 then .ok b else .err .badWidth

/-- `readLegacyTxStatus` (`kvdb/txstore.go:979-1005`) and the SQL `status`
column use the same codes (`internal/db/data_types.go:1073-1107`: Pending 0,
Published 1, Replaced 2, Failed 3, Orphaned 4), so the status a reader
reports is the mapped code. -/
def kvReadStatus (e : Option Nat) : Res Nat := mapTxStatus e

theorem mapTxStatus_preserves (e : Option Nat) : kvReadStatus e = mapTxStatus e := rfl

/-- A kvdb transaction record: txid, block height if mined, status entry,
label. Inputs and outputs are carried verbatim and are not modeled. -/
structure KvTx where
  txid : Nat
  block : Option Nat
  statusEntry : Option Nat
  label : List Nat
  deriving DecidableEq, Repr

/-- One `transactions` row. The label is a list of UTF-8 character widths
(1 to 4 bytes each). -/
structure SqlTx where
  txid : Nat
  block : Option Nat
  status : Nat
  label : List Nat
  deriving DecidableEq, Repr

/-- Bytes of a label. -/
def labelBytes (l : List Nat) : Nat := l.foldr (· + ·) 0

/-- kvdb accepts a label of at most 500 bytes (`wtxmgr/tx.go:26-27`,
`wtxmgr/deprecated.go:23`). -/
def kvLabelOk (l : List Nat) : Bool := labelBytes l ≤ 500

/-- SQL accepts at most 500 characters (`CHECK (length(tx_label) <= 500)`,
`sqlite/migrations/000006_transactions.up.sql:66`). -/
def sqlLabelOk (l : List Nat) : Bool := l.length ≤ 500

def ValidUtf8Widths (l : List Nat) : Prop := ∀ w ∈ l, 1 ≤ w ∧ w ≤ 4

theorem length_le_bytes (l : List Nat) (h : ValidUtf8Widths l) : l.length ≤ labelBytes l := by
  induction l with
  | nil => simp [labelBytes]
  | cons w ws ih =>
    have hw := h w (by simp)
    have := ih (fun x hx => h x (by simp [hx]))
    simp [labelBytes] at *
    omega

/-- Every label kvdb holds fits the SQL constraint, so the mapping never
fails on a label. -/
theorem kv_label_fits_sql (l : List Nat) (hv : ValidUtf8Widths l)
    (h : kvLabelOk l = true) : sqlLabelOk l = true := by
  have := length_le_bytes l hv
  simp [kvLabelOk, sqlLabelOk] at *
  omega

/-- The byte length of `n` characters of `w` bytes each is `n * w`. -/
theorem labelBytes_replicate (n w : Nat) : labelBytes (List.replicate n w) = n * w := by
  induction n with
  | zero => simp [labelBytes]
  | succ n ih =>
    simp only [labelBytes, List.replicate_succ, List.foldr_cons] at *
    rw [ih, Nat.succ_mul, Nat.add_comm]

/-- The converse fails: 500 two-byte characters pass SQL and fail kvdb. The
wallet API checks bytes (`wallet/tx_writer.go:15-25`), so it accepts only
labels both stores accept. -/
theorem sql_label_not_kv :
    sqlLabelOk (List.replicate 500 2) = true ∧ kvLabelOk (List.replicate 500 2) = false := by
  constructor
  · simp only [sqlLabelOk, List.length_replicate]; decide
  · simp only [kvLabelOk, labelBytes_replicate]; decide

/-- Go candidate `MapTx`. -/
def mapTx (t : KvTx) : Res SqlTx :=
  match mapTxStatus t.statusEntry with
  | .ok s => .ok ⟨t.txid, t.block, s, t.label⟩
  | .err e => .err e

/-- The history observable (txid, block, status, label) is preserved. -/
theorem mapTx_history (t : KvTx) (r : SqlTx) (h : mapTx t = .ok r) :
    r.txid = t.txid ∧ r.block = t.block ∧ kvReadStatus t.statusEntry = .ok r.status ∧
    r.label = t.label := by
  unfold mapTx at h
  split at h
  · rename_i s hs
    cases h
    exact ⟨rfl, rfl, hs, rfl⟩
  · cases h

/-- Downgrade check for statuses: OLD has no status bucket and treats every
unmined wtxmgr record as published and rebroadcasts it. That matches NEW for
every transaction the wallet writes, because the wallet only creates
`Published` rows (`wallet/tx_publisher.go:668`,
`wallet/wallet_syncer.go:1273, 1484`). A `Pending` entry, writable only
through the Store, would read as published on OLD. -/
def oldReadStatus (_ : Option Nat) : Nat := 1

theorem downgrade_status_published :
    oldReadStatus none = (match kvReadStatus none with | .ok s => s | .err _ => 0) := rfl

theorem downgrade_status_pending_differs :
    kvReadStatus (some 0) = .ok 0 ∧ oldReadStatus (some 0) = 1 := by decide

/-! ## Credits, UTXOs, balance and leases

The SQL `utxos` table holds credits, and spending is derived from inputs.
The mapping keeps the unspent credits, so UTXO set and balance are preserved.
A lease on an outpoint that is no longer a UTXO cannot be stored in SQL
because of a foreign key. It is dropped, which is invisible because NEW kvdb
already hides such leases. -/

/-- A wtxmgr credit: outpoint, value, and whether a recorded spend exists. -/
structure KvCredit where
  outpoint : Nat
  value : Nat
  spent : Bool
  deriving DecidableEq, Repr

/-- A wtxmgr lease: outpoint and optional expiry (`wtxmgr` locked-outputs
bucket). -/
structure KvLease where
  outpoint : Nat
  lockId : Nat
  expiry : Option Nat
  deriving DecidableEq, Repr

/-- The UTXO set: unspent credits. -/
def utxos (cs : List KvCredit) : List KvCredit := cs.filter (fun c => !c.spent)

def balance (cs : List KvCredit) : Nat := (utxos cs).foldr (fun c acc => c.value + acc) 0

/-- Go candidate `MapCredits`: SQL `utxos` rows are the unspent credits. -/
def mapCredits (cs : List KvCredit) : List KvCredit := utxos cs

theorem mapCredits_utxos (cs : List KvCredit) : utxos (mapCredits cs) = utxos cs := by
  simp [mapCredits, utxos, List.filter_filter]

theorem mapCredits_balance (cs : List KvCredit) : balance (mapCredits cs) = balance cs := by
  simp [balance, mapCredits_utxos]

/-- Go candidate `MapLease`: a lease is kept only when its outpoint is a
current UTXO, because `utxo_leases` references `utxos`
(`sqlite/migrations/000009_utxo_leases.up.sql:20-24`). -/
def mapLease (cs : List KvCredit) (l : KvLease) : Option KvLease :=
  if (utxos cs).any (fun c => c.outpoint = l.outpoint) then some l else none

def mapLeases (cs : List KvCredit) (ls : List KvLease) : List KvLease :=
  ls.filterMap (mapLease cs)

/-- NEW kvdb `ListLeasedOutputs` hides leases whose outpoint is not in the
current UTXO set (`kvdb/utxostore.go:515-519`). -/
def kvListLeased (cs : List KvCredit) (ls : List KvLease) : List KvLease :=
  ls.filter (fun l => (utxos cs).any (fun c => c.outpoint = l.outpoint))

/-- SQL lists the lease rows it holds. -/
def sqlListLeased (ls : List KvLease) : List KvLease := ls

/-- What is dropped: exactly the leases on outpoints that are not current
UTXOs (F6), and the lease observable is unchanged because NEW kvdb already
hides them. -/
theorem mapLeases_observable (cs : List KvCredit) (ls : List KvLease) :
    sqlListLeased (mapLeases cs ls) = kvListLeased cs ls := by
  simp only [sqlListLeased, mapLeases, kvListLeased]
  induction ls with
  | nil => rfl
  | cons l ls ih =>
    simp only [List.filterMap_cons, List.filter_cons, mapLease]
    by_cases hc : ((utxos cs).any fun c => decide (c.outpoint = l.outpoint)) = true
    · simp only [hc, ite_true, ih]
    · simp only [hc, Bool.false_eq_true, ite_false, ih]

/-! ## Idempotence and resumability

An import that crashes partway must be safe to rerun. Modeling each table as
a function from key to row and each write as an upsert makes the argument
short: a rerun overwrites the prefix with the same rows, and with unique
keys the remaining suffix commutes with the committed prefix. -/

/-- An SQL table as a finite map from a natural key to a row. -/
abbrev Table (β : Type) := Nat → Option β

/-- Upsert one mapped record (`INSERT ... ON CONFLICT DO UPDATE` keyed by the
record's natural key: scope and name for accounts, txid for transactions,
outpoint for credits and leases). -/
def upsert {α β : Type} (key : α → Nat) (f : α → β) (a : α) (t : Table β) : Table β :=
  fun k => if k = key a then some (f a) else t k

/-- Import a list of records. The list is applied from its end, so the head
is written last and on a duplicate key the first record in the list wins
(`importAll_apply`); kvdb keys are unique, which `resume_from_cursor`
assumes. -/
def importAll {α β : Type} (key : α → Nat) (f : α → β) : List α → Table β → Table β
  | [], t => t
  | a :: as, t => upsert key f a (importAll key f as t)

theorem importAll_apply {α β : Type} (key : α → Nat) (f : α → β) (as : List α) (t : Table β)
    (k : Nat) : importAll key f as t k =
      match as.find? (fun a => key a = k) with
      | some a => some (f a)
      | none => t k := by
  induction as with
  | nil => rfl
  | cons a as ih =>
    simp only [importAll, upsert, List.find?_cons]
    by_cases h : k = key a
    · simp [h]
    · have : decide (key a = k) = false := by simp; omega
      simp [h, this, ih]

/-- Running the import twice is the same as running it once. -/
theorem import_idempotent {α β : Type} (key : α → Nat) (f : α → β) (as : List α)
    (t : Table β) : importAll key f as (importAll key f as t) = importAll key f as t := by
  funext k
  rw [importAll_apply, importAll_apply]
  split <;> simp_all

/-- A crash after any prefix, followed by a full re-run, gives the same
tables as an uninterrupted run. -/
theorem resume_rerun {α β : Type} (key : α → Nat) (f : α → β) (as : List α) (n : Nat)
    (t : Table β) :
    importAll key f as (importAll key f (as.take n) t) = importAll key f as t := by
  funext k
  rw [importAll_apply, importAll_apply, importAll_apply]
  split
  · rfl
  · rename_i hnone
    have : (as.take n).find? (fun a => key a = k) = none := by
      rw [List.find?_eq_none] at *
      intro x hx
      exact hnone x (List.mem_of_mem_take hx)
    simp [this]

/-- Resuming from a cursor (`as.drop n` after `as.take n` committed) gives
the same tables, provided keys are unique. -/
theorem resume_from_cursor {α β : Type} (key : α → Nat) (f : α → β) (as : List α) (n : Nat)
    (hnd : (as.map key).Nodup) (t : Table β) :
    importAll key f (as.drop n) (importAll key f (as.take n) t) = importAll key f as t := by
  have happ : ∀ (xs ys : List α) (t : Table β),
      importAll key f (xs ++ ys) t = importAll key f xs (importAll key f ys t) := by
    intro xs ys t
    induction xs with
    | nil => rfl
    | cons x xs ih => simp [importAll, ih]
  -- With unique keys the two halves touch disjoint keys, so they commute.
  have hcomm : ∀ (xs ys : List α), (xs.map key ++ ys.map key).Nodup → ∀ t : Table β,
      importAll key f xs (importAll key f ys t) = importAll key f ys (importAll key f xs t) := by
    intro xs ys hd t
    funext k
    rw [importAll_apply, importAll_apply, importAll_apply, importAll_apply]
    cases hx : xs.find? (fun a => key a = k) with
    | none => cases ys.find? (fun a => key a = k) <;> rfl
    | some x =>
      cases hy : ys.find? (fun a => key a = k) with
      | none => rfl
      | some y =>
        exfalso
        have hxm := List.mem_of_find?_eq_some hx
        have hym := List.mem_of_find?_eq_some hy
        have hxk := List.find?_some hx
        have hyk := List.find?_some hy
        simp at hxk hyk
        rw [List.nodup_append] at hd
        exact hd.2.2 (key x) (List.mem_map_of_mem hxm) (key y) (List.mem_map_of_mem hym)
          (by rw [hxk, hyk])
  rw [hcomm (as.drop n) (as.take n)]
  · rw [← happ, List.take_append_drop]
  · have hswap : ∀ l1 l2 : List Nat, (l1 ++ l2).Nodup → (l2 ++ l1).Nodup := by
      intro l1 l2 h
      rw [List.nodup_append] at *
      exact ⟨h.2.1, h.1, fun a ha b hb hab => h.2.2 b hb a ha hab.symm⟩
    apply hswap
    rw [← List.map_append, List.take_append_drop]
    exact hnd

end Formal.Migration
