import Formal.Wallet.Derive
import Formal.Migration.Mapping
import Formal.Wallet.Vectors
/-!
# 23. Importing a kvdb wallet into the SQL store

No importer exists in Go. A wallet built on kvdb stays on kvdb, since the
backend is fixed when the Manager is created (`wallet/manager_config.go:41-59`).
This file is the specification of the importer lnd would need to move kvdb
wallets to SQL. It asks whether the wallet lane's guarantees hold for the
imported store.

A kvdb transaction record (`KvRec`) is the migration lane's
`Migration.KvTx` (txid, block, status entry, label) plus the serialized
transaction's inputs and outputs, which `Migration.mapTx` drops. kvdb
keeps only live records: it writes a `Pending` status entry and deletes the
entry for `Published` (`kvdb/txstore.go:942-962`), and it hard-deletes the
loser of a conflict on a wallet credit instead of keeping Replaced or Failed
history. Its credits are the owned outputs of stored records, and a credit is
spent when a stored record spends it. The model reads them with
`Store.utxosKvdb`.

The importer (`importStore`) copies each record into a `transactions` row
with the same transaction, block and status. It refuses a record whose txid
differs from its body, whose status entry does not map
(`Migration.mapTxStatus`) or maps to Orphaned, two records with one txid,
and two confirmed records spending one outpoint (K2). Results:

* `import_inv0`: if the kvdb records satisfy `KInv0` (the kvdb form of
  `Inv0`) against a world, the imported store satisfies `Inv0`. `Inv0.dead`
  holds because kvdb has no non-live status, so nothing can be stale.
* `import_inv`, `import_safe`: `Inv` needs one more kvdb fact, that no
  unmined record has a chain conflict. kvdb breaks it in the #1620 state
  (`import_keeps_1620`). With it and `Closed`, every SQL coin after the
  import is a spec coin.
* `import_confirmed_exact`: if the records satisfy `KX` (the kvdb form of
  `XInv0`), the SQL wallet's confirmed coins equal the chain's after the
  import and after every later trace `confirmed_exact` covers.
  `import_confirmedCoins` shows the import itself keeps kvdb's confirmed
  coins.
* `utxos_eq_utxosKvdb`, `import_utxos`: when every imported row is
  eligible, SQL's coins and their balance are kvdb's. A row is ineligible only through a recorded confirmed
  conflict in its unmined ancestry; then SQL hides a dead coin kvdb listed
  (`import_hides_dead_loser`).
* `import_ok`: under `KInv0`, the importer's checks pass for every record
  whose body and status entry are well formed. K2 is rejected
  (`import_rejects_double_spend`) and cannot occur against a valid world.
* `import_keeps_orphan_child` (K1): a recorded child of a loser kvdb
  deleted imports as an eligible row, and its coin stays a phantom in SQL as
  it was in kvdb. `Closed` fails there, which is the precondition the safety
  theorems need.

The imported store is no worse than kvdb in any of these traces, and better
in one. A #1631 verdict pass right after the import heals the #1620 and K1
phantoms.
-/
namespace Formal.Wallet
open World Store

/-! ## Records and the importer -/

/-- A kvdb transaction record: the migration lane's metadata and the
transaction body. -/
structure KvRec where
  info : Migration.KvTx
  tx : Tx
deriving DecidableEq, Repr

/-- The status codes of `internal/db/data_types.go:1073-1107`. Orphaned (4)
is out of scope. -/
def statusOf : Nat → Option Status
  | 0 => some .pending
  | 1 => some .published
  | 2 => some .replaced
  | 3 => some .failed
  | _ => none

/-- The status a record's entry maps to (`Published` when there is none). -/
def rowStatus (e : Option Nat) : Status :=
  match e with
  | none => .published
  | some b => (statusOf b).getD .published

/-- The imported row of a record. -/
def rowOf (r : KvRec) : Row := ⟨r.tx, rowStatus r.info.statusEntry, r.info.block⟩

/-- Why the importer refuses a record or a record set. -/
inductive ImportErr
  | idMismatch (id : TxId)
  | status (id : TxId) (e : Migration.Err)
  | orphaned (id : TxId)
  | duplicate
  | doubleSpend (a b : TxId)
deriving DecidableEq, Repr

/-- The per-record checks. -/
def checkRec (r : KvRec) : Option ImportErr :=
  if r.info.txid != r.tx.id then some (.idMismatch r.tx.id)
  else match Migration.mapTx r.info with
    | .err e => some (.status r.tx.id e)
    | .ok q => if (statusOf q.status).isNone then some (.orphaned r.tx.id) else none

/-- Two confirmed records spending one outpoint (K2). -/
def doubleSpendOf (k : List KvRec) : Option ImportErr :=
  (k.filter (·.info.block.isSome)).findSome? fun a =>
    (k.find? fun b => b.info.block.isSome && b.tx.conflicts a.tx).map fun b =>
      .doubleSpend a.tx.id b.tx.id

/-- The importer. -/
def importStore (k : List KvRec) : Except ImportErr Store :=
  match k.findSome? checkRec with
  | some e => .error e
  | none =>
    if !decide ((k.map (·.tx.id)).Nodup) then .error .duplicate
    else match doubleSpendOf k with
      | some e => .error e
      | none => .ok ⟨k.map rowOf⟩

/-- The importer's error, if any (for `decide`). -/
def importErr? (k : List KvRec) : Option ImportErr :=
  match importStore k with
  | .error e => some e
  | .ok _ => none

/-- The imported rows, or none (for `decide`). -/
def importRows? (k : List KvRec) : Option (List Row) :=
  match importStore k with
  | .error _ => none
  | .ok s => some s.rows

/-- A record that passes the checks maps through `Migration.mapTx` with its
txid and block, and its row status is the mapped code's. -/
theorem checkRec_mapTx {r : KvRec} (h : checkRec r = none) :
    ∃ q, Migration.mapTx r.info = .ok q ∧ q.txid = r.tx.id ∧ q.block = r.info.block ∧
      statusOf q.status = some (rowOf r).status := by
  unfold checkRec at h
  by_cases hid : (r.info.txid != r.tx.id) = true
  · simp [hid] at h
  · simp only [hid, Bool.false_eq_true, ↓reduceIte] at h
    split at h
    · cases h
    · rename_i q hq
      by_cases hs : (statusOf q.status).isNone = true
      · simp [hs] at h
      · obtain ⟨_, hb, hst, _⟩ := Migration.mapTx_history r.info q hq
        refine ⟨q, hq, ?_, hb, ?_⟩
        · have := (Migration.mapTx_history r.info q hq).1
          simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hid
          rw [this, hid]
        · simp only [Migration.kvReadStatus] at hst
          obtain ⟨st, hst'⟩ : ∃ st, statusOf q.status = some st := by
            cases hq' : statusOf q.status with
            | none => simp [hq'] at hs
            | some st => exact ⟨st, rfl⟩
          rw [hst']
          simp only [rowOf, rowStatus]
          cases he : r.info.statusEntry with
          | none =>
            rw [he] at hst
            simp [Migration.mapTxStatus] at hst
            rw [← hst] at hst'; simp [statusOf] at hst'; rw [← hst']
          | some b =>
            rw [he] at hst
            simp only [Migration.mapTxStatus] at hst
            split at hst
            · cases hst; simp [hst']
            · cases hst

/-- A successful import is the row copy. -/
theorem importStore_rows {k : List KvRec} {s : Store} (h : importStore k = .ok s) :
    s = ⟨k.map rowOf⟩ := by
  unfold importStore at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · cases h; rfl

/-! ## The kvdb invariant and `Inv0` -/

/-- `Inv0` stated over kvdb records. `live` is the kvdb fact that matters:
kvdb has only `Pending` entries and no entry for `Published`. -/
structure KInv0 (owned : List Script) (w : World) (k : List KvRec) : Prop where
  world : WInv w
  recs : ∀ r ∈ k, r.tx ∈ w.all
  ids : (k.map (·.tx.id)).Nodup
  conf : ∀ r ∈ k, r.info.block.isSome = true →
    r.tx ∈ w.chain ∧ (r.info.statusEntry = none ∨ r.info.statusEntry = some 1)
  live : ∀ r ∈ k, r.info.statusEntry = none ∨ r.info.statusEntry = some 0 ∨
    r.info.statusEntry = some 1
  recorded : ∀ t ∈ w.seen, t.paysOwned owned = true → w.live t = true →
    ∃ r ∈ k, r.tx.id = t.id
  ccPay : ∀ t ∈ w.chain, t.paysOwned owned = true →
    ∃ r ∈ k, r.tx.id = t.id ∧ r.info.block.isSome = true
  ccSpend : ∀ d ∈ w.chain, ∀ op ∈ d.ins, (∃ r ∈ k, op ∈ r.tx.ownedOutPoints owned) →
    ∃ q ∈ k, q.tx.id = d.id ∧ q.info.block.isSome = true
  mpSpend : ∀ u ∈ w.seen, w.live u = true → ∀ op ∈ u.ins,
    (∃ r ∈ k, op ∈ r.tx.ownedOutPoints owned) → ∃ q ∈ k, q.tx.id = u.id

theorem rowIds_of_nodup {k : List KvRec} (h : (k.map (·.tx.id)).Nodup) :
    (k.map rowOf).Pairwise fun a b => a.tx.id ≠ b.tx.id := by
  rw [List.pairwise_map]
  exact List.pairwise_map.mp h

theorem rowStatus_live {e : Option Nat} (h : e = none ∨ e = some 0 ∨ e = some 1) :
    (rowStatus e).isLive = true := by
  rcases h with rfl | rfl | rfl <;> rfl

/-- The imported store of `KInv0` records has only live statuses. -/
theorem KInv0.allLive {owned : List Script} {w : World} {k : List KvRec}
    (h : KInv0 owned w k) : AllLive ⟨k.map rowOf⟩ := by
  intro x hx
  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
  exact rowStatus_live (h.live r hr)

/-- The bridge: an import of `KInv0` records satisfies `Inv0` against the
same world. -/
theorem import_inv0 {owned : List Script} {w : World} {k : List KvRec} {s : Store}
    (h : KInv0 owned w k) (hs : importStore k = .ok s) : Inv0 owned w s := by
  rw [importStore_rows hs]
  have hrow : ∀ {q : KvRec}, q ∈ k → rowOf q ∈ k.map rowOf := fun hq => List.mem_map_of_mem hq
  have hown : ∀ op, (∃ x ∈ k.map rowOf, op ∈ x.tx.ownedOutPoints owned) →
      ∃ r ∈ k, op ∈ r.tx.ownedOutPoints owned := by
    rintro op ⟨x, hx, ho⟩
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    exact ⟨r, hr, ho⟩
  refine ⟨h.world, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rowIds_of_nodup h.ids⟩
  · intro x hx
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    exact h.recs r hr
  · exact eq_of_rowIds (rowIds_of_nodup h.ids)
  · intro x hx hb
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    obtain ⟨hc, he⟩ := h.conf r hr hb
    refine ⟨hc, ?_⟩
    rcases he with he | he <;> simp [rowOf, rowStatus, he, statusOf]
  · intro x hx hl
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    have := rowStatus_live (h.live r hr)
    simp only [rowOf] at hl
    rw [this] at hl
    cases hl
  · intro t ht hp hl
    obtain ⟨r, hr, hid⟩ := h.recorded t ht hp hl
    exact ⟨rowOf r, hrow hr, hid⟩
  · intro t ht hp
    obtain ⟨r, hr, hid, hb⟩ := h.ccPay t ht hp
    exact ⟨rowOf r, hrow hr, hid, hb⟩
  · intro d hd op hop hx
    obtain ⟨q, hq, hid, hb⟩ := h.ccSpend d hd op hop (hown op hx)
    exact ⟨rowOf q, hrow hq, hid, hb⟩
  · intro u hu hl op hop hx
    obtain ⟨q, hq, hid⟩ := h.mpSpend u hu hl op hop (hown op hx)
    exact ⟨rowOf q, hrow hq, hid⟩

/-- With no unmined record in a chain conflict, the import satisfies `Inv`.
kvdb breaks this in the #1620 state (`import_keeps_1620`). -/
theorem import_inv {owned : List Script} {w : World} {k : List KvRec} {s : Store}
    (h : KInv0 owned w k)
    (hnc : ∀ r ∈ k, r.info.block = none → w.chainConflict r.tx = false)
    (hs : importStore k = .ok s) : Inv owned w s := by
  refine ⟨import_inv0 h hs, ?_⟩
  rw [importStore_rows hs]
  intro x hx hb _ _
  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
  exact hnc r hr hb

/-! ## The importer's checks pass on a consistent kvdb -/

theorem doubleSpendOf_none {owned : List Script} {w : World} {k : List KvRec}
    (h : KInv0 owned w k) : doubleSpendOf k = none := by
  unfold doubleSpendOf
  rw [List.findSome?_eq_none_iff]
  intro a ha
  simp only [Option.map_eq_none_iff, List.find?_eq_none, Bool.and_eq_true, not_and]
  intro b hb hbb
  have hfa := (List.mem_filter.mp ha)
  have hca := (h.conf a hfa.1 hfa.2).1
  have hcb := (h.conf b hb hbb).1
  simp [h.world.noDouble b.tx hcb a.tx hca]

/-- Under `KInv0`, the import succeeds once every record's body and status
entry are well formed. -/
theorem import_ok {owned : List Script} {w : World} {k : List KvRec}
    (h : KInv0 owned w k) (hc : ∀ r ∈ k, checkRec r = none) :
    importStore k = .ok ⟨k.map rowOf⟩ := by
  unfold importStore
  have : k.findSome? checkRec = none := List.findSome?_eq_none_iff.mpr hc
  rw [this]
  simp only [decide_eq_true h.ids, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [doubleSpendOf_none h]

/-! ## Confirmed coins carry across -/

/-- `XInv0` stated over kvdb records. -/
structure KX (U : TxId → Tx) (owned : List Script) (w : World) (k : List KvRec) : Prop where
  world : WInv w
  pc : PrefixClosed w.chain
  eq : w.blocks.sum = w.chain.length
  univ : ∀ r ∈ k, U r.tx.id = r.tx
  ids : (k.map (·.tx.id)).Nodup
  pub : ∀ r ∈ k, r.info.block.isSome = true →
    r.info.statusEntry = none ∨ r.info.statusEntry = some 1
  hgt : ∀ r ∈ k, ∀ h, r.info.block = some h → h ≤ w.blocks.length ∧
    ∃ i, w.chain[i]? = some r.tx ∧ w.start h ≤ i ∧
      (h < w.blocks.length → i < w.start (h + 1))
  comp : ∀ c ∈ w.chain, w.chainRel owned c →
    ∃ r ∈ k, r.tx = c ∧ r.info.block.isSome = true

theorem import_xinv0 {U : TxId → Tx} {owned : List Script} {w : World} {k : List KvRec}
    {s : Store} (h : KX U owned w k) (hs : importStore k = .ok s) : XInv0 U owned w s := by
  rw [importStore_rows hs]
  refine ⟨⟨h.world, h.pc, by rw [h.eq]; exact Nat.le_refl _, ?_, rowIds_of_nodup h.ids,
    ?_, ?_, ?_⟩, h.eq⟩
  · intro x hx
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    exact h.univ r hr
  · intro x hx hb
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    rcases h.pub r hr hb with he | he <;> simp [rowOf, rowStatus, he, statusOf]
  · intro x hx
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
    exact h.hgt r hr
  · intro c hc hrel
    obtain ⟨r, hr, ht, hb⟩ := h.comp c hc hrel
    exact ⟨rowOf r, List.mem_map_of_mem hr, ht, hb⟩

/-- The SQL wallet built from a `KX` kvdb import keeps its confirmed coins
equal to the chain's across every later trace `confirmed_exact` covers. -/
theorem import_confirmed_exact {U : TxId → Tx} {owned : List Script} {md bd : Delivery}
    (hb : CreditDelivery owned bd) {w : World} {k : List KvRec} {s : Store}
    (h : KX U owned w k) (hs : importStore k = .ok s) (evs : List Event)
    (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) (op : OutPoint) :
    op ∈ (evs.foldl (Sys.stepMB md bd) ⟨w, s⟩).store.confirmedCoins owned ↔
      op ∈ (evs.foldl (Sys.stepMB md bd) ⟨w, s⟩).world.chainCoins owned :=
  (XInv0.run (U := U) hb evs ⟨w, s⟩ hev (import_xinv0 h hs)).exact op

/-- kvdb's confirmed coins: owned outputs of mined records that no mined
record spends. -/
def kvConfirmedCoins (owned : List Script) (k : List KvRec) : List OutPoint :=
  (k.filter (·.info.block.isSome)).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op =>
      !k.any fun c => c.info.block.isSome && c.tx.spends op

/-- The import keeps kvdb's confirmed coins, in order. -/
theorem import_confirmedCoins {owned : List Script} {k : List KvRec} {s : Store}
    (hs : importStore k = .ok s) : s.confirmedCoins owned = kvConfirmedCoins owned k := by
  rw [importStore_rows hs]
  simp only [Store.confirmedCoins, kvConfirmedCoins, List.filter_map, List.flatMap_map,
    List.any_map]
  rfl

/-! ## Coins: SQL against kvdb -/

/-- When every row has a live status and is eligible, SQL's coins are kvdb's:
both views count every row, so they free and claim the same outputs. -/
theorem utxos_eq_utxosKvdb (s : Store) (owned : List Script) (hl : AllLive s)
    (he : ∀ r ∈ s.rows, s.eligible r = true) : s.utxos owned = s.utxosKvdb owned := by
  have hc : ∀ r ∈ s.rows, s.claimCounts r = r.status.isLive := by
    intro r hr
    simp [claimCounts, hl r hr, he r hr]
  have hcl : ∀ op, s.claimed op = s.rows.any fun c => c.status.isLive && c.tx.spends op := by
    intro op
    unfold claimed
    apply Bool.eq_iff_iff.mpr
    simp only [List.any_eq_true, Bool.and_eq_true]
    constructor
    · rintro ⟨c, hcm, h1, h2⟩; exact ⟨c, hcm, (hc c hcm) ▸ h1, h2⟩
    · rintro ⟨c, hcm, h1, h2⟩; exact ⟨c, hcm, (hc c hcm).symm ▸ h1, h2⟩
  unfold utxos utxosKvdb
  rw [List.filter_congr hc]
  simp only [hcl]

/-- The import of `KInv0` records whose rows are all eligible lists kvdb's
coins, so the wallet balance over them is kvdb's too. -/
theorem import_utxos {owned : List Script} {w : World} {k : List KvRec} {s : Store}
    (h : KInv0 owned w k) (hs : importStore k = .ok s)
    (he : ∀ r ∈ s.rows, s.eligible r = true) :
    s.utxos owned = (⟨k.map rowOf⟩ : Store).utxosKvdb owned ∧
      ((s.utxos owned).map s.valueOf).sum =
        (((⟨k.map rowOf⟩ : Store).utxosKvdb owned).map s.valueOf).sum := by
  have hs' := importStore_rows hs
  have heq : s.utxos owned = (⟨k.map rowOf⟩ : Store).utxosKvdb owned := by
    rw [utxos_eq_utxosKvdb s owned (hs' ▸ h.allLive) he, hs']
  exact ⟨heq, by rw [heq]⟩

/-- The safety theorem carries across the import: with no unmined record in
a chain conflict and `Closed`, every SQL coin is a spec coin. -/
theorem import_safe {owned : List Script} {w : World} {k : List KvRec} {s : Store}
    (h : KInv0 owned w k)
    (hnc : ∀ r ∈ k, r.info.block = none → w.chainConflict r.tx = false)
    (hs : importStore k = .ok s) (hc : Closed w s) :
    ∀ op ∈ s.utxos owned, op ∈ w.specUtxos owned :=
  (import_inv h hnc hs).utxos_safe hc

/-! ## Traces

Each case builds a world with a wallet-lane run, writes the kvdb records by
hand (what kvdb holds in that world), and imports them. `kvRec` builds a
record with no label. -/

section Traces
open Scenarios

/-- A kvdb record of `t` with no label. -/
def kvRec (t : Tx) (block : Option Nat) (entry : Option Nat := none) : KvRec :=
  ⟨⟨t.id, block, entry, []⟩, t⟩

/-- The import's coins, kvdb's coins, and the spec's coins in `w`. -/
def importViews (k : List KvRec) (w : World) :
    Option (List OutPoint × List OutPoint × List OutPoint) :=
  match importStore k with
  | .error _ => none
  | .ok s => some (s.utxos owned, (⟨k.map rowOf⟩ : Store).utxosKvdb owned, w.specUtxos owned)

/-! ### #1620: an unmined payment whose killer kvdb never saw

kvdb watches credits only, so the payer's confirmed `tx2` never reaches it,
and tx1 stays an unmined record. The import is an eligible Published row on
the wallet's branch with a chain conflict, so `Inv.main` fails, and SQL lists
`2:0` as kvdb does. -/

/-- The world of the #1620 trace. -/
def w1620 : World := (Sys.run .creditsOnly owned replacedPayment).world

/-- kvdb's records in that world. -/
def k1620 : List KvRec := [kvRec tx1 none]

theorem import_keeps_1620 :
    importViews k1620 w1620 = some ([⟨2, 0⟩], [⟨2, 0⟩], []) ∧
    w1620.chainConflict tx1 = true := by
  decide +kernel

/-! ### A dead loser with a recorded winner on a foreign input

The payer pays the wallet twice from `A`: `tx1` unconfirmed, then `wn`
confirmed. kvdb records both (both pay the wallet) but keeps `tx1`, because
its conflict check only sees wallet credits. kvdb lists `2:0`, a phantom.
SQL's `eligible_transactions` sees the recorded confirmed conflict and hides
it. -/

/-- The payer's confirmed payment on `A`. -/
def wn : Tx := ⟨230, [A], [⟨1, 950⟩]⟩

/-- The events of the dead-loser world. -/
def eLoser : List Event := [.block [fund 0], .mempool tx1, .block [wn]]

def wLoser : World := (Sys.run .creditsOnly owned eLoser).world

def kLoser : List KvRec := [kvRec tx1 none, kvRec wn (some 1)]

theorem import_hides_dead_loser :
    importViews kLoser wLoser = some ([⟨230, 0⟩], [⟨2, 0⟩, ⟨230, 0⟩], [⟨230, 0⟩]) := by
  decide +kernel

/-! ### K1: a recorded child of a loser kvdb deleted

The wallet spends its coin `250:0` in `lo` (paying a third party), and the
third party pays the wallet from `lo`'s output in `ch`. The wallet's bump
`bw` confirms. kvdb's `RemoveConflict` deletes `lo`, but walks only spends of
`lo`'s credits, and `lo` has none, so `ch` survives with its parent gone.
Both stores list `ch`'s coin `252:0`, which is dead. `Closed` fails: `ch` is
unmined and eligible and its unconfirmed parent is not a row. -/

def wc : Tx := ⟨250, [], [⟨1, 1000⟩]⟩
def lo : Tx := ⟨251, [⟨250, 0⟩], [⟨2, 990⟩]⟩
def ch : Tx := ⟨252, [⟨251, 0⟩], [⟨1, 400⟩]⟩
def bw : Tx := ⟨253, [⟨250, 0⟩], [⟨3, 980⟩]⟩

/-- The events of the K1 world. -/
def eK1 : List Event := [.block [wc], .mempool lo, .mempool ch, .block [bw]]

def wK1 : World := (Sys.run .creditsOnly owned eK1).world

def kK1 : List KvRec := [kvRec wc (some 0), kvRec ch none, kvRec bw (some 1)]

theorem import_keeps_orphan_child :
    importViews kK1 wK1 = some ([⟨252, 0⟩], [⟨252, 0⟩], []) ∧
    wK1.live ch = false ∧ wK1.confirmed lo.id = false := by
  decide +kernel

/-! ### K2: two confirmed spends of one outpoint

Two mined records spending `A` cannot both be on a valid chain; kvdb can hold
them only after a fault (a disconnect it never applied). The importer
refuses the set. -/

def kK2 : List KvRec := [kvRec tx1 (some 1), kvRec wn (some 1)]

theorem import_rejects_double_spend :
    importErr? kK2 = some (.doubleSpend tx1.id wn.id) ∧
    importErr? [kvRec tx1 none, kvRec tx1 none] = some .duplicate ∧
    importErr? [⟨⟨9, none, none, []⟩, tx1⟩] = some (.idMismatch tx1.id) ∧
    importErr? [kvRec tx1 none (some 4)] = some (.orphaned tx1.id) ∧
    importErr? [kvRec tx1 none (some 7)] = some (.status tx1.id .badWidth) := by
  decide +kernel

end Traces

/-! ## Vectors

`walletVectorsJson` is `Vectors.vectorsJson` with an `imports` list: each
case gives the world's events (run under `creditsOnly`), the kvdb records,
and either the importer's `error` or the imported `rows`, SQL's `utxos`,
kvdb's `utxosKvdb`, the spec's `specUtxos`, and both sides of
`confirmed_exact` (`confirmedCoins`, `chainCoins`). -/

section Json
open Vectors Scenarios

def jRec (r : KvRec) : String :=
  jObj [("tx", jTx r.tx), ("block", jOpt r.info.block), ("statusEntry", jOpt r.info.statusEntry)]

def jImportErr : ImportErr → String
  | .idMismatch id => jObj [("kind", jStr "idMismatch"), ("id", jNat id)]
  | .status id _ => jObj [("kind", jStr "status"), ("id", jNat id)]
  | .orphaned id => jObj [("kind", jStr "orphaned"), ("id", jNat id)]
  | .duplicate => jObj [("kind", jStr "duplicate")]
  | .doubleSpend a b => jObj [("kind", jStr "doubleSpend"), ("a", jNat a), ("b", jNat b)]

def jOps (ops : List OutPoint) : String := jList (ops.map jOutPoint)

def jImport (name : String) (evs : List Event) (k : List KvRec) : String :=
  let w := (Sys.run .creditsOnly owned evs).world
  let head := [("name", jStr name), ("owned", jList (owned.map jNat)),
    ("events", jList (evs.map jEvent)), ("records", jList (k.map jRec))]
  match importStore k with
  | .error e => jObj (head ++ [("error", jImportErr e)])
  | .ok s => jObj (head ++ [("rows", jList (s.rows.map jRow)),
      ("utxos", jOps (s.utxos owned)),
      ("utxosKvdb", jOps ((⟨k.map rowOf⟩ : Store).utxosKvdb owned)),
      ("specUtxos", jOps (w.specUtxos owned)),
      ("confirmedCoins", jOps (s.confirmedCoins owned)),
      ("chainCoins", jOps (w.chainCoins owned))])

def importsJson : String :=
  jList [jImport "import1620" replacedPayment k1620,
    jImport "importDeadLoser" eLoser kLoser,
    jImport "importOrphanChild" eK1 kK1,
    jImport "importDoubleSpend" [] kK2]

/-- The wallet vectors with the import cases. -/
def walletVectorsJson : String :=
  jObj [("traces", tracesJson), ("late", lateJson), ("imports", importsJson)]

end Json

end Formal.Wallet
