import Formal.Migration.Basic
/-!
# Schema-version bookkeeping (A6) and the kvdb version gate

The SQL stores run golang-migrate's `Up()` every time a store opens. Up reads
the current version from `schema_migrations`, then applies each pending
migration by marking the target version dirty, running its DDL, and marking
it clean. This file models that loop on each driver to answer one question:
can a transient failure of the version read damage a healthy database?

On SQLite it can (finding **A6**, unfiled). The SQLite driver's `Version()`
turns every scan error into "no version", so Up starts again from migration
1. Migration 1's DDL already exists and fails, leaving `(1, dirty)` in
`schema_migrations`, and every later start refuses with `ErrDirty`. The
PostgreSQL driver surfaces the error instead and writes nothing.

M is `github.com/lightninglabs/migrate/v4@v4.18.2-9023d66a-fork-pr-2.0.20251211093704-71c1eef09789`,
the `replace` target in btcwallet `go.mod:151-152`. btcwallet calls `m.Up()`
from `ApplyMigrations` (`internal/sql/sqlite/migrations.go:39-51`,
`internal/sql/pg/migrations.go:84`) when a store opens
(`internal/db/sqlite/store.go:104`).

The last section models the kvdb side, which has no such loop: a version
gate that only checks the stored version against the binary's latest.
-/
namespace Formal.Migration

/-! ## State and drivers

The state is the `schema_migrations` row plus how much DDL the database
actually holds. Keeping both lets the model express the bad case: the row
says one thing and the schema says another. The read outcome is an oracle
input. The model does not say why a read fails, only what each driver does
when it does. -/

/-- The `schema_migrations` table (at most one row, because `SetVersion`
deletes before it inserts) and how many embedded migrations have their DDL in
the database. `-1` is `database.NilVersion`. -/
structure MigState where
  row : Option (Int × Bool)
  schema : Nat
  deriving DecidableEq, Repr

/-- Whether the `SELECT version, dirty ... LIMIT 1` in `Version()` returns
normally or fails (busy, I/O, scan error). The model does not say why. -/
inductive ReadOutcome where
  | normal
  | fail
  deriving DecidableEq, Repr

/-- The database drivers. `sqliteFixed` is the proposed fix: report no rows
as `NilVersion` and surface every other error. -/
inductive Driver where
  | sqlite
  | postgres
  | sqliteFixed
  deriving DecidableEq, Repr

/-! ## The migrate loop

`version`, `setVersion`, `runOne`, `runFrom`, `pending` and `up` transcribe
the M functions named in their docstrings. The non-idempotent DDL is what
turns a wrong starting point into a failure: re-running an applied
migration errors after the dirty mark is written. -/

/-- `Version()`.

* sqlite (M `database/sqlite/sqlite.go:262-269`): any `Scan` error, including
  a real failure, becomes `(NilVersion, false, nil)`.
* postgres (M `database/postgres/postgres.go:390-408`): only `ErrNoRows` and
  `undefined_table` become `NilVersion`; other errors propagate. -/
def version (d : Driver) (o : ReadOutcome) (s : MigState) : Res (Int × Bool) :=
  match d, o with
  | .sqlite, .fail => .ok (-1, false)
  | _, .fail => .err .dbError
  | _, .normal =>
    match s.row with
    | some r => .ok r
    | none => .ok (-1, false)

/-- `SetVersion` (M `database/sqlite/sqlite.go:231-260`): delete every row,
then insert `(v, dirty)` when `v >= 0` or when `v` is nil and dirty. -/
def setVersion (s : MigState) (v : Int) (d : Bool) : MigState :=
  { s with row := if v ≥ 0 ∨ (v = -1 ∧ d = true) then some (v, d) else none }

/-- One step of `runMigrations` (M `migrate.go:748-818`): mark the target
version dirty, run the DDL, then mark it clean. The embedded migrations are
intentionally not idempotent (`sqlite/migrations/000001_wallets.up.sql:3-4`),
so running DDL that already exists fails and leaves the dirty mark. -/
def runOne (s : MigState) (m : Nat) : MigState × Option Err :=
  let s1 := setVersion s m true
  if m ≤ s1.schema then (s1, some .ddlExists)
  else (setVersion { s1 with schema := m } m false, none)

/-- Apply a list of migrations in order, stopping at the first error. -/
def runFrom (s : MigState) : List Nat → MigState × Option Err
  | [] => (s, none)
  | m :: ms =>
    match runOne s m with
    | (s', some e) => (s', some e)
    | (s', none) => runFrom s' ms

/-- The migrations `readUp` (M `migrate.go:557-650`) yields from `cur`:
from `NilVersion` it starts at the first migration, otherwise at `cur + 1`.
The source holds migrations `1..L`. -/
def pending (cur : Int) (L : Nat) : List Nat :=
  ((List.range L).map (· + 1)).filter (fun m => decide ((m : Int) > cur))

/-- `Migrate.Up` (M `migrate.go:290-309`). `ErrNoChange` is a success for
`ApplyMigrations`, so it is not distinguished. -/
def up (d : Driver) (o : ReadOutcome) (L : Nat) (s : MigState) : MigState × Option Err :=
  match version d o s with
  | .err e => (s, some e)
  | .ok (cur, dirty) => if dirty then (s, some .dirty) else runFrom s (pending cur L)

/-- The number of embedded migrations in both SQL backends
(`internal/sql/{sqlite,pg}/migrations/000001..000009`). -/
def latestSQL : Nat := 9

/-- A fully migrated, clean database. -/
def migrated : MigState := ⟨some (9, false), 9⟩

/-! ## A6

The concrete counterexample, its generalization to any migrated database,
and the property that separates the drivers: a failed read must leave the
state unchanged. PostgreSQL and the proposed SQLite fix satisfy it; the
current SQLite driver does not. -/

/-- A6 counterexample: one failed `Version()` read on SQLite turns a fully
migrated database into a dirty one at version 1, and the next start refuses
to open it. -/
theorem a6_counterexample :
    up .sqlite .fail latestSQL migrated = (⟨some (1, true), 9⟩, some .ddlExists) ∧
    (up .sqlite .normal latestSQL ⟨some (1, true), 9⟩).2 = some .dirty := by
  decide

theorem pending_nil_eq (L : Nat) : pending (-1) L = (List.range L).map (· + 1) := by
  unfold pending
  rw [List.filter_eq_self]
  intro m _
  simp
  omega

theorem pending_nil {L : Nat} (h : 1 ≤ L) : ∃ rest, pending (-1) L = 1 :: rest := by
  obtain ⟨k, rfl⟩ : ∃ k, L = k + 1 := ⟨L - 1, by omega⟩
  rw [pending_nil_eq, List.range_succ_eq_map]
  exact ⟨_, rfl⟩

/-- A6 in general: on SQLite, any database with at least one migration
applied and a failed `Version()` read ends dirty at version 1, and the next
normal start returns `ErrDirty`. -/
theorem a6_general {L k : Nat} (hL : 1 ≤ L) (hk : 1 ≤ k) (d : Bool) :
    let s' := (up .sqlite .fail L ⟨some (k, d), k⟩).1
    s' = ⟨some (1, true), k⟩ ∧ (up .sqlite .normal L s').2 = some .dirty := by
  obtain ⟨rest, hp⟩ := pending_nil hL
  have h1 : (1 : Int) ≥ 0 := by omega
  simp [up, version, hp, runFrom, runOne, setVersion, hk]

/-- PostgreSQL surfaces the read error and writes nothing. -/
theorem pg_no_write_on_error (L : Nat) (s : MigState) :
    up .postgres .fail L s = (s, some .dbError) := rfl

/-- The fixed SQLite driver has the same property. -/
theorem fixed_no_write_on_error (L : Nat) (s : MigState) :
    up .sqliteFixed .fail L s = (s, some .dbError) := rfl

/-- The property asked of A6: "a failed `Version()` read never leads to a
dirty write that blocks the next start". It holds for a driver exactly when
the failed read leaves the state unchanged. -/
def SafeOnReadError (d : Driver) : Prop :=
  ∀ L s, (up d .fail L s).1 = s

theorem safe_postgres : SafeOnReadError .postgres := fun _ _ => rfl
theorem safe_fixed : SafeOnReadError .sqliteFixed := fun _ _ => rfl
theorem unsafe_sqlite : ¬ SafeOnReadError .sqlite := by
  intro h
  have := h latestSQL migrated
  revert this
  decide

/-! ## The normal path

Without read failures the loop does what it should on every driver: any
clean intermediate version, and a fresh database, end at the latest clean
version. This rules out the model itself being too pessimistic. -/

/-- With normal reads, every clean state at version `k ≤ 9` whose DDL matches
the recorded version migrates to the clean latest state. -/
theorem up_normal_clean :
    ∀ d : Driver, ∀ k : Fin 10,
      up d .normal latestSQL ⟨some (k.val, false), k.val⟩ = (migrated, none) := by
  intro d
  cases d <;> decide

/-- A fresh database (no row, no DDL) also migrates cleanly. -/
theorem up_fresh (d : Driver) : up d .normal latestSQL ⟨none, 0⟩ = (migrated, none) := by
  cases d <;> decide

/-! ## kvdb version gate

kvdb has no migrate loop on upgrade between these releases. Its gate refuses
only a stored version above the binary's latest, and the latest versions
did not change between OLD and NEW, so the gate passes in both directions
and no migration rewrites OLD rows. `Accounts.upgrade_old_new_lf` relies on
this. -/

/-- `walletdb/migration.Upgrade` (`walletdb/migration/manager.go:105-150`):
a stored version above the binary's latest is `ErrReversion`. -/
def kvdbGate (stored latest : Nat) : Res Unit :=
  if stored > latest then .err .reversion else .ok ()

/-- Latest waddrmgr and wtxmgr versions: 8 and 2 in both OLD and NEW
(`waddrmgr/migrations.go:35`, `wtxmgr/migrations.go:18`, identical at
`v0.18.1` and master). -/
def oldVersions : Nat × Nat := (8, 2)
def newVersions : Nat × Nat := (8, 2)

/-- Downgrading NEW to OLD passes the gate for both namespaces, and NEW opening
an OLD database runs no migration, so it does not rewrite OLD rows. -/
theorem kvdbGate_same :
    kvdbGate newVersions.1 oldVersions.1 = .ok () ∧
    kvdbGate newVersions.2 oldVersions.2 = .ok () ∧
    oldVersions = newVersions := by
  decide

end Formal.Migration
