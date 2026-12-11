# Lean model: wallet facts across storage backends and releases

This model covers the "legacy data and upgrade compatibility" bug class: one
set of wallet facts should read back the same under every backend (kvdb,
SQLite, PostgreSQL) and across upgrade and downgrade between v0.18.1, v0.19.0
and the ADR 0021 branch. Each rule is transcribed from Go with a file:line
citation in its docstring. Theorems either prove the property or give the
exact counterexample. `scripts/EmitMigrationVectors.lean` prints JSON vectors
that Go tests replay against the real stores.

Build and emit (from `formal/lean`):

```
lake build
lake env lean --run scripts/EmitMigrationVectors.lean > vectors.json
```

Lean 4.36.0, core only. Mathlib is not used: no proof needs it, and adding it
to the shared `lakefile.toml` would make every user of this tree fetch it.
Perennial is not used. `Formal/Migration/Axioms.lean` prints the axioms of
every theorem: only `propext`, `Quot.sound` and, for `l1_family_differs`,
`Classical.choice`. There is no `sorry`.

Paths: NEW = btcwallet master (`be578bdda`, v0.19.0; `origin/master`
`d3ee80dec` changes only neutrino), LF = `legacy-fingerprint` branch
(`a54279b76`, ADR 0021), OLD = tag `v0.18.1`, M = the golang-migrate fork
`lightninglabs/migrate/v4@v4.18.2-9023d66a-fork-pr-2.0.20251211093704-71c1eef09789`
(`go.mod:151-152`).

## Inventory: what moves data between backends and versions

- **No kvdb to SQL importer exists.** The backend is fixed when a `Manager`
  is created (`wallet/manager_config.go:41-59`). kvdb is marked deprecated
  "after kvdb wallet migration" (`wallet/manager_kvdb.go:22`,
  `wallet/internal/db/kvdb/driver.go:40`), but no code reads kvdb data into
  a SQL store. `Mapping.lean` is therefore a specification for a future
  importer, not a model of existing code.
- **kvdb in-place upgrade.** `kvdb/lifecycle.go:97` runs
  `walletdb/migration.Upgrade` for waddrmgr and wtxmgr. Their latest
  versions are 8 and 2 at both v0.18.1 and master, so an upgrade runs no
  migration and a downgrade passes the reversion gate. v0.19.0 only adds
  side buckets: `account-master-fingerprint`, `account-created-at` (with an
  optional declared-number tail) and `db-tx-status`. LF adds
  `account-fingerprint-omitted`.
- **SQL schema migrations.** Nine embedded migrations per backend
  (`internal/sql/{sqlite,pg}/migrations/000001..000009`), applied with M's
  `Up()` from `ApplyMigrations` on every store open
  (`internal/db/sqlite/store.go:104`).

## Lean definition to Go code

| Lean | Go |
|---|---|
| `KvFp` | waddrmgr watch-only row fingerprint (OLD `waddrmgr/db.go:904-937`), NEW side bucket (`kvdb/accountstore_fingerprints.go:25`), LF omission bucket (LF `accountstore_fingerprints.go:33-35`) |
| `writeOld` | OLD `ScopedKeyManager.NewAccountWatchingOnly` (`waddrmgr/scoped_manager.go:1732-1800`); lnd `createwatchonly` passes 0 (lnd-walletdiff-old `config_builder.go:1723-1727`) |
| `writeNew` / `writeLF` | `writeWatchOnlyImportedAccount`, NEW and LF `kvdb/accountstore_createimported.go:555-600` |
| `writeEmptyMarker` | ADR 0021 section 5, rejected alternative |
| `readNew` / `readLF` | `resolveImportedMasterFingerprint`, NEW `accountstore_fingerprints.go:106-124`, LF `:122-203` |
| `readOld` | OLD `AccountProperties.MasterKeyFingerprint` (`waddrmgr/scoped_manager.go:498, 601`), emitted by OLD `FetchDerivationInfo` (`wallet/utxos.go:208-232`) |
| `sqlWriteFp` / `sqlReadFp` | `NullableUint32ToSQLInt64` (`internal/db/safecasting.go:116`), `optionalMasterFingerprint` (`internal/db/accountstore_accountinfo.go:175-189`) |
| `originNumber`, `kvReadNum` | `importedAccountOriginNumber`, `resolveKVDBAccountNumber` (`kvdb/accountstore_getaccount.go:280-306`), `readAccountCreatedAt` (`kvdb/accountstore_timestamps.go:98-136`) |
| `importNumber`, `walletReadNum` | `importAccountParams` (`wallet/account_manager.go:1559-1615`) |
| `oldDerivAccount`, `newDerivAccount`, `lndFamily` | OLD `scoped_manager.go:795`; NEW `wallet/address_manager.go:425-431, 2032-2033`; lnd `lnwallet/interface.go` `InternalKeyForAddr` (old `:764-768`, new `:779-787`) |
| `kvDerivedChildFp`, `walletDerivedAccountFp` | `resolveChildMasterFingerprint` (`kvdb/addressstore.go:1523-1546`), `canonicalStoreAccountInfo` (`wallet/account_manager.go:468-482`) |
| `version`, `setVersion`, `runOne`, `pending`, `up` | M `database/sqlite/sqlite.go:231-269`, `database/postgres/postgres.go:390-408`, `migrate.go:290-309, 557-650, 748-818` |
| `kvdbGate` | `walletdb/migration/manager.go:105-150` |
| `mapTxStatus`, `kvReadStatus` | `kvdb/txstore.go:942-1005`, codes in `internal/db/data_types.go:1073-1107` |
| `kvLabelOk` / `sqlLabelOk` | `wtxmgr/tx.go:26-27`, `wtxmgr/deprecated.go:23` / `sqlite/migrations/000006_transactions.up.sql:66`; wallet gate `wallet/tx_writer.go:15-25` |
| `mapLease`, `kvListLeased` | `sqlite/migrations/000009_utxo_leases.up.sql:20-24`; `kvdb/utxostore.go:493-519` |

## Abstractions

Each item is something the model leaves out or simplifies, and the code it
stands for.

- One account at a time. The waddrmgr bucket tree, row keys
  (`newAccountCreatedAtKey`, scope plus slot), names, address schemas,
  timestamps and `no_chain_sync` are not modeled. Fingerprint theorems are
  about one account's three storage cells.
- An extended key is `(Depth, ChildIndex)` (`XPub`). Key bytes, network
  version and chain code are not modeled. `ValidImportXPub` stands for
  `validateExtendedPubKey(.., true, ..)`.
- `uint32` and `int64` are `Nat` and `Int` with explicit range hypotheses.
  `H`, `U32` and `MaxAccountNumber` are sealed constants with equation
  lemmas, so the kernel never unfolds 2^31 against a variable.
- Bytes are `Nat` lists. `dec32` checks only length, as Go does.
- `Res` replaces Go's `(value, error)`. Error identity is by constructor
  (`Err`), each naming the Go error it stands for.
- The migrate driver: `schema_migrations` is one optional row, the database
  DDL is "migrations `1..schema` applied", and DDL fails exactly when the
  target version is already applied (the migrations are non-idempotent by
  design, `000001_wallets.up.sql:3-4`). Locking, `Force`, `Down`, `Steps`,
  programmatic migrations and source errors are not modeled. A failed
  `Version()` read is an oracle input (`ReadOutcome.fail`); the model does
  not say what causes it.
- Transactions are `(txid, block, status entry, label)`. Inputs, outputs,
  serialized bytes, credits-per-output and replacement edges are not
  modeled. Labels are lists of UTF-8 character widths.
- Credits are `(outpoint, value, spent)`, leases `(outpoint, lock ID,
  expiry)`. Expiry filtering is assumed equal on both sides and is not
  modeled.
- The importer is a set of keyed upserts over a functional table
  (`Table`, `upsert`, `importAll`). Transactions and crash semantics are
  modeled as "a prefix committed".
- Derived accounts: the wallet's root fingerprint is a parameter `root`
  standing for `w.masterFingerprint`.

## Theorems

All proved; "counterexample" means the theorem states the failure.

Fingerprint (`Accounts.lean`):

| Theorem | Statement |
|---|---|
| `readNew_writeNew`, `readLF_writeLF`, `sql_roundtrip` | (a) Round trip is the identity for fresh writes on NEW kvdb, LF kvdb and SQL. |
| `cross_new_sql`, `cross_lf_sql` | (b) For fresh writes, kvdb and SQL report the same fingerprint, nil distinct from `&0`. |
| `upgrade_new_iff`, `s1_counterexample` | (c) **S1**: an OLD row reads correctly on NEW exactly when its fingerprint is non-zero; lnd's zero reads as nil. |
| `upgrade_lf`, `upgrade_old_new_lf` | (c) ADR 0021 reads every OLD row as OLD meant, including after a pass through NEW. |
| `lf_reads_new_nil_as_zero`, `lf_reads_new_some` | (c) ADR 0021's documented negative: a nil written by NEW reads as `&0` on LF; supplied values survive. |
| `lf_bucket_shape`, `downgrade_lf_to_new`, `downgrade_lf_to_old` | (d) LF only writes four-byte values, NEW reads every LF layout as written, OLD sees the caller's value or 0. |
| `downgrade_empty_marker_breaks` | (d) Counterexample: the empty-marker alternative makes NEW fail on the account. |

Account number and L1 (`Accounts.lean`):

| Theorem | Statement |
|---|---|
| `kv_num_roundtrip_declared` | Declared numbers round-trip on kvdb. |
| `store_numberless_diverges` | Counterexample at the Store level: a numberless depth-3 import reads numbered on kvdb, NULL on SQL. Not reachable from `ImportAccount`. |
| `wallet_number_agree` | (b) For every public import kvdb admits, kvdb and SQL report the key's hardened index. |
| `admission_diverges` | Counterexample: declared-scope import of account 2^31 - 1 fails on kvdb, succeeds on SQL (documented at `account_manager.go:1557-1558`). |
| `l1_psbt_path_preserved` | (e) The PSBT path element (`Account + H` on NEW, raw `ChildIndex` on OLD) is unchanged. |
| `l1_family_differs`, `l1_bip86_default_is_multisig_family` | (e) **L1**: the raw `Account` field changed from `n + 2^31` to `n`, so lnd's `InternalKeyForAddr` family changes; account 0 becomes family 0. |
| `d1_child_vs_account` | **D1 (new)**: a kvdb child of an account without a side-bucket entry reports `&0`, the account reports the root. |

Migration bookkeeping (`MigrateDriver.lean`):

| Theorem | Statement |
|---|---|
| `a6_counterexample` | (f) **A6**: one failed `Version()` read on SQLite turns a migrated database into `(1, dirty)`, and the next start returns `ErrDirty`. |
| `a6_general` | (f) The same for every database with at least one migration applied and any source length. |
| `unsafe_sqlite`, `safe_postgres`, `safe_fixed` | (f) "A failed `Version()` read never writes" fails for the SQLite driver, holds for PostgreSQL and for a SQLite driver that only maps no-rows to `NilVersion`. |
| `up_normal_clean`, `up_fresh` | With normal reads, every clean version `0..9` and a fresh database migrate to clean version 9 on all drivers. |
| `kvdbGate_same` | The kvdb version gate passes in both directions between OLD and NEW. |

Importer specification (`Mapping.lean`):

| Theorem | Statement |
|---|---|
| `mapAccount_facts`, `mapAccount_total` | Account observables (scope, name, provenance, number, fingerprint) are preserved, and the mapping fails only where the kvdb read fails. |
| `mapAccount_drops` | What is dropped: the waddrmgr slot of imported accounts and a native fingerprint shadowed by a side-bucket value. |
| `s1_migration` | Counterexample: an importer using NEW's rule writes `NULL` for lnd's legacy zero; ADR 0021's rule writes 0. |
| `mapTx_history`, `mapTxStatus_preserves` | Tx history (txid, block, status, label) is preserved. |
| `kv_label_fits_sql`, `sql_label_not_kv` | Every kvdb label fits SQL; the converse fails (500 two-byte characters), which the byte-counting wallet gate avoids. |
| `downgrade_status_pending_differs` | A `Pending` status reads as published on OLD; only Store callers write `Pending`. |
| `mapCredits_utxos`, `mapCredits_balance` | UTXO set and balance are preserved. |
| `import_inv0`, `import_confirmed_exact` (`Formal/Wallet/Import.lean`) | The wallet lane's extension of `mapTx` and `mapCredits` to full records: the imported store keeps `Inv0` and confirmed exactness. |
| `mapLeases_observable` | Leases on non-UTXO outpoints are dropped (foreign key), and `ListLeasedOutputs` is unchanged because NEW kvdb already hides them. |
| `import_idempotent`, `resume_rerun`, `resume_from_cursor` | Importing twice equals once; a crash after any prefix followed by a full re-run, or by the remaining suffix when keys are unique, gives the uninterrupted result. |

## Goose-translatable candidates

The importer functions an implementation should refine, in plain structs
with no interfaces. They are implemented and checked against the vectors in
`wallet/internal/db/kvdb/lean_mapping_candidates_test.go` on branch
`lean-migration-conformance`.

```go
type KvdbFpLayout struct {
	Native     uint32
	HasBucket  bool
	BucketData []byte
	Omitted    bool
}

type KvdbAccountRecord struct {
	Purpose, Coin, Slot  uint32
	Name                 string
	Imported             bool
	Fp                   KvdbFpLayout
	HasDeclared          bool
	Declared             uint32
	XPubDepth            uint8
	XPubChild            uint32
}

type SQLAccountRow struct {
	Purpose, Coin        uint32
	Name                 string
	IsDerived            bool
	HasAccountNumber     bool
	AccountNumber        uint32
	HasMasterFingerprint bool
	MasterFingerprint    uint32
}

func ResolveImportedFingerprint(l KvdbFpLayout, lf bool) (fp uint32, known, ok bool)
func MapAccount(r KvdbAccountRecord, root uint32, lf bool) (SQLAccountRow, bool)
func MapTxStatus(hasEntry bool, entry uint8) (uint8, bool)
```

`MapCredits`, `MapLease` and `MapTx` are specified in `Mapping.lean` and not
yet written in Go.

## Conformance results

Branch `lean-migration-conformance` (from `origin/master` `d3ee80dec`) holds
the vectors (`wallet/testdata/lean_migration_vectors.json`) and the tests.
The LF run copies the same files onto `a54279b76` and sets
`LEAN_FP_RULE=lf`. PostgreSQL runs with `LEAN_PG_DSN` set to a local
`postgres:16-alpine`.

| Test | master | LF |
|---|---|---|
| `TestLeanFingerprintReaders` (15 layouts, kvdb) | pass, matches `readNew` (S1 reproduced, LF layouts readable, empty marker fails) | pass, matches `readLF` |
| `TestLeanFingerprintWriter` (kvdb) | pass, matches `writeNew` | pass, matches `writeLF` |
| `TestLeanAccountNumberConformance` (30 vectors) | pass on kvdb, SQLite, PostgreSQL | pass |
| `TestLeanFingerprintCrossBackend` | pass on kvdb, SQLite, PostgreSQL | pass |
| `TestLeanDerivedChildFingerprint` | **fails on kvdb** (D1), passes on SQLite and PostgreSQL | same |
| `TestLeanMigrateVersionReadFailure` (SQLite) | pass, matches `a6_counterexample` | pass |
| `TestLeanMappingCandidates` | pass | pass |
