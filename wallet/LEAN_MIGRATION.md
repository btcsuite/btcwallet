# Lean migration conformance

These tests replay vectors from a Lean model of how wallet facts are stored
and moved across backends against the real stores. The model lives on the
`formal-models` branch under `formal/lean/Formal/Migration/` and covers four
things:

- how the kvdb store writes and reads an account's master key fingerprint in
  each version (v0.18.1, v0.19.0 and ADR 0021), including the legacy zero
  that remote-signer watch-only wallets carry;
- account numbering and nil versus zero fingerprints on kvdb, SQLite and
  PostgreSQL;
- a kvdb-to-SQL importer, as small pure functions an implementation can
  refine (`ResolveImportedFingerprint`, `MapAccount`, `MapTxStatus`);
- golang-migrate's `Up` loop on SQLite when the `Version()` read fails.

None of the expected values are written by hand. The model evaluates its own
writers, readers and mappings on sample inputs and prints them as JSON, which
is checked in as `wallet/testdata/lean_migration_vectors.json`.

## The tests

| Test | File | What it replays |
|---|---|---|
| `TestLeanFingerprintReaders` | `wallet/internal/db/kvdb/lean_fingerprint_conformance_test.go` | writes each modelled kvdb layout byte for byte, then compares the Store's account and child reads with the model reader |
| `TestLeanFingerprintWriter` | same | checks that the Store's imported-account writer produces the modelled layout |
| `TestLeanMappingCandidates` | `wallet/internal/db/kvdb/lean_mapping_candidates_test.go` | the Go importer candidates against the mapping vectors |
| `TestLeanMigrateVersionReadFailure` | `wallet/internal/sql/sqlite/lean_migrate_conformance_test.go` | a failed `Version()` read, the dirty row it leaves and the blocked restart |
| `TestLeanAccountNumberConformance`, `TestLeanFingerprintCrossBackend`, `TestLeanDerivedChildFingerprint` | `wallet/lean_migration_conformance_test.go` | account numbers and nil versus zero fingerprints on every backend |

## Running them

```shell
go test ./wallet ./wallet/internal/db/kvdb ./wallet/internal/sql/sqlite \
	-run Lean
```

Set `LEAN_PG_DSN` to a PostgreSQL connection string to add the PostgreSQL
backend; without it those subtests skip. The fingerprint tests default to
the model's ADR 0021 reader (`LEAN_FP_RULE=lf`), which is what master
implements since btcwallet#1630. `LEAN_FP_RULE=new` checks a v0.19.0 tree.

To regenerate the vectors, on the `formal-models` branch:

```shell
cd formal/lean
lake build && lake env lean --run scripts/EmitMigrationVectors.lean \
	> ../../wallet/testdata/lean_migration_vectors.json
```

## What it found

On v0.19.0 the vectors reproduced three findings, all since fixed on
master:

- S1: v0.19.0 read a legacy zero imported fingerprint as unknown, so a
  remote-signer watch-only wallet created by v0.18.1 could not derive
  signing info for its own coins (btcwallet#1628, fixed by btcwallet#1630
  with ADR 0021).
- D1: on kvdb, children of seed-derived accounts reported a master
  fingerprint of zero while the account reported the real root;
  `TestLeanDerivedChildFingerprint` failed on kvdb only (fixed by
  btcwallet#1634).
- A6: the `lightninglabs/migrate` SQLite driver maps any `Version()` error
  to `NilVersion`, and `Up` then writes version 1 as dirty, so the wallet
  won't open until the table is repaired by hand. The fix belongs in the
  fork, and the test pins today's behaviour so the fix shows up as a change.

On current master every test passes on kvdb and SQLite. The model also
specifies an importer that does not exist yet; the candidates are there so
that whoever writes one has a checked reference.
