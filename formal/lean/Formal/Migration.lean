import Formal.Migration.Basic
import Formal.Migration.Accounts
import Formal.Migration.MigrateDriver
import Formal.Migration.Mapping
import Formal.Migration.Vectors
import Formal.Migration.Axioms
/-!
# The migration lane

These modules model one wallet's facts as kvdb, SQLite and PostgreSQL store
them, and as v0.18.1 (OLD), v0.19.0 (NEW) and the ADR 0021 branch (LF) write
and read them. The question is whether a fact written by one backend or
release reads back the same under every other one. Reading order:

1. `Basic`: sealed constants, the error type, and the four-byte encoding.
2. `Accounts`: the imported-account fingerprint (S1), the account number,
   the derivation `Account` field (L1) and derived-child fingerprints (D1).
3. `MigrateDriver`: golang-migrate's version bookkeeping on each SQL driver
   (A6) and the kvdb version gate.
4. `Mapping`: the reference kvdb to SQL importer that no Go code implements
   yet, with what it preserves and what it drops.
5. `Vectors`: the JSON test vectors the Go conformance tests replay.
6. `Axioms`: the axiom audit.

`Formal/Migration/README.md` maps every definition to its Go source, and
`formal/README.md` places the lane in the larger set of models.
-/
