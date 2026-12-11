/-
Shared vocabulary for the storage-backend and upgrade model.

Paths: NEW = btcwallet master (v0.19.0, `be578bdda`; `origin/master`
`d3ee80dec` only bumps neutrino), LF = `.worktrees/legacy-fingerprint`
(ADR 0021, commit `8390148ec`), OLD = tag `v0.18.1`.

Integers that are `uint32` in Go are `Nat` here. Every theorem that needs the
`uint32` range states it as a hypothesis `n < U32`.
-/
namespace Formal.Migration

/-- A natural-number constant the kernel cannot unfold. Large literals such as
2^31 next to a free variable (`x - H`) make the kernel recurse once per unit
when it unfolds `Nat.sub`, so each constant is sealed behind `opaque` and
exposed through an equation lemma (the `irreducible_def` pattern). The
compiler still evaluates it, so vectors compute. -/
structure Sealed (n : Nat) where
  val : Nat
  eq : val = n

opaque sealedH : Sealed 2147483648 := ⟨2147483648, rfl⟩
opaque sealedU32 : Sealed 4294967296 := ⟨4294967296, rfl⟩
opaque sealedMax : Sealed 2147483646 := ⟨2147483646, rfl⟩

/-- `hdkeychain.HardenedKeyStart` (2^31). -/
def H : Nat := sealedH.val

/-- The size of the `uint32` domain (2^32). -/
def U32 : Nat := sealedU32.val

/-- `db.MaxAccountNumber` (`math.MaxInt32 - 1`, ADR 0013 section 2), one
below `waddrmgr.ImportedAddrAccount`. -/
def MaxAccountNumber : Nat := sealedMax.val

theorem H_eq : H = 2147483648 := sealedH.eq
theorem U32_eq : U32 = 4294967296 := sealedU32.eq
theorem Max_eq : MaxAccountNumber = 2147483646 := sealedMax.eq

/-- The ways a modeled read or write can fail. Each constructor names the Go
error it stands for. -/
inductive Err where
  /-- `errMasterFingerprintUnexpectedSize` (kvdb
  `accountstore_fingerprints.go:36`, NEW). -/
  | badWidth
  /-- `Int64ToUint32` range failure on an SQL `BIGINT` read
  (`accountstore_accountinfo.go:180`). -/
  | outOfRange
  /-- `ErrInvalidParam` from `importAccountParams`
  (`wallet/account_manager.go:1609-1613`). -/
  | invalidParam
  /-- `ErrDirty` from golang-migrate `Up` (`migrate.go:300-302`). -/
  | dirty
  /-- Any database error surfaced instead of being masked. -/
  | dbError
  /-- A non-idempotent DDL statement ran twice (`000001_wallets.up.sql:3-4`
  says the migrations intentionally fail loudly in that case). -/
  | ddlExists
  /-- `walletdb/migration.ErrReversion` (`walletdb/migration/manager.go:124`). -/
  | reversion
  deriving DecidableEq, Repr

/-- A read or write result. `Except` has no `DecidableEq` instance in core,
so the model uses its own sum type and proves concrete facts by `decide`. -/
inductive Res (α : Type) where
  | ok (a : α)
  | err (e : Err)
  deriving DecidableEq, Repr

/-- Big-endian four-byte encoding, as `binary.BigEndian.PutUint32`. -/
def enc32 (n : Nat) : List Nat :=
  [n / 16777216 % 256, n / 65536 % 256, n / 256 % 256, n % 256]

/-- Big-endian decoding of exactly four bytes, as the width check plus
`binary.BigEndian.Uint32`. Any other length is a width error. -/
def dec32 : List Nat → Option Nat
  | [a, b, c, d] => some (a * 16777216 + b * 65536 + c * 256 + d)
  | _ => none

theorem dec32_enc32 {n : Nat} (h : n < U32) : dec32 (enc32 n) = some n := by
  rw [U32_eq] at h
  simp only [dec32, enc32, Option.some.injEq]
  omega

theorem enc32_length (n : Nat) : (enc32 n).length = 4 := rfl

end Formal.Migration
