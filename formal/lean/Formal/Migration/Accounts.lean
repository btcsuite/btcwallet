import Formal.Migration.Basic
/-!
# Account facts across backends and releases

An imported account carries two facts that PSBT signing depends on: the
master key fingerprint, and the account number. This file models how each
writer stores them and how each reader reports them, on kvdb at OLD, NEW and
LF and on SQL. It is the home of three findings:

* **S1** (#1628, fixed by #1630 and ADR 0021). OLD stored a fingerprint of 0
  for lnd remote-signer imports. NEW reads a native 0 with no side-bucket
  entry as "no fingerprint", so the upgraded wallet cannot build derivation
  info for those coins.
* **L1** (unfiled). The meaning of the `Account` field in a derivation path
  changed from the hardened child index to the plain account number, which
  changes lnd's key family for every account.
* **D1** (unfiled). On kvdb, a child address of a derived account without a
  fingerprint side-bucket entry reports fingerprint 0, while the account
  itself reports the wallet's root fingerprint.

The approach is the same throughout. Each writer is a function from the
caller's intent to a storage layout (`KvFp`), and each reader is a function
from layout to the reported fact. Round trip, cross-backend agreement,
upgrade and downgrade are then compositions of a writer from one release
with a reader from another, and each is a short theorem. `Mapping` reuses the
readers for the importer specification, and `Vectors` emits the same
compositions as JSON for the Go tests.
-/
namespace Formal.Migration

/-! ## Master fingerprint

kvdb keeps up to three cells per imported account: the native field in
waddrmgr's watch-only row, NEW's `account-master-fingerprint` side bucket,
and LF's `account-fingerprint-omitted` marker. SQL keeps one nullable
column. The question is what "no fingerprint" looks like in each, since
OLD had no way to express it and wrote 0. -/

/-- The kvdb bytes that decide one imported account's fingerprint.

* `native`: the `masterKeyFingerprint` field of waddrmgr's watch-only row
  (OLD `waddrmgr/db.go:904-937` `serializeWatchOnlyAccountRow`; unchanged on
  NEW).
* `fpBucket`: the raw value under the account's key in the
  `account-master-fingerprint` side bucket (NEW
  `kvdb/accountstore_fingerprints.go:25`), or `none` when no entry exists.
* `omitted`: an entry in LF's `account-fingerprint-omitted` bucket (LF
  `accountstore_fingerprints.go:33-35`). NEW and OLD never write or read it.

The waddrmgr row, the bucket key (`newAccountCreatedAtKey`, scope plus slot)
and the rest of the row are abstracted away: the model is one account. -/
structure KvFp where
  native : Nat
  fpBucket : Option (List Nat)
  omitted : Bool
  deriving DecidableEq, Repr

/-! ### Writers

One function per release, from the caller's optional fingerprint to the
layout it leaves behind. OLD's API took a plain `uint32`, so its writer takes
`Nat`. -/

/-- OLD writer: `ScopedKeyManager.NewAccountWatchingOnly` (OLD
`waddrmgr/scoped_manager.go:1732-1800`) stores the caller's `uint32` in the
row and writes no side bucket. lnd's `createwatchonly` passes
`initMsg.WatchOnlyMasterFingerprint`, which is never set, so 0
(lnd-walletdiff-old `config_builder.go:1723-1727`). -/
def writeOld (fp : Nat) : KvFp := ⟨fp, none, false⟩

/-- NEW writer: `writeWatchOnlyImportedAccount` (NEW
`kvdb/accountstore_createimported.go:555-600`) stores `fp.getD 0` natively
(`:560-563`) and the side-bucket value only when the caller supplied one
(`:587-596`). -/
def writeNew (fp : Option Nat) : KvFp := ⟨fp.getD 0, fp.map enc32, false⟩

/-- LF writer (ADR 0021 section 3): as NEW, plus the omission marker when the
caller supplied no fingerprint (LF `accountstore_createimported.go:587-593`). -/
def writeLF (fp : Option Nat) : KvFp := ⟨fp.getD 0, fp.map enc32, fp.isNone⟩

/-- The rejected ADR 0021 alternative (section 5): an empty value in the
fingerprint bucket marks omission. -/
def writeEmptyMarker (fp : Option Nat) : KvFp :=
  ⟨fp.getD 0, some ((fp.map enc32).getD []), false⟩

/-! ### Readers

The NEW and LF readers differ in one branch: what a native 0 with no
side-bucket entry means. NEW says "absent", LF says "zero, unless the
omission marker is set". That branch is S1. -/

/-- Parse one side-bucket value: four bytes or a width error (NEW
`accountstore_fingerprints.go:90-98`, LF `:131-145`). -/
def readBucket (bs : List Nat) : Res (Option Nat) :=
  match dec32 bs with
  | some v => .ok (some v)
  | none => .err .badWidth

/-- NEW reader: `resolveImportedMasterFingerprint` (NEW
`accountstore_fingerprints.go:106-124`). A missing entry with native zero
reads as nil. -/
def readNew (l : KvFp) : Res (Option Nat) :=
  match l.fpBucket with
  | some bs => readBucket bs
  | none => if l.native ≠ 0 then .ok (some l.native) else .ok none

/-- LF reader: `readAccountMasterFingerprint` then
`resolveImportedMasterFingerprint` (LF `accountstore_fingerprints.go:122-203`):
present wins, the marker means nil, otherwise the native value, zero included. -/
def readLF (l : KvFp) : Res (Option Nat) :=
  match l.fpBucket with
  | some bs => readBucket bs
  | none => if l.omitted then .ok none else .ok (some l.native)

/-- OLD reader: `AccountProperties.MasterKeyFingerprint` is the native field
(OLD `waddrmgr/scoped_manager.go:498, 601`). OLD has no notion of omission,
and `FetchDerivationInfo` emits this value into every PSBT origin (OLD
`wallet/utxos.go:208-232`). -/
def readOld (l : KvFp) : Nat := l.native

/-- SQL writer: `NullableUint32ToSQLInt64` (`internal/db/safecasting.go:116`)
into the nullable `accounts.master_fingerprint` column (`INTEGER` in
`sqlite/migrations/000004_accounts.up.sql:33`, `BIGINT` in
`pg/migrations/000004_accounts.up.sql:33`). -/
def sqlWriteFp (fp : Option Nat) : Option Int := fp.map Int.ofNat

/-- SQL reader: `optionalMasterFingerprint`
(`internal/db/accountstore_accountinfo.go:175-189`). -/
def sqlReadFp : Option Int → Res (Option Nat)
  | none => .ok none
  | some v => if 0 ≤ v ∧ v < U32 then .ok (some v.toNat) else .err .outOfRange

/-! ### (a) Round trips

A release reading back what it wrote itself. These hold on every backend
for every `uint32` fingerprint and for "none", which is the baseline the
cross-release theorems are compared against. -/

theorem readNew_writeNew {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    readNew (writeNew fp) = .ok fp := by
  cases fp with
  | none => rfl
  | some v => simp [readNew, writeNew, readBucket, dec32_enc32 (h v rfl)]

theorem readLF_writeLF {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    readLF (writeLF fp) = .ok fp := by
  cases fp with
  | none => rfl
  | some v => simp [readLF, writeLF, readBucket, dec32_enc32 (h v rfl)]

theorem sql_roundtrip {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    sqlReadFp (sqlWriteFp fp) = .ok fp := by
  cases fp with
  | none => rfl
  | some v =>
    have := h v rfl
    simp [sqlReadFp, sqlWriteFp]
    omega

/-! ### (b) Cross-backend agreement for fresh writes

A wallet created today on kvdb and one created on SQL report the same
fingerprint, and both keep nil distinct from `&0`. -/

theorem cross_new_sql {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    readNew (writeNew fp) = sqlReadFp (sqlWriteFp fp) := by
  rw [readNew_writeNew h, sql_roundtrip h]

theorem cross_lf_sql {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    readLF (writeLF fp) = sqlReadFp (sqlWriteFp fp) := by
  rw [readLF_writeLF h, sql_roundtrip h]

/-! ### (c) Upgrade: OLD rows read by NEW and by LF

What OLD meant by a row is the caller-supplied `uint32`: OLD's API always
took one (`NewAccountWatchingOnly(..., masterKeyFingerprint uint32, ...)`)
and emitted it in PSBT origins. So the intended fact is `some fp`. -/

/-- S1 on NEW: an OLD row reads back as its fingerprint exactly when that
fingerprint is non-zero. -/
theorem upgrade_new_iff (fp : Nat) :
    readNew (writeOld fp) = .ok (some fp) ↔ fp ≠ 0 := by
  by_cases h : fp = 0
  · subst h; decide
  · simp [readNew, writeOld, h]

/-- S1 counterexample: lnd's remote-signer import (fingerprint 0) reads as
absent on NEW, so `derivationForAddressInfo` (NEW
`wallet/address_manager.go:2002-2006`) fails with
`ErrDerivationPathNotFound`. -/
theorem s1_counterexample : readNew (writeOld 0) = .ok none := rfl

/-- ADR 0021 fixes S1: every OLD row reads as what OLD meant. -/
theorem upgrade_lf (fp : Nat) : readLF (writeOld fp) = .ok (some fp) := rfl

/-- ADR 0021 section 6 (documented negative): a nil fingerprint written by
NEW before the marker existed reads as `&0` on LF. -/
theorem lf_reads_new_nil_as_zero : readLF (writeNew none) = .ok (some 0) := rfl

/-- NEW rows with a supplied fingerprint keep it on LF. -/
theorem lf_reads_new_some {v : Nat} (h : v < U32) :
    readLF (writeNew (some v)) = .ok (some v) := by
  simp [readLF, writeNew, readBucket, dec32_enc32 h]

/-- Upgrading OLD to NEW and then to LF: NEW does not rewrite existing rows
(the kvdb version gate is a no-op, see `Formal.Migration.kvdbGate_same`), so
the layout LF sees is the OLD one. -/
theorem upgrade_old_new_lf (fp : Nat) :
    readLF (writeOld fp) = .ok (some fp) := upgrade_lf fp

/-! ### (d) Downgrade: LF layouts read by NEW and by OLD

ADR 0021 must not strand a user who rolls back. LF writes only four-byte
values into the shared bucket and puts the omission in a separate bucket,
so older readers never see a layout they cannot parse. The empty-marker
design that ADR 0021 rejected fails exactly here. -/

/-- Every value LF puts in `account-master-fingerprint` is four bytes wide,
which is the only thing NEW's parser checks. -/
theorem lf_bucket_shape (fp : Option Nat) :
    ∀ bs, (writeLF fp).fpBucket = some bs → bs.length = 4 := by
  intro bs h
  cases fp <;> simp [writeLF] at h
  subst h; rfl

/-- Downgrade LF to NEW: NEW reads exactly what the LF caller wrote. -/
theorem downgrade_lf_to_new {fp : Option Nat} (h : ∀ v, fp = some v → v < U32) :
    readNew (writeLF fp) = .ok fp := by
  cases fp with
  | none => rfl
  | some v => simp [readNew, writeLF, readBucket, dec32_enc32 (h v rfl)]

/-- Downgrade LF to OLD: OLD sees the native value, which is the caller's
fingerprint or 0 for an omitted one, the same value OLD itself wrote for an
lnd import. -/
theorem downgrade_lf_to_old (fp : Option Nat) : readOld (writeLF fp) = fp.getD 0 := rfl

/-- The rejected empty-marker alternative breaks the downgrade: NEW fails on
the account (ADR 0021 section 5). -/
theorem downgrade_empty_marker_breaks :
    readNew (writeEmptyMarker none) = .err .badWidth := rfl

/-- The empty marker would round-trip under an LF-style reader that knew it,
so the counterexample is specific to the downgrade direction. -/
theorem empty_marker_value_is_not_four_bytes :
    (writeEmptyMarker none).fpBucket = some [] := rfl

/-! ## Account number (ADR 0013)

An imported account's number comes from its xpub: depth 3 and a hardened
child index `n + 2^31` mean account `n`. kvdb either stores a declared
number or derives it from the xpub on read; SQL stores what it was given.
The two can disagree at the Store level, but the wallet's import path
(`importAccountParams`) always sends SQL the number kvdb would derive, so
they agree for every import a user can make. The one exception is
admission: kvdb caps declared numbers at `MaxAccountNumber` and SQL does
not. -/

/-- An extended public key, reduced to the two fields the number logic reads:
`Depth()` and the encoded `ChildIndex()`. -/
structure XPub where
  depth : Nat
  child : Nat
  deriving DecidableEq, Repr

/-- `importedAccountOriginNumber` (NEW `kvdb/accountstore_getaccount.go:296-306`). -/
def originNumber (x : XPub) : Option Nat :=
  if x.depth = 3 ∧ H ≤ x.child then some (x.child - H) else none

/-- The keys `validateExtendedPubKey(.., true, ..)` admits for import: depth 3
and a hardened child (ADR 0013 "Account Creation Identity"). -/
def ValidImportXPub (x : XPub) : Prop := x.depth = 3 ∧ H ≤ x.child ∧ x.child < U32

/-- kvdb's stored imported-account number: the declared tail of the
`account-created-at` value (NEW `kvdb/accountstore_timestamps.go:65-96`), or
none for a timestamp-only value. -/
structure KvNum where
  declared : Option Nat
  xpub : XPub
  deriving DecidableEq, Repr

/-- kvdb read: `resolveKVDBAccountNumber` (NEW
`kvdb/accountstore_getaccount.go:280-292`) and, for children,
`readImportedAddressAccountNumber` (NEW `kvdb/addressstore.go:1550-1570`). -/
def kvReadNum (l : KvNum) : Option Nat :=
  match l.declared with
  | some n => some n
  | none => originNumber l.xpub

/-- SQL stores and reads the nullable `account_number` as given
(`sqlite/accountstore_createimported.go:143`). -/
def sqlReadNum (n : Option Nat) : Option Nat := n

/-- Store-level round trip on kvdb holds for declared numbers. -/
theorem kv_num_roundtrip_declared (n : Nat) (x : XPub) :
    kvReadNum ⟨some n, x⟩ = some n := rfl

/-- Store-level counterexample: a numberless import of a depth-3 hardened key
reads back numbered on kvdb and numberless on SQL. Reachable only from direct
Store callers; `importAccountParams` never sends a numberless request to SQL
(see `wallet_number_agree`). -/
theorem store_numberless_diverges :
    kvReadNum ⟨none, ⟨3, H + 5⟩⟩ = some 5 ∧ sqlReadNum none = none := by
  simp [kvReadNum, originNumber, sqlReadNum]

/-! ### Through the wallet

The Store-level divergence above is not reachable from `ImportAccount`.
`importNumber` is the decision `importAccountParams` makes per backend, and
`wallet_number_agree` shows the reported numbers agree whenever kvdb admits
the import. -/

/-- The backends `ManagerConfig.Backend` selects (`wallet/manager_config.go:28-36`). -/
inductive Backend where
  | kvdb | sqlite | postgres
  deriving DecidableEq, Repr

def Backend.isSQL : Backend → Bool
  | .kvdb => false
  | _ => true

/-- `importAccountParams` (`wallet/account_manager.go:1559-1615`): the number
sent to the Store. SQL always keeps the depth-3 index; kvdb keeps it only for
a declared scope and caps it at `MaxAccountNumber`. -/
def importNumber (b : Backend) (scopeGiven : Bool) (x : XPub) : Res (Option Nat) :=
  if scopeGiven || b.isSQL then
    if !b.isSQL && x.child - H > MaxAccountNumber then .err .invalidParam
    else .ok (some (x.child - H))
  else .ok none

/-- What `GetAccount` returns for the account number after a public import. -/
def walletReadNum (b : Backend) (scopeGiven : Bool) (x : XPub) : Res (Option Nat) :=
  match importNumber b scopeGiven x with
  | .ok num => if b.isSQL then .ok (sqlReadNum num) else .ok (kvReadNum ⟨num, x⟩)
  | .err e => .err e

/-- (b) for numbers: whenever kvdb admits a public import, kvdb and SQL report
the same number, the key's hardened index. -/
theorem wallet_number_agree (scopeGiven : Bool) (x : XPub) (hx : ValidImportXPub x)
    (sql : Backend) (hs : sql.isSQL = true)
    (hk : ∀ e, importNumber .kvdb scopeGiven x ≠ .err e) :
    walletReadNum .kvdb scopeGiven x = .ok (some (x.child - H)) ∧
    walletReadNum sql scopeGiven x = .ok (some (x.child - H)) := by
  obtain ⟨hd, hh, _⟩ := hx
  have ho : originNumber x = some (x.child - H) := by simp [originNumber, hd, hh]
  constructor
  · cases scopeGiven with
    | false => simp [walletReadNum, importNumber, Backend.isSQL, kvReadNum, ho]
    | true =>
      have hle : ¬ (MaxAccountNumber < x.child - H) := by
        intro hlt
        apply hk .invalidParam
        simp [importNumber, Backend.isSQL, hlt]
      simp [walletReadNum, importNumber, Backend.isSQL, kvReadNum, hle]
  · cases sql <;> simp_all [walletReadNum, importNumber, Backend.isSQL, sqlReadNum]

/-- Admission counterexample: a declared-scope import of hardened account
2^31 - 1 is rejected on kvdb and accepted on SQL (documented at
`wallet/account_manager.go:1557-1558`). -/
theorem admission_diverges :
    importNumber .kvdb true ⟨3, U32 - 1⟩ = .err .invalidParam ∧
    importNumber .sqlite true ⟨3, U32 - 1⟩ = .ok (some 2147483647) := by
  simp [importNumber, Backend.isSQL, U32_eq, H_eq, Max_eq]

/-! ## (e) L1: the meaning of the derivation `Account` field

OLD's `DerivationPath.Account` held the account key's encoded child index,
so account 0 was `2^31`. NEW's `AddressDerivation.Account` holds the plain
number. The PSBT path is unaffected because NEW adds `2^31` back when it
builds the BIP 32 path. lnd, however, reads the raw field as a key family in
`InternalKeyForAddr`, so its result changes for every account. -/

/-- OLD `DerivationPath.Account` is the account key's encoded child index
(OLD `waddrmgr/scoped_manager.go:795`, `Account: acctKey.ChildIndex()`). -/
def oldDerivAccount (x : XPub) : Nat := x.child

/-- NEW `AddressInfo.Derivation.Account` is the unhardened account number
(`wallet/address_manager.go:425-431`, fed by kvdb `addressstore.go:1491` or
SQL `account_number`). -/
def newDerivAccount (n : Nat) : Nat := n

/-- The third PSBT path element: OLD `FetchDerivationInfo` copies
`derivationPath.Account` (OLD `wallet/utxos.go:228`). -/
def oldPsbtAccountElem (x : XPub) : Nat := oldDerivAccount x

/-- NEW `bip32DerivationFromAddressInfo` adds `HardenedKeyStart`
(`wallet/address_manager.go:2032-2033`). -/
def newPsbtAccountElem (n : Nat) : Nat := newDerivAccount n + H

/-- lnd `InternalKeyForAddr` uses the field directly as a key family
(lnd-walletdiff-old `lnwallet/interface.go:764-768`, lnd-walletdiff-new
`:779-787`). -/
def lndFamily (account : Nat) : Nat := account

/-- The PSBT path is preserved across the change for every derived account
whose key is the hardened child `n`. -/
theorem l1_psbt_path_preserved (n : Nat) :
    oldPsbtAccountElem ⟨3, n + H⟩ = newPsbtAccountElem n := by
  simp only [oldPsbtAccountElem, newPsbtAccountElem, oldDerivAccount, newDerivAccount]

/-- L1: the raw field changed meaning, so the lnd key family differs for every
account. On NEW account 0 maps to family 0 (`KeyFamilyMultiSig`); OLD gave a
family at or above 2^31, which no lnd key family uses. -/
theorem l1_family_differs (n : Nat) :
    lndFamily (oldDerivAccount ⟨3, n + H⟩) ≠ lndFamily (newDerivAccount n) ∧
    H ≤ lndFamily (oldDerivAccount ⟨3, n + H⟩) := by
  simp [lndFamily, oldDerivAccount, newDerivAccount, H_eq]

theorem l1_bip86_default_is_multisig_family :
    lndFamily (newDerivAccount 0) = 0 := rfl

/-! ## D1 candidate: derived-account child fingerprint on kvdb

On kvdb a derived account's children take their fingerprint from the side
bucket or the native row, and default accounts have neither, so they read 0.
The account-level read is overridden with the wallet's root fingerprint, the
address-level read is not. SQL stores the root on the account row, so it
has no gap. The theorem states the disagreement; the conformance test
`TestLeanDerivedChildFingerprint` confirms it against the Go code. -/

/-- kvdb derived child fingerprint: the side-bucket value, else the native
row value, reported as known (`resolveChildMasterFingerprint`, NEW
`kvdb/addressstore.go:1523-1546`). Default rows carry no fingerprint field
(OLD and NEW `waddrmgr/db.go` `dbDefaultAccountRow`), so native is 0, and only
`CreateDerivedAccount` writes the side bucket
(`kvdb/accountstore_createderived.go:306`). -/
def kvDerivedChildFp (side : Option Nat) (native : Nat) : Option Nat :=
  some (side.getD native)

/-- The account-level read is overwritten with the wallet's root fingerprint
(`canonicalStoreAccountInfo`, `wallet/account_manager.go:468-482`); the
address-level read is not (`addressInfoFromStoreAddress`,
`wallet/address_manager.go:419-431`). -/
def walletDerivedAccountFp (root : Nat) : Option Nat := some root

/-- For an account created at wallet creation (no side entry), kvdb children
report `&0` while the account reports the root fingerprint. SQL stores the
root fingerprint on the account row. Needs a Go check (see the conformance
test). -/
theorem d1_child_vs_account {root : Nat} (h : root ≠ 0) :
    kvDerivedChildFp none 0 ≠ walletDerivedAccountFp root := by
  simp [kvDerivedChildFp, walletDerivedAccountFp]
  omega

end Formal.Migration
