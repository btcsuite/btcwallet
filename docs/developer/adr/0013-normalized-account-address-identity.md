# ADR 0013: Normalized Account and Address Identity

## 1. Context

The SQL wallet store originally modeled account and address variants by mixing
shared identity columns with nullable subtype columns:

- `accounts.account_number` was nullable so imported xpub accounts could live in
  the same table as wallet-derived BIP44 accounts.
- `addresses.account_id` was required, so raw imported addresses had to live
  under a reserved account named `imported` even though they are not account
  children in the HD derivation tree.
- `addresses.address_branch` and `addresses.address_index` were nullable so
  raw imports could live beside derived addresses.

That shape caused the store to carry fake identity. Imported xpub accounts could
be accidentally interpreted as account number `0`, and raw imported addresses
looked like members of an account solely because SQL needed a non-null
`account_id`.

The recovery follow-up needs immutable SQL identity for imported xpub scan
horizons. Account names and nullable account numbers are not suitable for that
purpose: names can be renamed, and unnumbered caller-supplied XPub accounts do
not have account numbers.

The word "imported" is overloaded across wallet layers. A wallet may be
imported from a seed while its accounts remain derivable from that seed. An
account XPub may be imported while its child addresses remain derivable from
the XPub. A raw script or public-key address import is not derivable at all.
The SQL schema therefore keeps account-key provenance separate from whether an
address row has derivation identity.

## 2. Decision

Normalize account and address identity around real persisted identity only:

| Case | Parent | Number | Child path |
| --- | --- | --- | --- |
| Wallet-root-derived account | `accounts` row | `0 .. db.MaxAccountNumber` | N/A |
| Caller-supplied XPub, unnumbered | `accounts` row | none (`account_number IS NULL`) | N/A |
| Caller-supplied XPub, numbered | `accounts` row | `0 .. math.MaxInt32` | N/A |
| Root-derived child address | root account | `0 .. db.MaxAccountNumber` | branch/index |
| Unnumbered-XPub child address | caller-supplied account | none | branch/index |
| Numbered-XPub child address | caller-supplied account | `0 .. math.MaxInt32` | branch/index |
| Raw imported address | none | none | none; no scope |

Here `db.MaxAccountNumber` is `math.MaxInt32 - 1` (`2,147,483,646`), leaving one
slot reserved for `waddrmgr.ImportedAddrAccount` (`2,147,483,647`). Imported
account origins cover the full 31-bit pre-hardening index range
`0 .. math.MaxInt32` (`0` to `2,147,483,647`), where the upper bound corresponds
to encoded hardened child `0xffffffff`.

The SQL primitive is `is_derived` rather than `is_imported`. An imported-xpub
child address is imported from a user perspective, but it is still derived from
an account xpub and has branch/index path facts. A raw imported address is not
derived from an account and has no scope or path facts.

The address `is_derived` boolean describes row shape only. Account
`is_derived` has the narrower meaning "the account XPub was derived from this
wallet's private root." It is an immutable custody/provenance fact and does not
say whether child addresses can be derived: all three account shapes derive
branch and address children from an account XPub.

### Accounts

`accounts` is the stable account identity table. It holds wallet, scope, name,
account-level public key, master fingerprint, next external/internal derivation
indexes, an `is_derived` provenance bit, and a nullable `account_number`.

Wallet-root-derived accounts set `is_derived` (`TRUE`) and require a non-null
account number in `0 .. db.MaxAccountNumber` (`2147483646`, reserving
`2147483647` for `waddrmgr.ImportedAddrAccount`). Imported XPub accounts clear
`is_derived` (`FALSE`) because the wallet did not derive their account key. On
SQLite and PostgreSQL, public `ImportAccount` always extracts and stores the
depth-3 hardened account index (`0 .. hdkeychain.HardenedKeyStart - 1`, up to
`2147483647` / child `0xffffffff`) in `account_number` regardless of whether
`Scope` is inferred or explicit, while the lower-level SQL Store request
(`CreateImportedAccountParams`) keeps `AccountNumber` nullable (`NULL` valid for
numberless Store imports). Raw SQL imports remain accountless with no
`accounts` row.

There is no `derived_accounts` table. `(scope_id, account_number)` uniqueness
applies strictly to derived accounts (`is_derived = TRUE`). Multiple imported
XPub accounts in the same scope can share an `account_number` with each other
and with local derived accounts, while remaining unique per wallet/scope by
`account_name` and XPub identity (`CheckAccountIdentity`).

Any SQL query or in-memory numeric selector that resolves by `(scope,
account_number)`—including `NewAccountSelectorByNumber`, `GetAccountSecret`,
numeric `RenameAccount`, `Balance`, `ListUTXOs`, `NewDerivedAddress`, and SQL
derived `Rescan` targets—must filter `is_derived = TRUE` (or
`!info.IsImported`). Imported and watch-only (`ModeShell`) accounts are
selected by `(scope, name)` via `NewAccountSelectorByName`, including targeted
rescans through `Controller.Rescan([]AccountSelector)`. The internal account
ID remains a Store identity for all account shapes and is not a portable
public identifier.

Account provenance, account-number presence and value, master-fingerprint
presence and value, scope, effective address schema, `NoChainSync`, and XPub
are immutable after creation. Account names remain mutable, scope-unique
display and lookup metadata. SQL row IDs and kvdb adapter account numbers never
cross the Store boundary as semantic identity.

#### Account Creation Identity

Whether the account key was imported and whether its account number is known
are separate facts. The supported account shapes are:

| Source | Account custody | Account key | Number | Fingerprint |
| --- | --- | --- | --- | --- |
| Generated seed | spendable | wallet-derived | required | computed |
| Imported private root | spendable | wallet-derived | required | computed |
| Imported XPub, unnumbered | watch-only | imported | absent | optional |
| Imported XPub, numbered | watch-only | imported | required | optional |

The persisted `is_derived` fact and public `IsImported` result distinguish a
wallet-derived account key from an imported account key. An optional account
number distinguishes numberless imports from imports with a known number.
Accounts derived from an imported private wallet root remain wallet-derived.

For a numbered import, the caller declares purpose and coin type and may
supply the master fingerprint; the account number comes from the XPub's
hardened child index.
The wallet validates the key's network, depth and hardened account child. It
cannot authenticate the hardened purpose or coin ancestors or the supplied
fingerprint. `ImportAccountParams.MasterKeyFingerprint` uses the wallet-owned
`*MasterFingerprint`: SQL preserves nil as absent and a non-nil zero as a
valid supplied fingerprint. The BIP32 fingerprint is a four-byte hash prefix
and can be all zero, so it cannot also represent omission. Legacy kvdb persists
caller-supplied imported fingerprints in its side bucket so omitted
fingerprints read back as nil and explicit zero reads back as `&0` on both
account and child paths, matching SQL.
Wallet-derived accounts use the wallet-computed fingerprint.

#### Account Creation Requests

`NewAccountParams` retains the name, scope, optional account number, address
schema and `NoChainSync` inputs for deriving an account from the wallet seed.
Existing account XPubs are imported through `ImportAccount`.

KVDB root-derived creation supports exact account numbers through its existing
scoped managers. Exact writes advance the native account cursor without
consuming lower holes or replacing occupied account keys. Creating a missing
scope uses the native coin-type keys and default account zero; a request for
zero reuses that newly created default, while a nonzero request retains it.
Sequential KVDB creation continues to require an existing scope.

`NoChainSync` remains a SQL policy. KVDB ignores it and always reports false,
including for exact root-derived accounts. Derived KVDB children use the
account's persisted root fingerprint when available, with the native fallback
retained for legacy metadata. Imported KVDB accounts record optional
fingerprint presence in the side bucket so reads distinguish nil from `&0`.

`ImportAccount` accepts `ImportAccountParams` and the existing `dryRun`
argument. The renamed existing account record also supplies
`CreateWalletParams.InitialAccounts`, so initial and live imports share the
same key, name, fingerprint, scope and schema validation.

A nil `Scope` infers the canonical `btcwallet` scope from the XPub version and
`AddrType`, which uses `Coin: 0` across all networks (`KeyScopeBIP0049Plus`,
`KeyScopeBIP0084`, `KeyScopeBIP0086`). Callers importing an XPub derived under
a non-zero coin type (such as SLIP-0044 testnet `m/84'/1'/0'`) or a
non-standard hardened purpose must supply an explicit `Scope` (and `AddrSchema`
for custom scopes). On SQL backends, `ImportAccount` unconditionally extracts
`XPub.ChildIndex() - hdkeychain.HardenedKeyStart` into `AccountNumber` for
both nil and explicit `Scope`. Deprecated KVDB retains legacy `waddrmgr` slot
allocation on write (inferred-scope imports omit declaration metadata;
declared imports occupy their native slot up to `db.MaxAccountNumber`) while
recovering depth-3 hardened XPub account numbers on read when declaration
metadata is absent.

SQL `CreateImportedAccount` persists the imported account's `AccountNumber`
with `is_derived=false` without advancing `key_scopes.next_account_number` and
must return the effective schema before commit; failures and dry runs roll
back all writes. Deprecated KVDB reuses its existing watch-only account writer
and slot cursor without redesign. Numeric selectors resolve derived accounts
(`is_derived=true` on SQL and non-imported accounts on KVDB) only. Address-based
signing refuses imported-XPub children across all backends with
`ErrNoAssocPrivateKey`.

Targeted rescans accept `[]AccountSelector` (`Controller.Rescan`) so callers can
address derived accounts by number and either derived or imported accounts by
`(scope, name)` even when multiple accounts share account `0` or `N`. Targeted
rescans resolve selectors once per scan into immutable `(Scope, AccountID)`
identities so concurrent renames or name reuse cannot redirect tail passes.

The shared import input accepts `NoChainSync` on SQL backends, defaulting to
false. It excludes the account from automatic chain synchronization through
the existing account policy. Legacy kvdb ignores this flag and reports false.
`AccountInfo` exposes the immutable fact without making it a custody or signing
signal.

lnd's online remote-signer wallet imports external account XPubs before wallet
startup, including purpose-1017 key-family accounts and mixed BIP49 schemas.
These inputs fit the existing import and initial-account paths.

#### Chain Synchronization

`NoChainSync` is an immutable boolean independent of wallet-level signing
custody:

| Wallet custody | `NoChainSync=false` | `NoChainSync=true` |
| --- | --- | --- |
| Spendable | automatic chain sync | excluded from automatic chain sync |
| Uniformly watch-only | automatic chain sync | excluded from automatic chain sync |

When false, the account participates in automatic chain discovery and live
script registration. When true, its derived scripts are excluded from both
and from automatic credits. Publication neither credits nor watches these
outputs, and records a transaction only if other inputs or outputs make it
wallet-relevant. Explicit `Credits` remain authoritative. Neither value changes
address ownership, public child derivation, or signing capability. Signing
continues to follow the wallet's existing custody model.

#### Scope And Branch Schema

An omitted address schema reuses an existing scope's persisted schema or the
canonical schema for a standard scope. Creating a new custom scope requires an
explicit schema. Supplying a schema for an existing scope is an equality
assertion; any external/internal branch mismatch is a conflict and the request
fails before mutation.

Each branch must be derivable from a single account key. The supported forms
are P2PKH (`PubKeyHash`), P2SH-P2WPKH (`NestedWitnessPubKey`), P2WPKH
(`WitnessPubKey`), and key-path P2TR (`TaprootPubKey`); other forms are not
account schemas.

For collision comparison within one wallet, an account XPub's normalized
payload is its public key and chain code. Version bytes, depth, parent
fingerprint, child number, name, optional account number, provenance, and
declared master fingerprint do not distinguish that payload.

Accounts with equal normalized payloads conflict when their corresponding
external branch schemas or corresponding internal branch schemas can derive
the same scripts. External and internal branches are not cross-compared because
their `/0/` and `/1/` derivation paths are disjoint. Admission is allowed only
when both corresponding branch-schema pairs are disjoint. Equal normalized
payloads in one scope always conflict because accounts in that scope share its
effective schema.

Existing schema fields, including `coin_pub_key`, `key_scope_secrets`, and all
other columns, remain. Account-shape constraints and affected validation and
read paths must admit a caller-supplied numbered account with
`is_derived=false` and a non-null `account_number` while preserving the
root-derived numbered and caller-supplied unnumbered shapes.

#### Store Adapter Identity

The shared Store projection needs a stable account selector for each backend,
but that selector is not a public account identity. The internal
`db.AccountInfo.AccountID` field carries the backend adapter's persisted
identity: SQL maps it from `accounts.id`, while kvdb maps it from waddrmgr's
internal account number.

Shared code identifies this adapter value by the `(KeyScope, AccountID)` pair.
kvdb account numbers restart in every key scope, so an `AccountID` can recur
within one wallet. SQL row IDs happen to have wider uniqueness, but shared code
must not depend on that backend-specific property.

kvdb populates the adapter identity for wallet-derived accounts, imported-XPub
accounts, and its imported-address pseudo-account. While kvdb can recover a
depth-3 `AccountNumber` on read for imported-XPub accounts, waddrmgr still
persists an unmasked internal account number for scoped lookup and collision
isolation. Recovery also uses the adapter identity to key per-account state
and stamp scan horizons. Returning no kvdb adapter identity would therefore make
imported-account recovery ambiguous or unusable.

`AccountNumber` remains an optional known hardened account component, and
`AccountName` remains mutable display and lookup metadata. A wallet-derived
kvdb account's adapter ID may numerically equal its account number, but that
coincidence does not give the two fields the same meaning or prove provenance.

The adapter identity is stable only for an account within its backing Store
and backend-defined domain. SQL row IDs and kvdb account numbers are not
comparable, may repeat across key scopes or wallets, and may change during a
backend conversion. They must remain inside Store, recovery, and adapter lookup
boundaries. A wallet-owned public account contract must not expose either
backend's adapter value, an SQL row ID, or the current
`RecoveryState.AccountID` accessor as a portable account ID.

#### Account Alternatives

The first rejected alternative was to keep mapping unnumbered caller-supplied
XPub accounts to account number `0`. That preserves compatibility with
BIP44-shaped callers, but it makes unnumbered imports collide with the default
wallet-derived account and forces runtime code to distinguish fake `0` from
real `0`.

The second rejected alternative was to split BIP44 account numbers into a
`derived_accounts` table. That matched the subtype model, but it mostly moved
one nullable field out of `accounts` while adding another join and a
parent/child shape invariant. A row-local check on `accounts` is simpler and
still prevents unnumbered caller-supplied XPub accounts from being mistaken
for account `0`.

The accepted tradeoff is a nullable `account_number` interpreted together with
immutable account provenance. This keeps the invariant local to the account
row, admits a truthful numbered caller-supplied path, and still removes fake
identity.

A new path table is unnecessary because `accounts` already holds the scope,
optional number, XPub and fingerprint. A second public import method, duplicate
input record or compatibility wrapper would repeat existing import behavior.
Rename the shared record to `ImportAccountParams` rather than adding another
type, and keep importing existing keys separate from wallet-seed derivation.

#### Account Consequences

Pros:

- Derived-only numeric lookup excludes imported XPub accounts sharing the same
  BIP44 account number, so numbered callers and local key allocation never
  collide with or select external seeds.
- Numbered and name-based lookup cleanly separate local derived slot indexing
  from external XPub origin metadata without adding new schema tables or joins.
- SQL recovery can key unnumbered-XPub scan horizons by immutable internal
  `account_id` while public code uses semantic selectors.
- Account lists remain low-cardinality reads over one identity table.

Cons:

- `Go` callers scanning `AccountInfo.AccountNumber` to find occupied local
  derived slots must check `!info.IsImported && info.AccountNumber != nil`
  rather than `AccountNumber != nil` alone.
- Code handling unnumbered Store rows must not collapse SQL NULL to Go zero.
- Read paths and PSBT origin emission must treat missing fingerprints as nil
  rather than zero.

### Addresses

`addresses` is the stable wallet-local script identity table. It holds wallet,
script pubkey, script type, creation time, imported public-key material, and a
structural `is_derived` bit. It does not store scope, account, branch, or index.

`derived_addresses` stores HD child ownership and path data: wallet ID, account
ID, branch, and index. Derived address scope is inherited through the owning
account:

```text
derived_addresses.account_id -> accounts.scope_id
```

Raw imported addresses are `addresses` rows with no `derived_addresses` child.
They have no account, no scope, no branch, and no index.

The reserved name `imported` remains a user-facing compatibility alias for raw
imported addresses. It is not materialized as an SQL account row. APIs that list
raw imported addresses use an accountless query where both `Scope` and
`AccountName` are unset. UTXO and balance filters do not have a raw-import-only
SQL selector: nil filters mean whole wallet, while account filters match real
accounts only.

Address identity fields, including `id`, `wallet_id`, and `is_derived`, are
immutable after creation. `derived_addresses` rows are insert-only because their
account ownership and address path data are structural identity facts.

#### Address Alternatives

The first rejected alternative was to store raw imported addresses under an SQL
account named `imported`. ADR 0012 chose that bucket shape for the earlier
watch-only decision, but this identity decision rejects it for SQL because it
gives raw imports fake account and scope identity. The reserved name remains
only as a wallet-facing alias.

The second rejected alternative was to keep nullable `account_id`,
`address_branch`, and `address_index` columns on `addresses`. That would make
the derived/raw invariant row-local, but it would also make the base address
table carry HD path columns that are meaningless for raw imports.

The accepted tradeoff is a `derived_addresses` subtype table. It adds a join
and requires consistent shape checks, but it keeps raw imports as wallet-local
script identity only and lets derived-address indexes start from account/path
facts.

#### Address Consequences

Pros:

- Raw imported addresses no longer require a fake account row.
- Raw imports no longer carry fake scope or derivation-path identity.
- Unnumbered-XPub, numbered-XPub, and wallet-root-derived child addresses share
  the same derived-address path model.
- Derived address queries can start from account/path facts, while raw import
  queries can start from wallet-local script identity.
- Account-scoped address creation and address-index checks can use
  `derived_addresses(account_id, branch, index)` without scanning raw imports.
- Script and UTXO reads can join to derived-path metadata only when callers need
  account ownership, leaving raw imports anchored by wallet/script identity.

Cons:

- Address reads need additional joins and generated query churn.
- Write workflows and database constraints own parent/child shape validation;
  read paths should not duplicate those checks on UTXO and balance queries.
- Raw-import compatibility paths must not rely on a scoped SQL account alias.

## 3. Implementation Notes

- Modify the existing unmerged account and address migrations in place. Do not
  add new migration numbers for this feature-branch schema rewrite.
- The normalized schema applies to the PostgreSQL and SQLite backends. kvdb
  keeps its legacy waddrmgr storage, including the fixed imported account name
  and scoped imported buckets, and only maps legacy rows into the shared Go
  types.
- `db.AccountInfo` exposes an internal adapter `AccountID` and makes
  `AccountNumber` optional. SQL maps `AccountID` from `accounts.id`; kvdb maps
  it from waddrmgr's per-scope internal account number. SQL account numbers are
  present for root-derived and numbered caller-supplied accounts and absent
  for unnumbered caller-supplied accounts. Shared code pairs adapter identity
  with `KeyScope` and must not expose it as a portable public account ID.
- `AddressDerivation.MasterKeyFingerprint` is `*MasterFingerprint` (`nil` when
  omitted, distinct from `&MasterFingerprint(0)`). `AddressInfo.ChildPath` and
  `AddressChildPath` are removed; any HD child with a non-nil `AccountNumber`
  exposes `AddressInfo.Derivation`, while non-HD raw addresses leave
  `Derivation == nil`. PSBT origin emission attaches `Bip32Derivation` /
  `TaprootBip32Derivation` only when `Derivation != nil &&
  Derivation.MasterKeyFingerprint != nil`, while still populating script facts
  (`RedeemScript`, `TaprootInternalKey`).
- `db.AddressInfo` makes `AccountID` and `AccountNumber` optional. SQL raw
  imports have neither, use an empty account name and zero key scope, and are
  listed with an accountless query. Unnumbered-XPub child addresses have an
  account ID and scope inherited from their account but no account number;
  imported-XPub children with a real `account_number` retain it in
  `AddressDerivation.Account` without advancing local derived cursors.
- `ListAddressesQuery` uses pointer selectors: both `Scope` and `AccountName`
  set means account-scoped derived children; both nil means raw imported
  addresses; one set without the other is invalid.
- `ListUTXOs` account filters match real accounts only. A nil account filter is
  wallet-wide and includes raw imports, so higher layers that expose the
  reserved imported alias must filter accountless raw-import UTXOs locally.
- Low-cardinality account lists may start from `accounts`. Derived address reads
  can start from account/path data, while raw imported address reads can start
  from wallet-local script identity.

## 4. References

- [ADR 0006](0006-wtxmgr-sql-schema.md): SQL transaction schema.
- [ADR 0011](0011-no-addresses-used-column.md): SQL derives address used-ness
  from wallet transaction state.
- [ADR 0012](0012-wallet-level-watch-only-uniformity.md): wallet root mode and
  effective account custody. This ADR supersedes its SQL imported-address
  bucket shape: raw imports now use the reserved name only as an alias, not as
  a stored account row.
- [lnd watch-only account imports](https://github.com/lightningnetwork/lnd/blob/d932f48678228e337a7cc75ee4e864245e6e2b99/config_builder.go#L1608).
