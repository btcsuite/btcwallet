// Package db provides a database-agnostic interface for wallet data storage,
// defining the core data types and store interfaces for wallets, accounts,
// addresses, transactions, and UTXOs.
package db

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
)

const (
	// UnminedHeight is a sentinel value used in UtxoInfo.Height to indicate
	// that the UTXO is unconfirmed.
	//
	// Database rows represent an unconfirmed creating transaction by setting
	// `transactions.block_height` to NULL. The store layer maps that NULL to
	// this sentinel value so callers can continue to treat UtxoInfo.Height
	// as a non-nullable `uint32`.
	//
	// NOTE: This value must never overlap with a real block height.
	UnminedHeight uint32 = math.MaxUint32

	// MaxAccountNumber is the largest derived account number the SQL store
	// may allocate. It matches waddrmgr.MaxAccountNum so account derivation
	// stays within the hardened BIP44 child range while leaving the legacy
	// imported-account child reserved.
	//
	// The 31 bit width mirrors waddrmgr.MaxAccountNum, which is the BIP32
	// hardened-child cap of 2^31 - 1; the -2 leaves the topmost child
	// number for the legacy imported-account sentinel.
	MaxAccountNumber uint32 = (1 << 31) - 2 //nolint:mnd

	// MaxAddressIndex is the recovery horizon extension bound, not a global
	// store address-allocation limit: ordinary address allocation may use the
	// full uint32 child-index range. It matches waddrmgr.MaxAddressesPerAccount
	// (hdkeychain.HardenedKeyStart - 1) so recovery horizon extension rejects
	// the same out-of-range index the legacy non-hardened address manager
	// would, keeping the SQL and kvdb recovery paths in lockstep.
	MaxAddressIndex uint32 = (1 << 31) - 1 //nolint:mnd
)

// ============================================================================
// Data Types & Method Parameters
// ============================================================================

// KeyScope represents the BIP-44 key scope as defined in BIP-43. It is used
// to organize keys based on their purpose and coin type, providing a
// hierarchical structure for key derivation.
type KeyScope struct {
	// Purpose is the purpose number for the scope, as defined in BIP-43.
	Purpose uint32

	// Coin is the coin type number for the scope, as defined in BIP-44.
	Coin uint32
}

// AddressType specifies the type of a managed address. This is used to
// identify the script type of an address, such as P2PKH, P2SH, P2WKH, etc.
//
// The enum values MUST match the IDs in the address_types database table.
// See migration 000003_address_types for the canonical descriptions.
type AddressType uint8

const (
	// RawPubKey represents a pay-to-pubkey (P2PK) address.
	RawPubKey AddressType = iota

	// PubKeyHash represents a pay-to-pubkey-hash (P2PKH) address.
	PubKeyHash

	// ScriptHash represents a pay-to-script-hash (P2SH) address.
	ScriptHash

	// NestedWitnessPubKey represents a P2WKH output nested within a P2SH
	// address.
	NestedWitnessPubKey

	// WitnessPubKey represents a pay-to-witness-pubkey-hash (P2WKH)
	// address.
	WitnessPubKey

	// WitnessScript represents a pay-to-witness-script-hash (P2WSH)
	// address.
	WitnessScript

	// TaprootPubKey represents a pay-to-taproot (P2TR) address.
	TaprootPubKey

	// Anchor represents a pay-to-anchor (P2A) address.
	Anchor
)

// AddressTypeInfo groups an address type identifier with its readable
// description.
type AddressTypeInfo struct {
	// Type is the AddressType value used as the unique identifier on both
	// the application side and the database side.
	Type AddressType

	// Description is a readable description of the address type.
	// It is intended for argument parsing, logging, and user-facing output.
	Description string
}

const (
	// BIP0044Purpose is the purpose field for BIP0044 derivation.
	BIP0044Purpose = 44

	// BIP0049Purpose is the purpose field for BIP0049 derivation.
	BIP0049Purpose = 49

	// BIP0084Purpose is the purpose field for BIP0084 derivation.
	BIP0084Purpose = 84

	// BIP0086Purpose is the purpose field for BIP0086 derivation.
	BIP0086Purpose = 86
)

var (
	// KeyScopeBIP0049Plus is the key scope of our modified BIP0049
	// derivation. We say this is BIP0049 "plus", as it acts as an
	// optimization for fee savings. Standard BIP0049 uses P2SH-wrapped
	// SegWit for both external (receive) and internal (change) addresses.
	// This scheme uses P2SH-wrapped SegWit for external addresses (to
	// ensure backward compatibility with senders using legacy wallets) but
	// uses Native SegWit (P2WKH) for internal change addresses. Since the
	// wallet controls its own change, it can use the more efficient Native
	// SegWit format to reduce transaction weight and save on fees when
	// spending that change later.
	KeyScopeBIP0049Plus = KeyScope{
		Purpose: BIP0049Purpose,
		Coin:    0,
	}

	// KeyScopeBIP0084 is the key scope for BIP0084 derivation. BIP0084
	// will be used to derive all p2wkh addresses.
	KeyScopeBIP0084 = KeyScope{
		Purpose: BIP0084Purpose,
		Coin:    0,
	}

	// KeyScopeBIP0086 is the key scope for BIP0086 derivation. BIP0086
	// will be used to derive all p2tr addresses.
	KeyScopeBIP0086 = KeyScope{
		Purpose: BIP0086Purpose,
		Coin:    0,
	}

	// KeyScopeBIP0044 is the key scope for BIP0044 derivation. Legacy
	// wallets will only be able to use this key scope, and no keys beyond
	// it.
	KeyScopeBIP0044 = KeyScope{
		Purpose: BIP0044Purpose,
		Coin:    0,
	}

	// ScopeAddrMap is a map from the default key scopes to the scope
	// address schema for each scope type.
	ScopeAddrMap = map[KeyScope]ScopeAddrSchema{
		KeyScopeBIP0049Plus: {
			ExternalAddrType: NestedWitnessPubKey,
			InternalAddrType: WitnessPubKey,
		},
		KeyScopeBIP0084: {
			ExternalAddrType: WitnessPubKey,
			InternalAddrType: WitnessPubKey,
		},
		KeyScopeBIP0086: {
			ExternalAddrType: TaprootPubKey,
			InternalAddrType: TaprootPubKey,
		},
		KeyScopeBIP0044: {
			InternalAddrType: PubKeyHash,
			ExternalAddrType: PubKeyHash,
		},
	}
)

// --------------------
// WalletStore Types
// --------------------

// WatchSet contains persisted interests from one storage snapshot.
// AddressScripts match payments in transaction outputs. Outputs match spends
// of known wallet outputs and foreign inputs of the owned unmined branch in
// transaction inputs. Either collection may be empty independently.
//
// Callers decode address scripts for their network and activate native
// subscriptions.
type WatchSet struct {
	// AddressScripts preserves the backend-selected receiving scripts.
	AddressScripts [][]byte

	// Outputs includes outputs that still need spend observations: wallet
	// credits with the scripts they pay, and the foreign inputs of the
	// owned branch of unmined transactions (with nil PkScript), as
	// LoadWatchSet documents.
	Outputs []WatchedOutput
}

// WatchedOutput is an output that still needs spend observations.
type WatchedOutput struct {
	// OutPoint identifies the output.
	OutPoint wire.OutPoint

	// PkScript is the script the output pays. Neutrino needs it to match
	// the output's spend against block filters. Foreign inputs of unmined
	// transactions leave this nil because the wallet does not store their
	// parent output.
	PkScript []byte
}

// WalletInfo contains the static properties of a wallet. This struct provides a
// summary of the wallet's configuration and state.
type WalletInfo struct {
	// ID is the unique identifier for the wallet.
	//
	// NOTE: This is a uint32 rather than a uint64 to ensure compatibility
	// with standard SQL databases (PostgreSQL, SQLite) which typically use
	// signed 64-bit integers for their BIGINT/INTEGER types. A uint64 can
	// overflow a signed 64-bit integer, whereas a uint32 fits comfortably.
	ID uint32

	// Name is the human-readable name of the wallet.
	Name string

	// IsImported indicates whether the wallet was created from an existing
	// seed or was created as a new wallet.
	IsImported bool

	// ManagerVersion is the version of the wallet manager that created this
	// wallet.
	ManagerVersion int32

	// IsWatchOnly indicates whether the wallet is in watch-only mode,
	// meaning it does not have private keys and cannot sign transactions.
	IsWatchOnly bool

	// Birthday is the user-provided timestamp for when to start rescanning.
	// This is stored directly in the database and may be zero if not set.
	// If zero, means the wallet should be rescanned from the genesis block.
	Birthday time.Time

	// BirthdayBlock is the verified block reference for starting a rescan.
	// When this is non-nil, it indicates the block has been verified.
	// A nil value means the birthday block has not been set or verified.
	BirthdayBlock *Block

	// SyncedTo represents the wallet's current synchronization state with
	// the blockchain.
	SyncedTo *Block

	// MasterPubKey is the plaintext master HD public key of the wallet.
	// Watch-only wallets are unlocked through this key. May be nil for
	// wallets that do not persist a master HD public key.
	MasterPubKey []byte
}

// Block defines a block's hash, height, and timestamp. This is used to
// represent a block's identity and position in the blockchain.
type Block struct {
	// Hash is the 32-byte hash of the block.
	Hash chainhash.Hash

	// Height is the height of the block in the blockchain.
	Height uint32

	// Timestamp is the UTC timestamp of the block, which is used for
	// wallet synchronization and rescan operations.
	Timestamp time.Time
}

// ListWalletsQuery contains the parameters for listing wallets.
type ListWalletsQuery struct {
	// Page holds the pagination parameters for this query.
	Page page.Request[uint32]
}

// ListSyncedBlocksQuery contains the requested synced block height range.
type ListSyncedBlocksQuery struct {
	// WalletID owns the history; KVDB keeps its existing singleton identity.
	WalletID uint32

	// StartHeight is the first block height to include.
	StartHeight uint32

	// EndHeight is the final block height to include.
	EndHeight uint32
}

// InitialDerivedAccount carries pre-derived account-zero material for one
// scope to be inserted atomically inside CreateWallet.
type InitialDerivedAccount struct {
	// Scope identifies the BIP-44/49/84/86 key scope for account zero.
	Scope KeyScope

	// Derived holds the account's public key, encrypted private key, and
	// master key fingerprint prepared by keyvault.
	Derived *DerivedAccountData
}

// CreateWalletParams contains the parameters required to create a new wallet.
type CreateWalletParams struct {
	// Name is the name of the new wallet.
	Name string

	// IsImported should be set to true if the wallet is being created from
	// an existing seed.
	IsImported bool

	// ManagerVersion is the version of the wallet manager that created this
	// wallet.
	ManagerVersion int32

	// IsWatchOnly indicates whether the wallet is being created in
	// watch-only mode.
	IsWatchOnly bool

	// Birthday is the user-provided birthday timestamp for the wallet.
	// The zero value is treated as "no birthday" and is stored as NULL in
	// the database.
	Birthday time.Time

	// EncryptedMasterPrivKey is the encrypted master HD private key.
	EncryptedMasterPrivKey []byte

	// MasterPubKey is the master HD public key.
	MasterPubKey []byte

	// MasterKeyPrivParams are the parameters (e.g. salt, scrypt N/R/P) used
	// to derive the master private key.
	MasterKeyPrivParams []byte

	// EncryptedCryptoPrivKey is the encrypted private crypto key, used to
	// protect private keys in the database.
	EncryptedCryptoPrivKey []byte

	// EncryptedCryptoScriptKey is the encrypted script crypto key, used to
	// protect scripts in the database.
	EncryptedCryptoScriptKey []byte

	// InitialAccounts carries pre-derived, encrypted default accounts from
	// keyvault into the atomic CreateWallet transaction because the db
	// package never handles plaintext keys or HD derivation. Valid only
	// for spendable wallets.
	InitialAccounts []InitialDerivedAccount

	// InitialImportedAccounts carries prepared imports that commit with the
	// wallet. CreateWallet assigns their WalletID; DryRun must be false.
	InitialImportedAccounts []CreateImportedAccountParams

	// Admission coordinates the caller cancellation cutoff for Manager Create.
	// When set, pass Admission.Context() to CreateWallet. A direct Store
	// caller can omit Admission and use ordinary context cancellation.
	Admission *WalletCreateAdmission
}

// UpdateWalletParams contains the parameters for updating a wallet's
// properties. Fields are pointers to allow for partial updates.
type UpdateWalletParams struct {
	// WalletID is the ID of the wallet to update.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Birthday is the user-provided birthday timestamp for the wallet.
	// Setting this does NOT set BirthdayBlock.
	Birthday *time.Time

	// BirthdayBlock is the verified birthday block for the wallet.
	// When this is set, it indicates the block is already verified.
	BirthdayBlock *Block

	// SyncedTo is the new synchronization state for the wallet.
	SyncedTo *Block
}

// WalletSecrets contains the encrypted secret material stored for one wallet.
type WalletSecrets struct {
	// MasterPrivParams are the parameters used to derive the master private
	// key.
	MasterPrivParams []byte

	// EncryptedCryptoPrivKey is the encrypted private crypto key used to
	// protect private keys in the database.
	EncryptedCryptoPrivKey []byte

	// EncryptedCryptoScriptKey is the encrypted script crypto key used to
	// protect scripts in the database.
	EncryptedCryptoScriptKey []byte

	// EncryptedMasterHdPrivKey is the encrypted master HD private key.
	EncryptedMasterHdPrivKey []byte
}

// UpdateWalletSecretsParams contains the parameters for updating a wallet's
// secrets.
type UpdateWalletSecretsParams struct {
	// WalletID is the ID of the wallet to update.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// MasterPrivParams are the parameters (e.g. salt, scrypt N/R/P) used
	// to derive the master private key.
	MasterPrivParams []byte

	// EncryptedCryptoPrivKey is the encrypted private crypto key, used to
	// protect private keys in the database.
	EncryptedCryptoPrivKey []byte

	// EncryptedCryptoScriptKey is the encrypted script crypto key, used to
	// protect scripts in the database.
	EncryptedCryptoScriptKey []byte

	// EncryptedMasterHdPrivKey is the encrypted master HD private key.
	EncryptedMasterHdPrivKey []byte
}

// --------------------
// AccountStore Types
// --------------------

// AccountInfo contains all information about a single account, including its
// properties and balances.
type AccountInfo struct {
	// AccountID is the durable per-account store identity, set for every
	// account regardless of type. It is distinct from the BIP44
	// AccountNumber: numberless imports leave AccountNumber nil, whereas
	// AccountID is always populated. SQL uses accounts.id; kvdb uses
	// waddrmgr's internal account number.
	//
	// AccountID is unique only within a key scope, not across a whole
	// wallet: the kvdb account number restarts per scope, so the same
	// AccountID recurs under different scopes in one wallet (SQL's
	// accounts.id happens to be wallet-global, but callers must not rely on
	// that). The stable account identity is therefore the (KeyScope,
	// AccountID) pair. Callers that need it -- for example recovery-state
	// keying or horizon extension -- key on that pair rather than on
	// AccountNumber or AccountID alone.
	AccountID *uint32

	// AccountNumber is the known BIP44 account index, including a supplied
	// key with a declared path. Numberless imports leave it nil.
	AccountNumber *uint32

	// AccountName is the human-readable name of the account.
	AccountName string

	// IsImported reports whether the account was imported rather than derived
	// from the wallet seed. Imported accounts may have a known AccountNumber.
	IsImported bool

	// ExternalKeyCount is the number of external keys that have been
	// derived.
	ExternalKeyCount uint32

	// InternalKeyCount is the number of internal (change) keys that have
	// been derived.
	InternalKeyCount uint32

	// ImportedKeyCount is the number of individually imported keys in legacy
	// account stores. SQL-backed raw imports are address rows, not account
	// child rows, and therefore report zero here.
	ImportedKeyCount uint32

	// ConfirmedBalance sums the account's confirmed unspent outputs,
	// excluding those affected by known unconfirmed double spends.
	ConfirmedBalance btcutil.Amount

	// UnconfirmedBalance sums unconfirmed unspent outputs, including
	// local Pending credits, and excludes outputs affected by known
	// unconfirmed double spends.
	UnconfirmedBalance btcutil.Amount

	// IsWatchOnly reports whether the account has no local signing path.
	// Imported XPub accounts remain watch-only inside a signing wallet.
	IsWatchOnly bool

	// NoChainSync reports whether automatic chain synchronization excludes
	// this account.
	NoChainSync bool

	// CreatedAt is the timestamp when the account was created in the database.
	CreatedAt time.Time

	// KeyScope is the key scope the account belongs to. This determines the
	// derivation path and the default address schema.
	KeyScope KeyScope

	// AddrSchema is the effective branch schema, using an account override
	// when present and otherwise inheriting the key-scope schema.
	AddrSchema ScopeAddrSchema

	// PublicKey is the account-level extended public key in plaintext.
	// It is set for both derived and imported accounts where the wallet
	// knows the account public material.
	PublicKey []byte

	// MasterKeyFingerprint is the fingerprint of the root master key
	// (BIP32 m/) corresponding to this account's public key. A nil pointer
	// means the fingerprint is absent, while a non-nil zero is a
	// present-zero fingerprint.
	MasterKeyFingerprint *uint32

	// rowID is the SQL backend's per-account row ID. Populated by
	// ProcessAccountRows so the Store cache can pair accounts with their
	// balances and counters. Unexported because it is a backend-specific
	// detail; kvdb backends leave it at zero.
	rowID int64
}

// AccountSecret holds the encrypted account-level key material used by signing
// operations. The encrypted private key must be decrypted by the caller through
// the wallet key vault. This type intentionally carries no plaintext key
// material.
type AccountSecret struct {
	// EncryptedPrivateKey is the account-level extended private key
	// encrypted by the wallet's key vault. A nil value means the account
	// has no private account material and cannot sign derived child keys.
	//
	// This is the only field: the type carries encrypted secret material
	// and nothing else. Wallet, scope, account identity and the account
	// xpub are public metadata, already available through GetAccount, and
	// the query itself carries the selector the caller asked by.
	EncryptedPrivateKey []byte
}

// ScopeAddrSchema describes branch address types for a scope or account.
// SQL stores scope defaults on key_scopes and optional imported-account
// overrides on accounts; allocation uses the effective account schema.
//
// Asymmetric schemas (ExternalAddrType != InternalAddrType) are *not*
// BIP-spec compliant — every standardized derivation BIP (44, 49, 84,
// 86) assigns a single address type to both branches. The asymmetry
// exists in btcwallet only for KeyScopeBIP0049Plus, which deliberately
// derives change as P2WPKH (cheaper to spend) while keeping the BIP-49
// nested-SegWit external addresses.
//
// waddrmgr also supports a per-account override that flips a
// BIP-0049Plus account back to the strict BIP-49 nested-everywhere
// schema (KeyScopeBIP0049AddrSchema) so the wallet can faithfully scan
// a strict-BIP-49 xpub imported from an external wallet (Trezor,
// Ledger, etc.). SQL stores the same account override independently of
// the scope so both branches keep the imported wallet's script types.
type ScopeAddrSchema struct {
	// ExternalAddrType is the address type for all keys within branch 0.
	ExternalAddrType AddressType

	// InternalAddrType is the address type for all keys within branch 1
	// (change addresses).
	InternalAddrType AddressType
}

// CreateDerivedAccountParams contains the parameters for creating a new derived
// account.
type CreateDerivedAccountParams struct {
	// WalletID is the ID of the wallet to create the account in.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope is the key scope for the new account.
	Scope KeyScope

	// AddrSchema selects a new scope's schema or asserts equality with an
	// existing scope. Nil reuses persisted metadata or the canonical default.
	AddrSchema *ScopeAddrSchema

	// Name is the name of the new account.
	Name string

	// AccountNumber selects an exact account on every maintained store.
	// Nil allocates the next account; exact creation leaves lower holes free.
	AccountNumber *uint32

	// NoChainSync requests that automatic chain synchronization skip this
	// account. The legacy kvdb backend ignores this field.
	NoChainSync bool
}

// BatchDerivedAccount specifies one exact account in a batch creation request.
type BatchDerivedAccount struct {
	// Name is the unique account name within Scope.
	Name string

	// AccountNumber selects this exact root-derived account index.
	AccountNumber uint32
}

// CreateDerivedAccountsParams holds inputs for single-scope batch account
// creation.
type CreateDerivedAccountsParams struct {
	// WalletID is the wallet owning the accounts.
	WalletID uint32

	// Scope is the shared derivation key scope.
	Scope KeyScope

	// AddrSchema selects a new scope's schema or validates an existing one.
	AddrSchema *ScopeAddrSchema

	// Accounts lists distinct derived accounts to create or verify in order.
	Accounts []BatchDerivedAccount

	// NoChainSync skips chain sync on SQL; kvdb ignores it.
	NoChainSync bool
}

// CreateImportedAccountParams contains the data required to store an imported
// account from an external extended key.
type CreateImportedAccountParams struct {
	// WalletID is the ID of the wallet to import the account into.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Name is the name of the account to import.
	Name string

	// Scope is the key scope for the account. The address schema for the
	// scope is determined by the default mapping unless AddrSchema is set.
	Scope KeyScope

	// AccountNumber retains the known BIP44 index for a numbered import.
	// On SQL, nil preserves a numberless import; on KVDB, nil preserves a
	// numberless import unless a depth-3 hardened XPub recovers its BIP44
	// index on read.
	AccountNumber *uint32

	// MasterFingerprint retains optional origin metadata on SQL and KVDB:
	// nil is absent, and a supplied zero is valid.
	MasterFingerprint *uint32

	// PublicKey is the extended public key for the account.
	PublicKey []byte

	// EncryptedPrivateKey is the encrypted extended private key for the
	// account. This should be encrypted by the caller before being passed
	// to the database layer. A nil or empty slice means no account private
	// key material is stored; the imported account will be watch-only.
	EncryptedPrivateKey []byte

	// DryRun simulates the import without committing any database writes.
	DryRun bool

	// NoChainSync requests that automatic chain synchronization skip this
	// account. The legacy kvdb backend ignores this field.
	NoChainSync bool

	// AddrSchema optionally overrides the scope's default address schema for
	// this imported account.
	AddrSchema *ScopeAddrSchema
}

// GetAccountQuery contains the parameters for querying a single account. The
// query must specify either the account name or the account number. Using
// pointers for these fields allows the query to be unambiguous, as a nil value
// indicates that the field should not be used for filtering. This avoids the
// "zero value" problem, where 0 or an empty string could be valid query
// targets.
type GetAccountQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope is the key scope of the account.
	Scope KeyScope

	// Name is the name of the account to query. If nil, the query will be
	// performed using the AccountNumber.
	Name *string

	// AccountNumber is the number of the account to query. If nil, the
	// query will be performed using the Name.
	AccountNumber *uint32

	// SkipBalance, when true, skips the account balance. The returned
	// AccountInfo reports ConfirmedBalance and UnconfirmedBalance as zero.
	// By default the balance comes from the same committed state as the
	// account fields: SQL Stores read both from their cache, and kvdb
	// reads both in one transaction. After a lost account commit, SQL
	// Stores read the fields from SQL and the balance from the cache
	// separately, so the two can come from different commits. Skipping
	// the balance also keeps the read working after a lost UTXO commit
	// disables cached balances.
	//
	// For filtered or locked-aware balance reads (min/max confirmations,
	// coinbase maturity, locked-output exclusion) use Store.Balance with
	// BalanceParams instead.
	SkipBalance bool
}

// GetAccountSecretQuery selects account-level signing material by BIP44 account
// number within the provided wallet and scope.
type GetAccountSecretQuery struct {
	// WalletID is the ID of the wallet to query.
	WalletID uint32

	// Scope is the key scope of the account.
	Scope KeyScope

	// AccountNumber is the BIP44 account number to query. Derived accounts
	// are the only kind that hold account-level signing material: imported
	// accounts are created from an extended public key and have none, and
	// imported private keys are per-address material reached through
	// GetAddressSecret instead.
	AccountNumber uint32
}

// ListAccountsQuery holds the set of options for a ListAccounts query.
type ListAccountsQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope is an optional filter to list accounts only for a specific key
	// scope.
	Scope *KeyScope

	// Name is an optional filter to list accounts only with a specific
	// name.
	Name *string

	// ChainSyncOnly excludes accounts with disabled chain synchronization
	// before returning scan inputs. The default keeps ordinary listings
	// inclusive, including accounts used only for key derivation.
	ChainSyncOnly bool

	// SkipBalance, when true, skips account balances. Each returned
	// AccountInfo reports ConfirmedBalance and UnconfirmedBalance as zero.
	// By default the balances come from the same committed state as the
	// listed accounts: SQL Stores read both from their cache, and kvdb
	// reads both in one transaction. After a lost account commit, SQL
	// Stores read the accounts from SQL and the balances from the cache
	// separately, so the two can come from different commits. Skipping
	// the balances also keeps the read working after a lost UTXO commit
	// disables cached balances.
	//
	// For filtered or locked-aware balance reads (min/max confirmations,
	// coinbase maturity, locked-output exclusion) use Store.Balance with
	// BalanceParams instead.
	SkipBalance bool
}

// RenameAccountParams contains the parameters for renaming an account. The
// account can be identified by either its old name or its account number.
type RenameAccountParams struct {
	// WalletID is the ID of the wallet containing the account.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope is the key scope of the account.
	Scope KeyScope

	// OldName is the current name of the account. This is used to identify
	// the account if AccountNumber is not provided. An empty string means
	// this field is not provided (use AccountNumber instead).
	OldName string

	// AccountNumber is the number of the account to rename. This is used
	// to identify the account if OldName is not provided.
	AccountNumber *uint32

	// NewName is the new name for the account.
	NewName string
}

// --------------------
// AddressStore Types
// --------------------

// AddressInfo represents a wallet-managed address, including its properties and
// derivation information.
type AddressInfo struct {
	// NoChainSync carries the owning account's stored policy in account
	// address listings and batched ownership results, allowing receiving and
	// publication admission without another lookup. Other results omit it.
	NoChainSync bool

	// ID is the durable SQL row identifier. KVDB point and creation results
	// leave it zero because legacy addresses have no durable row ID. KVDB
	// address pages assign a synthetic ordinal for their current sorted view.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	ID uint32

	// AccountID is the optional store-local identity of the owning account.
	// It is
	// nil for raw imported addresses and for backends that cannot expose a
	// durable
	// account row identity.
	AccountID *uint32

	// AccountNumber is the known BIP44 account index. Raw imported addresses
	// and children of numberless imported accounts leave it nil.
	AccountNumber *uint32

	// AccountName is the human-readable account name that owns the address.
	AccountName string

	// KeyScope identifies the wallet scope that owns the address.
	KeyScope KeyScope

	// MasterKeyFingerprint is the owning account's optional root fingerprint.
	// Nil means unknown; a supplied zero remains a known fingerprint.
	MasterKeyFingerprint *uint32

	// AddrType is the type of address (P2PKH, P2WPKH, P2TR, etc.).
	AddrType AddressType

	// CreatedAt is when the address was created in the wallet database.
	CreatedAt time.Time

	// IsImported reports whether this address belongs to imported key material.
	// Raw imported addresses and imported-xpub children both report true;
	// wallet-seed-derived addresses report false.
	IsImported bool

	// HasDerivationPath reports stored branch/index metadata. Supplied-XPub
	// children have this path even when their account number is unknown.
	HasDerivationPath bool

	// Branch is the BIP44 branch number (0=external, 1=internal/change).
	// HD-derived addresses carry a real branch: this includes both normal
	// derived accounts and imported-xpub watch-only children, which the
	// scan-batch horizon extension derives from the account xpub and
	// persists with a real path. Raw single imports (the keyless imported
	// bucket) have no chain position, so the field is left at its zero
	// value; use HasDerivationPath to tell the two apart.
	Branch uint32

	// Index is the BIP44 index within the branch. As with Branch, it is set
	// for HD-derived addresses (normal derived accounts and imported-xpub
	// watch-only children) and left at its zero value for raw single
	// imports. Use HasDerivationPath to disambiguate a genuine (0, 0) HD
	// child from an unset path.
	Index uint32

	// ScriptPubKey is the script pubkey (plaintext).
	ScriptPubKey []byte

	// PubKey is the public key (plaintext) when the address is public-key
	// based.
	PubKey []byte

	// HasScript indicates whether the address has encrypted script material.
	// This is needed for address families whose output type alone is
	// ambiguous, such as P2TR key-path versus P2TR script-path imports.
	HasScript bool

	// IsWatchOnly includes wallet mode and imported-account custody. Raw
	// imports without private-key ciphertext are watch-only in either root
	// mode; storing script ciphertext alone never supplies a signing key.
	IsWatchOnly bool

	// IsUsed reports whether the address has a non-abandoned
	// on-chain transaction the wallet has observed. Monotonic
	// across reorgs/replaces; `DeleteTx` clears it along with
	// the abandoned tx (see ADR 0011). SQL backends derive via
	// EXISTS on utxos; kvdb reads waddrmgr's sticky bit.
	IsUsed bool

	// Balance sums the address's eligible listed credits when a point
	// lookup requests the amount. Other address reads leave it zero.
	Balance btcutil.Amount
}

// AddressSecret contains sensitive encrypted material for an address.
type AddressSecret struct {
	// AddressID is the database unique identifier for the address.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	AddressID uint32

	// EncryptedPrivKey is the encrypted private key.
	EncryptedPrivKey []byte

	// EncryptedScript is the encrypted redeem or witness script for
	// P2SH/P2WSH addresses. For Taproot, this is the TLV-encoded Tapscript.
	EncryptedScript []byte

	// ScriptIsSecret reports which key encrypted EncryptedScript. It exists
	// for kvdb only: waddrmgr records the choice per address, so witness and
	// taproot script rows carry a persisted flag selecting the script key or
	// the public key, legacy P2SH rows have no flag and always use the
	// script key, and one manager can hold both kinds at once. The fact
	// therefore has to travel with the row rather than be inferred from
	// wallet state.
	//
	// It carries no information on SQL, where script ciphertext is always
	// written under the script key, so a SQL row is always true.
	//
	// TODO(yy): remove this field once kvdb support is dropped.
	ScriptIsSecret bool
}

// NewDerivedAddressParams contains the parameters for creating a new derived
// address.
type NewDerivedAddressParams struct {
	// AccountNumber selects a stable account identity instead of AccountName.
	// A nil value preserves the existing name-based allocation contract.
	AccountNumber *uint32

	// WalletID is the ID of the wallet to create the address in.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// AccountName is the name of the account to create the address for.
	AccountName string

	// Scope is the key scope for the new address.
	Scope KeyScope

	// Change indicates whether to create a change address (true) or an
	// external address (false).
	Change bool

	// RequireChainSync rejects NoChainSync accounts before allocating a
	// receiving address. The false default preserves internal key and change
	// allocation; this requirement never changes the stored account policy.
	RequireChainSync bool
}

// NewImportedAddressParams defines the input required to import a single
// address into the wallet. All imported addresses are assigned to the
// wallet imported account. The caller is responsible for encrypting any
// sensitive material before populating this struct.
//
// Watch-only semantics: An imported address is watch-only if the parent wallet
// is watch-only or if EncryptedPrivateKey is empty. EncryptedScript alone does
// not make the imported address spendable.
type NewImportedAddressParams struct {
	// WalletID identifies the wallet that will own this address.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// AddressType specifies the address format being imported, such as
	// P2PKH, P2WPKH, or P2TR.
	AddressType AddressType

	// ScriptPubKey contains the script pubkey associated with the address
	// (stored in plaintext).
	ScriptPubKey []byte

	// PubKey contains the public key corresponding to the private key for
	// this address (stored in plaintext).
	PubKey []byte

	// EncryptedPrivateKey contains the encrypted private key for the address.
	EncryptedPrivateKey []byte

	// EncryptedScript contains the encrypted, pre serialized script.
	// For P2SH and P2WSH this is the redeem or witness script.
	// For Taproot this is the TLV encoded Tapscript.
	EncryptedScript []byte
}

// GetAddressQuery contains the parameters for querying an address.
type GetAddressQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// ScriptPubKey is the script pubkey to be fetched.
	ScriptPubKey []byte

	// IncludeBalance asks GetAddress to sum the address's unspent credits.
	IncludeBalance bool
}

// ResolveOwnedAddressesQuery contains the parameters for a batched,
// wallet-scoped address ownership lookup. It resolves which of the supplied
// script pubkeys belong to the wallet in a single store operation.
type ResolveOwnedAddressesQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// ScriptPubKeys is the set of script pubkeys to resolve. Order is not
	// significant and duplicates are tolerated. An empty or nil slice
	// yields an empty result without touching the backend.
	ScriptPubKeys [][]byte
}

// GetAddressSecretQuery contains the parameters for querying an address
// secret. The query is wallet-scoped: it retrieves the encrypted secret
// material for a specific address within a wallet.
type GetAddressSecretQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// AddressID is the durable SQL row ID of the address whose secret should
	// be fetched. It is nil for the deprecated kvdb backend, which has no
	// stable wallet-wide address ID.
	AddressID *uint32

	// ScriptPubKey is the output script identifying the address whose
	// secret should be fetched. This compatibility selector exists because
	// the deprecated kvdb backend has no durable wallet-wide address ID. SQL
	// accepts it too so wallet code can remain backend-neutral during the
	// transition.
	//
	// TODO(yy): remove this selector with kvdb support and use AddressID at
	// every call site.
	ScriptPubKey []byte
}

// ListAddressesQuery contains the parameters for listing addresses.
type ListAddressesQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// AccountName optionally names the account to list derived or
	// imported-xpub child addresses for. It must be set together with Scope.
	// When both are nil, the query lists raw imported addresses, which have no
	// account identity.
	AccountName *string

	// Scope optionally identifies the key scope of AccountName. It must be set
	// together with AccountName. When both are nil, the query lists raw
	// imported addresses, which have no key-scope derivation identity.
	Scope *KeyScope

	// Page holds the pagination parameters for this query.
	Page page.Request[uint32]

	// ScriptsOnly requests the cursor ID, script, address type and script
	// presence. Backends may omit other metadata when this is set.
	ScriptsOnly bool
}

// ListAddressBalancesQuery names one account whose per-address balances are
// read.
type ListAddressBalancesQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope is the key scope of AccountName.
	Scope KeyScope

	// AccountName names the account whose addresses are summed. Account
	// names are unique within a scope.
	AccountName string
}

// --------------------
// TxStore Types
// --------------------

// TxStatus represents the wallet-relative validity state of a transaction.
//
// The value is stored in the `transactions.status` column as a compact numeric
// code so hot-path predicates and indexes do not pay the storage/index cost of
// repeated status strings.
//
// The enum values MUST match the numeric codes enforced by migration
// `000007_transactions` in both Postgres and SQLite.
type TxStatus uint8

const (
	// TxStatusPending indicates a locally-created transaction retained before
	// the wallet records it for publication.
	//
	// Callers use this state when they need the store to retain a locally
	// authored transaction before network publication.
	TxStatusPending TxStatus = iota

	// TxStatusPublished indicates active wallet history observed from the
	// chain or recorded for publication and rebroadcast. It includes retained
	// attempts, including unknown send outcomes or failures before sending;
	// it does not prove mempool acceptance.
	//
	// Block distinguishes confirmed from unconfirmed history. Unconfirmed
	// published rows participate in automatic rebroadcast; pending rows do not.
	TxStatusPublished

	// TxStatusReplaced indicates a transaction that was invalidated by a
	// competing transaction spending the same inputs via RBF.
	TxStatusReplaced

	// TxStatusFailed indicates a transaction that was invalidated by a
	// competing transaction spending the same inputs (double-spend).
	TxStatusFailed

	// TxStatusOrphaned indicates a coinbase transaction that was reorged out of
	// the best chain.
	//
	// This state is reserved for coinbase transactions. Non-coinbase rows must
	// use a different terminal state such as TxStatusFailed or
	// TxStatusReplaced.
	TxStatusOrphaned
)

// String returns the human-readable name of one transaction status code.
func (s TxStatus) String() string {
	switch s {
	case TxStatusPending:
		return "pending"

	case TxStatusPublished:
		return "published"

	case TxStatusReplaced:
		return "replaced"

	case TxStatusFailed:
		return "failed"

	case TxStatusOrphaned:
		return "orphaned"

	default:
		return "unknown"
	}
}

// TxInfo represents the details of a transaction relevant to the wallet.
type TxInfo struct {
	// Hash is the transaction hash.
	Hash chainhash.Hash

	// SerializedTx is the serialized transaction.
	SerializedTx []byte

	// Received is the timestamp when the transaction was received.
	Received time.Time

	// Block contains metadata about the block that includes the
	// transaction. This will be nil for unmined (unconfirmed) transactions
	// and non-nil for mined (confirmed) transactions.
	Block *Block

	// Status is the wallet-relative validity state of the transaction.
	//
	// For confirmed transactions, Status is always TxStatusPublished.
	Status TxStatus

	// Label is a user-defined label for the transaction.
	Label string
}

// TxOwnedInput records one wallet-owned previous output spent by a
// transaction.
type TxOwnedInput struct {
	// Index is the input index within the transaction.
	Index uint32

	// Amount is the value of the wallet-owned input being spent.
	Amount btcutil.Amount

	// AccountName is the owning account for ListTxDetails filtering, or
	// DefaultImportedAccountName for raw imports.
	AccountName string
}

// TxOwnedOutput records one wallet-owned output created by a transaction.
type TxOwnedOutput struct {
	// Index is the output index within the transaction.
	Index uint32

	// Amount is the value of the wallet-owned output.
	Amount btcutil.Amount

	// AccountName is the owning account for ListTxDetails filtering, or
	// DefaultImportedAccountName for raw imports.
	AccountName string
}

// TxDetailInfo is a db-native transaction detail model tailored for wallet tx
// history reads.
type TxDetailInfo struct {
	// Hash is the transaction hash.
	Hash chainhash.Hash

	// MsgTx is the decoded wire transaction when the backend already has it.
	MsgTx *wire.MsgTx

	// SerializedTx is the serialized transaction.
	SerializedTx []byte

	// Received is the timestamp when the transaction was received.
	Received time.Time

	// Block contains metadata about the block that includes the transaction.
	Block *Block

	// Status is the wallet-relative validity state of the transaction.
	Status TxStatus

	// Label is a user-defined label for the transaction.
	Label string

	// OwnedInputs are the wallet-owned inputs spent by the transaction.
	OwnedInputs []TxOwnedInput

	// OwnedOutputs are the wallet-owned outputs created by the transaction.
	OwnedOutputs []TxOwnedOutput

	// SyncedHeight is the wallet's synced tip, read together with the row by
	// GetTxDetail on SQL backends. It is -1 when the wallet is unsynced or its
	// checkpoint exceeds math.MaxInt32. ListTxDetails and kvdb leave it zero.
	SyncedHeight int32
}

// CreateTxParams contains the parameters for creating a new transaction record.
type CreateTxParams struct {
	// WalletID is the ID of the wallet to create the transaction in.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Tx is the transaction to record.
	Tx *wire.MsgTx

	// Received is the timestamp when the wallet learned about the transaction.
	//
	// Callers supply this explicitly so import/recovery paths can preserve the
	// wallet-observed time instead of defaulting to insertion time.
	//
	// This timestamp is stored in the database as UTC.
	Received time.Time

	// Block optionally records the transaction as already confirmed in the
	// provided block. When nil, the transaction is treated as unmined.
	//
	// The Store layer records factual transaction state. A non-nil Block means
	// the caller is inserting a row already anchored to a specific block in
	// wallet history; it does not ask the Store layer to infer publishing or
	// confirmation policy on the caller's behalf.
	//
	// NOTE: Coinbase transactions cannot exist in the mempool. Callers MUST
	// provide a non-nil Block when recording coinbase transactions.
	Block *Block

	// Status is the initial wallet-relative validity state for the
	// transaction.
	//
	// This Store-layer API inserts an already-constructed transaction row. It
	// does not build, sign, publish, or infer higher-level wallet policy.
	// Callers must therefore set Status explicitly instead of asking the Store
	// to guess how an app-layer workflow intends to use the row.
	//
	// Unmined inserts choose between TxStatusPending and TxStatusPublished.
	// Confirmed inserts (Block non-nil) must use TxStatusPublished to satisfy
	// the transaction-state invariants. TxStatusOrphaned is reserved for
	// coinbase rows and must not be used for ordinary transactions.
	Status TxStatus

	// Label is an optional label for the transaction.
	Label string

	// Credits maps wallet-owned output indexes to the resolved address that
	// makes the output ours.
	//
	// The output index is the map key, so duplicate credited outputs are
	// impossible by construction.
	//
	// A non-nil address is authoritative for ownership: the store resolves the
	// owning address row by that address's own script (PayToAddrScript),
	// not by the full output script. This lets a bare-multisig output the
	// wallet partly owns resolve to the wallet-owned member, whose script the
	// multisig output script itself would never match. For a single-address
	// output the member script equals the output script, so the lookup is
	// unchanged.
	//
	// Because that address is trusted as the owner, the store first validates
	// that the credited output actually pays it. Membership (not strict script
	// equality) is required so bare-multisig members pass, while an address the
	// output does not pay is rejected with ErrInvalidParam rather than
	// recording a UTXO owned by an unrelated address.
	//
	// A nil address means the caller has no resolved owner; the store then
	// keys ownership on the output's own script_pub_key
	// (`params.Tx.TxOut[index].PkScript`).
	//
	// NOTE: This only selects the address-ownership lookup key. The stored
	// UTXO always records the on-chain output script, never the member
	// script.
	Credits map[uint32]address.Address

	// CreditCandidates maps output indexes to addresses extracted from the
	// output script that may make the output wallet-owned.
	//
	// Scans and live notifications use candidates for automatic credits.
	// SQL excludes NoChainSync accounts here. Explicit Credits retain their
	// authoritative ownership semantics and bypass this automatic filter.
	//
	// Unlike Credits, candidates are not trusted ownership assertions. Batch
	// writers resolve them inside the same write transaction that records the
	// transaction, then copy only owned outputs into Credits before the normal
	// CreateTx validation and insert path runs. This is used by notification
	// paths where ownership can change between parsing a chain notification and
	// committing the batch.
	//
	// If the output script itself is wallet-owned, the batch writer records a
	// nil credit for that index so ownership is keyed on the on-chain script.
	// Only when the output script is not owned does it try the candidate
	// addresses, which supports bare-multisig outputs owned through one member
	// pubkey.
	CreditCandidates map[uint32][]address.Address
}

// TxBatchParams contains a wallet transaction batch and optional sync-tip
// update that should be applied atomically.
type TxBatchParams struct {
	// WalletID is the ID of the wallet receiving the batch.
	WalletID uint32

	// Transactions contains the transaction records to apply.
	Transactions []CreateTxParams

	// SyncedTo optionally records the wallet's new chain sync tip as part of
	// the same batch.
	SyncedTo *Block
}

// RewindWalletParams contains the wallet-scoped rewind target for a manual
// rescan. The block is the new synced tip for the wallet after transactions at
// and above the next height are detached from confirmed history.
type RewindWalletParams struct {
	// WalletID is the ID of the wallet to rewind.
	WalletID uint32

	// Block is the wallet's new synced-to block after the rewind.
	Block Block
}

// ScanHorizon records the highest recovered address index for one account
// branch.
type ScanHorizon struct {
	// Scope is the key scope containing the branch.
	Scope KeyScope

	// AccountID is the stable store-local row identity of the horizon's owning
	// account. SQL resolves horizons from this ID because names can change
	// and numberless imported accounts cannot be identified by account number.
	AccountID *uint32

	// Account is the recovery key derived from the account's store-local
	// AccountID for both full and targeted scans. Resolve ownership
	// through AccountID and derive from account metadata, not this key.
	Account uint32

	// AccountName is the human-readable account name observed with the horizon.
	// It is mutable metadata only and must not be used as the durable account
	// identity.
	AccountName string

	// Branch is the account branch number.
	Branch uint32

	// Index is the highest discovered address child index on the branch.
	Index uint32
}

// ScanBatchParams contains the database updates produced by one recovery scan
// batch.
type ScanBatchParams struct {
	// WalletID is the ID of the wallet receiving the batch.
	WalletID uint32

	// Horizons contains address horizon extensions discovered by the scan.
	Horizons []ScanHorizon

	// Transactions contains relevant transaction records found by the scan.
	Transactions []CreateTxParams

	// SyncedBlocks contains the synced block sequence to connect after writing
	// horizons and transactions. Targeted rescans leave this empty.
	SyncedBlocks []Block
}

// UpdateTxState contains one requested transaction-state change.
type UpdateTxState struct {
	// Block records the transaction as confirmed in the provided block.
	//
	// Nil clears any current block assignment and returns the row to an unmined
	// state.
	Block *Block

	// Status is the wallet-relative transaction state to store together with
	// the requested block assignment.
	Status TxStatus
}

// UpdateTxParams contains the mutable fields that UpdateTx may patch.
type UpdateTxParams struct {
	// WalletID is the ID of the wallet containing the transaction.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Txid is the hash of the transaction to update.
	Txid chainhash.Hash

	// Label optionally replaces the stored user-visible label.
	//
	// Nil leaves the label unchanged. The empty string is a valid value and
	// clears any prior label.
	Label *string

	// State optionally replaces the stored block/status view of the
	// transaction.
	//
	// Nil leaves the chain-state metadata unchanged.
	State *UpdateTxState
}

// GetTxQuery contains the parameters for querying a transaction. While a
// transaction hash (TxHash) is globally unique on the blockchain, the WalletID
// is necessary to retrieve wallet-specific metadata (e.g., labels, credits,
// debits) associated with that transaction. In a multi-wallet database, the
// same transaction might be relevant to multiple wallets, but its context
// (e.g., whether it's a credit or debit, and any custom labels) will differ
// for each wallet. The WalletID ensures the query returns the transaction's
// details from the correct wallet's perspective.
type GetTxQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Txid is the hash of the transaction to query.
	Txid chainhash.Hash
}

// GetTxDetailQuery contains the parameters for querying detailed transaction
// data for one wallet-scoped transaction.
type GetTxDetailQuery struct {
	// WalletID is the ID of the wallet to query.
	WalletID uint32

	// Txid is the hash of the transaction to query.
	Txid chainhash.Hash
}

// ListTxDetailsQuery contains the parameters for listing detailed transaction
// data using wallet tx-reader range semantics.
type ListTxDetailsQuery struct {
	// WalletID is the ID of the wallet to query.
	WalletID uint32

	// StartHeight is the starting height in wallet tx-reader semantics.
	StartHeight int32

	// EndHeight is the ending height in wallet tx-reader semantics.
	EndHeight int32
}

// ListTxnsQuery contains the parameters for listing transactions.
type ListTxnsQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// StartHeight is the starting block height for the query.
	StartHeight uint32

	// EndHeight is the ending block height for the query.
	EndHeight uint32

	// UnminedOnly, if true, switches ListTxns onto the dedicated no-confirming-
	// block read path.
	//
	// This path returns the active unmined set together with retained invalid
	// history rows that also no longer have a confirming block, such as
	// orphaned or failed transactions after rollback.
	//
	// This is not equivalent to using zero confirmations. The confirmed
	// height-range query cannot express "only rows with no block", so
	// StartHeight and EndHeight are ignored when this flag is set.
	UnminedOnly bool
}

// DeleteTxParams contains the parameters for the DeleteTx method.
type DeleteTxParams struct {
	// WalletID is the ID of the wallet containing the transaction.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Txid is the hash of the transaction to delete.
	Txid chainhash.Hash
}

// DeleteUnminedTxParams contains the parameters for removing one wallet-owned
// unmined transaction branch.
type DeleteUnminedTxParams struct {
	// WalletID is the ID of the wallet containing the transaction.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Txid is the hash of the unmined transaction to remove, together with
	// every recorded transaction that depends on it.
	Txid chainhash.Hash
}

// InvalidateUnminedTxParams contains the parameters for invalidating one
// wallet-owned unmined transaction branch.
type InvalidateUnminedTxParams struct {
	// WalletID is the ID of the wallet containing the transaction.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Txid is the hash of the unmined transaction to invalidate.
	Txid chainhash.Hash
}

// --------------------
// UTXOStore Types
// --------------------

// UtxoInfo represents an unspent transaction output (UTXO).
type UtxoInfo struct {
	// OutPoint is the outpoint of the UTXO.
	OutPoint wire.OutPoint

	// Amount is the value of the UTXO.
	Amount btcutil.Amount

	// PkScript is the public key script of the UTXO.
	PkScript []byte

	// addressPayload holds the first destination's network-independent bytes.
	addressPayload []byte

	// Received is the timestamp when the UTXO was received.
	Received time.Time

	// FromCoinBase indicates whether the UTXO is from a coinbase
	// transaction.
	FromCoinBase bool

	// addressClass selects the network-specific address constructor. The
	// zero value leaves uncached rows on the ordinary script parser.
	addressClass txscript.ScriptClass

	// Height is the block height of the UTXO.
	//
	// Unconfirmed UTXOs use the sentinel value UnminedHeight.
	Height uint32

	// AccountName is the name of the wallet account this UTXO belongs to.
	// Populated by the SQL backends from accounts.account_name in the
	// same query that returns the UTXO row; no follow-up store call is
	// needed.
	AccountName string

	// AddrType is the address type of the UTXO's credited address (P2PKH,
	// P2WKH, etc.). Sourced from addresses.type_id; lets coin selection
	// reason about output type without a follow-up address read.
	AddrType AddressType

	// HasScript is true when the credited address has a persisted
	// encrypted script (e.g. a P2WSH script-only import). Sourced from
	// LEFT JOIN address_secrets so watch-only addresses without any
	// secret row report false rather than dropping out of the result.
	HasScript bool

	// Spendable optionally overrides wallet-level spendability for outputs
	// without a local signing path, including imported account children and
	// raw imports without private-key ciphertext.
	Spendable *bool

	// IsLocked is true when the UTXO has an active (non-expired) lease.
	// SQL Stores compare the cached lease deadline with the reference time
	// for the read so the wallet can skip a per-row lease lookup.
	IsLocked bool

	// HasConflictingTx reports a known unconfirmed double spend affecting
	// this output's transaction or one of its unconfirmed ancestors.
	// Balances and automatic input selection exclude flagged outputs;
	// explicit inputs may choose one compatible branch. Only transactions
	// known to the wallet are considered, so this is not a mempool check.
	// Excluding all competing branches can make balances understate funds.
	HasConflictingTx bool

	// KeyScope is the BIP-43 key scope (purpose + coin type) of the
	// account that owns this UTXO, sourced from key_scopes. Callers use it
	// instead of deriving a scope from AddrType, which is lossy (a P2WPKH
	// change output under a BIP0049Plus account would misreport as
	// BIP0084).
	KeyScope KeyScope

	// SyncedHeight carries the synced tip from the same committed wallet
	// view as the UTXO. SQL backends set -1 when the wallet is unsynced
	// or its checkpoint
	// exceeds math.MaxInt32.
	SyncedHeight int32
}

// GetUtxoQuery contains the parameters for querying a UTXO.
type GetUtxoQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// OutPoint is the outpoint of the UTXO to query.
	OutPoint wire.OutPoint
}

// GetUtxosQuery contains the parameters for querying several UTXOs from one
// view of the UTXO set.
type GetUtxosQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// OutPoints lists the outpoints to query. The result holds one entry
	// per outpoint, in the same order.
	OutPoints []wire.OutPoint
}

// ListUtxosQuery holds the set of options for a ListUTXOs query.
type ListUtxosQuery struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope optionally restricts the listing to a single key scope. When
	// Account or AccountName is also set, Scope is required to
	// disambiguate cross-scope account reuse: account numbers are
	// allocated per scope and account names are unique only within a
	// scope.
	Scope *KeyScope

	// Account optionally restricts the listing to one BIP44 account
	// number. When Account is set, callers must also set Scope so the
	// filter is uniquely scoped (see Scope above). Account is mutually
	// exclusive with AccountName.
	Account *uint32

	// AccountName optionally restricts the listing to a single account
	// by name. Account names are unique within a scope, so AccountName
	// requires Scope. AccountName is mutually exclusive with Account:
	// the caller picks one disambiguation handle, not both.
	// AccountName is the public-facing handle for imported accounts and raw
	// imported addresses, which have no wallet-derived account number.
	AccountName *string

	// MinConfs optionally requires each returned UTXO to have at least this
	// many confirmations.
	MinConfs *int32

	// MaxConfs optionally requires each returned UTXO to have at most this
	// many confirmations.
	MaxConfs *int32
}

// ErrListUtxosQueryAccountWithoutScope is returned by
// ListUtxosQuery.Validate when Account is set but Scope is not.
// Account numbers are allocated per-scope on legacy wallets, so a UTXO
// listing filtered by account number alone would silently mix outputs
// across scopes.
var ErrListUtxosQueryAccountWithoutScope = errors.New(
	"list utxos: Account requires Scope to disambiguate per-scope " +
		"account-number reuse",
)

// ErrListUtxosQueryNameWithoutScope is returned by
// ListUtxosQuery.Validate when AccountName is set but Scope is not.
// Account names are unique only within a scope; a name-only UTXO
// listing would return outputs across scopes (or depend on
// backend-specific lookup behavior).
var ErrListUtxosQueryNameWithoutScope = errors.New(
	"list utxos: AccountName requires Scope (account names are " +
		"scope-unique)",
)

// ErrListUtxosQueryAccountAndName is returned by
// ListUtxosQuery.Validate when both Account and AccountName are set.
// The two fields are mutually exclusive: picking one disambiguates
// the account, picking both is contradictory.
var ErrListUtxosQueryAccountAndName = errors.New(
	"list utxos: Account and AccountName are mutually exclusive",
)

// Validate returns ErrListUtxosQueryAccountWithoutScope when Account
// is set without Scope, ErrListUtxosQueryNameWithoutScope when
// AccountName is set without Scope, or
// ErrListUtxosQueryAccountAndName when both are set. All other
// parameter combinations are accepted.
func (q ListUtxosQuery) Validate() error {
	if q.Account != nil && q.AccountName != nil {
		return ErrListUtxosQueryAccountAndName
	}

	if q.Account != nil && q.Scope == nil {
		return ErrListUtxosQueryAccountWithoutScope
	}

	if q.AccountName != nil && q.Scope == nil {
		return ErrListUtxosQueryNameWithoutScope
	}

	return nil
}

// LeaseOutputParams contains the parameters for leasing a UTXO.
type LeaseOutputParams struct {
	// WalletID is the ID of the wallet containing the UTXO.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// ID is the lock ID for the UTXO.
	ID [32]byte

	// OutPoint is the outpoint of the UTXO to lock.
	OutPoint wire.OutPoint

	// Duration is the duration to lock the UTXO for. It must be zero when
	// NoExpiry is set. A same-ID renewal of a lease without expiry ignores
	// it and keeps the lease without expiry.
	Duration time.Duration

	// NoExpiry requests a lease without expiration. It lasts until its owner
	// releases it or a confirmed transaction spends the output.
	NoExpiry bool
}

// Validate rejects a lease request whose lifetime is not exactly one of a
// positive duration or NoExpiry.
func (p LeaseOutputParams) Validate() error {
	return validateLeaseLifetime(p.Duration, p.NoExpiry)
}

// LeaseOutputsParams contains the parameters for leasing a complete set of
// UTXOs under one lock ID in one atomic operation.
type LeaseOutputsParams struct {
	// WalletID is the ID of the wallet containing the UTXOs.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// ID is the lock ID shared by every lease in the set.
	ID [32]byte

	// OutPoints is the complete, duplicate-free set of UTXOs to lock.
	OutPoints []wire.OutPoint

	// Duration is the duration to lock every UTXO for. It must be zero when
	// NoExpiry is set. A same-ID renewal of a lease without expiry ignores
	// it and keeps the lease without expiry.
	Duration time.Duration

	// NoExpiry requests leases without expiration. Each lasts until its owner
	// releases it or a confirmed transaction spends the output.
	NoExpiry bool
}

// Validate rejects set requests that no backend can honor before any write is
// attempted. Duplicates are rejected rather than collapsed because a duplicate
// means the caller's view of its own set is wrong, and the same-ID renewal
// path would otherwise hide that silently.
func (p LeaseOutputsParams) Validate() error {
	err := validateLeaseLifetime(p.Duration, p.NoExpiry)
	if err != nil {
		return err
	}

	if len(p.OutPoints) == 0 {
		return fmt.Errorf("%w: lease set must not be empty",
			ErrInvalidParam)
	}

	seen := make(map[wire.OutPoint]struct{}, len(p.OutPoints))
	for _, outPoint := range p.OutPoints {
		if _, ok := seen[outPoint]; ok {
			return fmt.Errorf("%w: duplicate outpoint %s in lease set",
				ErrInvalidParam, outPoint)
		}

		seen[outPoint] = struct{}{}
	}

	return nil
}

// validateLeaseLifetime requires a positive duration for a timed lease and no
// duration for a lease without expiry.
func validateLeaseLifetime(duration time.Duration, noExpiry bool) error {
	if noExpiry {
		if duration != 0 {
			return fmt.Errorf("%w: lease without expiry cannot have "+
				"a duration", ErrInvalidParam)
		}

		return nil
	}

	if duration <= 0 {
		return fmt.Errorf("%w: lease duration must be positive",
			ErrInvalidParam)
	}

	return nil
}

// ReleaseOutputParams contains the parameters for releasing a UTXO lease.
type ReleaseOutputParams struct {
	// WalletID is the ID of the wallet containing the UTXO.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// ID is the lock ID of the UTXO to unlock.
	ID [32]byte

	// OutPoint is the outpoint of the UTXO to unlock.
	OutPoint wire.OutPoint
}

// LeasedOutput represents a UTXO that is currently locked.
type LeasedOutput struct {
	// OutPoint is the outpoint of the locked UTXO.
	OutPoint wire.OutPoint

	// LockID is the ID of the lock.
	LockID LockID

	// Expiration is the time when the lock expires. It is zero when NoExpiry
	// is set.
	Expiration time.Time

	// NoExpiry reports that the lease has no expiration. It lasts until its
	// owner releases it or a confirmed transaction spends the output.
	NoExpiry bool
}

// BalanceResult represents one wallet-scoped balance view after applying the
// requested filters.
type BalanceResult struct {
	// Total sums matching unspent outputs, including leased outputs,
	// excluding those marked HasConflictingTx. Local Pending credits can
	// contribute even when omitted from discovery.
	Total btcutil.Amount

	// Locked is the subset of Total currently covered by active output leases.
	Locked btcutil.Amount
}

// BalanceParams contains the parameters for the Balance method.
type BalanceParams struct {
	// WalletID is the ID of the wallet to query.
	//
	// NOTE: uint32 is used to ensure compatibility with standard SQL
	// databases (signed 64-bit integers).
	WalletID uint32

	// Scope optionally restricts the balance to a single key scope. When
	// Account is also set, Scope is required to disambiguate cross-scope
	// account-number reuse: legacy wallets allocate account numbers per
	// scope, so the same account number (e.g. 0) can appear under
	// BIP-0049 and BIP-0084 simultaneously, and balance reads filtered by
	// account number alone overcount across scopes.
	Scope *KeyScope

	// Account optionally restricts the balance to one BIP44 account
	// number. When Account is set, callers should also set Scope so the
	// filter is uniquely scoped (see Scope above).
	Account *uint32

	// MinConfs optionally requires each counted output to have at least
	// this many confirmations.
	MinConfs *int32

	// MaxConfs optionally requires each counted output to have at most
	// this many confirmations.
	MaxConfs *int32

	// CoinbaseMaturity optionally requires coinbase outputs to have at
	// least this many confirmations before they count toward the returned
	// balance result. Non-coinbase outputs ignore this filter.
	CoinbaseMaturity *int32

	// Name optionally restricts the balance to a single account by name.
	// Account names are unique within a scope, so Name requires Scope.
	// Name is mutually exclusive with Account: callers either know the
	// raw account number (Account) or the account name (Name), never
	// both. Name is the public-facing handle for imported accounts and raw
	// imported addresses, which have no wallet-derived account number.
	Name *string
}

// ErrBalanceParamsAccountWithoutScope is returned by BalanceParams.Validate
// when Account is set but Scope is not. Account numbers are allocated
// per-scope on legacy wallets, so a balance read filtered by account number
// without a scope filter would silently overcount across scopes.
var ErrBalanceParamsAccountWithoutScope = errors.New(
	"balance: Account requires Scope to disambiguate per-scope " +
		"account-number reuse",
)

// ErrBalanceParamsNameWithoutScope is returned by BalanceParams.Validate
// when Name is set but Scope is not. Account names are unique only within
// a scope; a name-only balance query would sum across scopes (or depend
// on backend-specific lookup behavior).
var ErrBalanceParamsNameWithoutScope = errors.New(
	"balance: Name requires Scope (account names are scope-unique)",
)

// ErrBalanceParamsAccountAndName is returned by BalanceParams.Validate when
// both Account and Name are set. The two fields are mutually exclusive:
// picking one disambiguates the account, picking both is contradictory.
var ErrBalanceParamsAccountAndName = errors.New(
	"balance: Account and Name are mutually exclusive",
)

// Validate returns ErrBalanceParamsAccountWithoutScope when Account is set
// without Scope, ErrBalanceParamsNameWithoutScope when Name is set without
// Scope, or ErrBalanceParamsAccountAndName when both are set. All other
// parameter combinations are accepted.
func (p BalanceParams) Validate() error {
	if p.Account != nil && p.Name != nil {
		return ErrBalanceParamsAccountAndName
	}

	if p.Account != nil && p.Scope == nil {
		return ErrBalanceParamsAccountWithoutScope
	}

	if p.Name != nil && p.Scope == nil {
		return ErrBalanceParamsNameWithoutScope
	}

	return nil
}

// LockID represents a unique context-specific ID assigned to an output lock.
type LockID [32]byte

// DerivedAddressData contains the derived address information returned by
// the AddressDerivationFunc callback.
type DerivedAddressData struct {
	// ScriptPubKey is the script public key for the derived address.
	ScriptPubKey []byte

	// PubKey is the serialized public key for the derived address when one is
	// available. Script-only addresses leave this empty.
	PubKey []byte
}

// AddressDerivationParams contains the wallet-side data needed to derive a
// store-allocated address.
type AddressDerivationParams struct {
	// AccountID is the optional store-local account identity for the account
	// whose public key is deriving this address.
	AccountID *uint32

	// Scope is the key scope that owns the derived address.
	Scope KeyScope

	// DerivedAccountNumber is the known BIP44 account number, never a row ID.
	// It is nil only when an imported account's number is unknown. A number
	// does not mean the wallet derived the account key; imported keys derive
	// children from AccountPubKey, Branch and Index in either case.
	DerivedAccountNumber *uint32

	// Branch is the BIP44 branch number (0=external, 1=internal/change).
	Branch uint32

	// Index is the BIP44 child index allocated by the store.
	Index uint32

	// AddrType is the address type selected from the account's effective
	// address schema for Branch.
	AddrType AddressType

	// AccountPubKey is the account-level extended public key in plaintext.
	AccountPubKey []byte
}
