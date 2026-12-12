package db

import (
	"context"
	"errors"
	"iter"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
)

var (
	// ErrWalletNotFound is returned when a wallet is not found in the
	// database.
	ErrWalletNotFound = errors.New("wallet not found")

	// ErrWalletExists reports an occupied wallet name without changing its
	// existing rows or credentials.
	ErrWalletExists = errors.New("wallet already exists")

	// ErrAddressTypeNotFound is returned when an address type is not found.
	ErrAddressTypeNotFound = errors.New("address type not found")

	// ErrSecretNotFound is returned when a secret is not found or is empty
	// in the database.
	ErrSecretNotFound = errors.New("secret not found")

	// ErrWatchOnlyViolation is returned when an operation violates watch-only
	// invariants. Watch-only means the wallet or address lacks private key
	// material and cannot sign transactions.
	ErrWatchOnlyViolation = errors.New("watch-only invariant violation")

	// ErrNilDB is returned when a nil database connection pointer is
	// provided to the wallet.
	ErrNilDB = errors.New("wallet requires a non-nil database connection")

	// ErrAccountNotFound is returned when an account is not found in the
	// database.
	ErrAccountNotFound = errors.New("account not found")

	// ErrAccountOperationUnsupported reports that the stored account policy
	// cannot satisfy an operation's requirements, before any mutation.
	ErrAccountOperationUnsupported = errors.New("account operation unsupported")

	// ErrAccountNameConflict is returned when an account name is already in use
	// within a wallet and key scope.
	ErrAccountNameConflict = errors.New("account name conflict")

	// ErrAccountIdentityCollision reports an XPub payload already owning a
	// corresponding branch schema anywhere in the wallet.
	ErrAccountIdentityCollision = errors.New("account identity collision")

	// ErrAccountNumberConflict reports an occupied derived account number
	// within a key scope, distinct from an occupied name.
	ErrAccountNumberConflict = errors.New("account number conflict")

	// ErrAddressNotFound is returned when an address is not found in the
	// database.
	ErrAddressNotFound = errors.New("address not found")

	// ErrAddressAlreadyExists identifies the wallet/script uniqueness
	// rejection, allowing raw imports to reuse stored data after rollback.
	ErrAddressAlreadyExists = errors.New("address already exists")

	// ErrIndeterminateCommit reports an unknown durable write outcome.
	// Store callers must not retry the mutation or resolve it by readback.
	ErrIndeterminateCommit = dbruntime.ErrAmbiguousTxCommit

	// ErrKeyScopeNotFound is returned when a key scope is not found in the
	// database.
	ErrKeyScopeNotFound = errors.New("key scope not found")

	// ErrUnknownKeyScope is returned when a key scope is not found in
	// ScopeAddrMap.
	ErrUnknownKeyScope = errors.New("unknown scope in ScopeAddrMap")

	// ErrInvalidAccountQuery is returned when both or neither account filters
	// are provided in GetAccount or RenameAccount.
	ErrInvalidAccountQuery = errors.New(
		"exactly one of Name or AccountNumber must be provided",
	)

	// ErrInvalidAddressQuery is returned when GetAddressQuery has invalid
	// field combinations.
	ErrInvalidAddressQuery = errors.New("ScriptPubKey must be provided")

	// ErrInvalidPageLimit is returned when a paginated query is called with a
	// zero page limit.
	ErrInvalidPageLimit = page.ErrInvalidLimit

	// ErrMissingScriptPubKey is returned when creating an imported
	// address without the required script public key.
	ErrMissingScriptPubKey = errors.New("script pubkey required")

	// ErrMissingAccountPublicKey is returned when an imported account is
	// missing the public key.
	ErrMissingAccountPublicKey = errors.New(
		"imported account requires a public key",
	)

	// ErrMissingAccountName is returned when an account is being created
	// without a name.
	ErrMissingAccountName = errors.New("account name is required")

	// ErrMissingField is returned when required request fields are missing.
	ErrMissingField = errors.New("missing required field")

	// ErrReservedAccountName is returned when a caller-initiated account
	// operation targets the reserved wallet-level imported bucket name
	// (DefaultImportedAccountName). Raw single imports use that alias in
	// compatibility responses and filters, but SQL must not materialize it as
	// an account row; neither derived, imported-xpub, nor rename public APIs
	// may occupy it.
	ErrReservedAccountName = errors.New(
		"account name is reserved for the imported bucket",
	)

	// ErrMaxAccountNumberReached indicates that no more accounts can be created
	// within a key scope because the account number counter has reached its
	// maximum representable value.
	ErrMaxAccountNumberReached = errors.New("max account number reached")

	// ErrMaxAddressIndexReached indicates that no more addresses can be
	// created within a branch because the address index counter has reached
	// its maximum representable value.
	ErrMaxAddressIndexReached = errors.New("max address index reached")

	// ErrAddressChildUnavailable marks a consumed leaf that cannot be returned,
	// either because HD derivation rejected it or its script is already owned.
	// Other derivation or database errors must roll back the allocation.
	ErrAddressChildUnavailable = errors.New("address child unavailable")

	// ErrAccountChildUnavailable marks an account number whose hardened
	// account child was rejected by HD derivation. Sequential creation moves
	// to the next number, up to a small bound, and the skipped number stays
	// consumed once a later one commits; an exact request fails. Other
	// derivation or database errors must roll back the allocation.
	ErrAccountChildUnavailable = errors.New("account child unavailable")

	// ErrTxNotFound is returned when a transaction is not found in the
	// database.
	ErrTxNotFound = errors.New("tx not found")

	// ErrTxAlreadyExists is returned when CreateTx is asked to insert a
	// wallet-scoped transaction hash that already exists.
	ErrTxAlreadyExists = errors.New("tx already exists")

	// ErrBlockNotFound is returned when a transaction operation references a
	// block height that does not exist in the Wallet's recorded block history.
	ErrBlockNotFound = errors.New("block not found")

	// ErrBlockMismatch is returned when a transaction operation references a
	// block height whose stored hash or timestamp does not match the supplied
	// block metadata.
	ErrBlockMismatch = errors.New("block metadata mismatch")

	// ErrUtxoNotFound is returned when a UTXO is not found in the database.
	ErrUtxoNotFound = errors.New("utxo not found")

	// ErrTxInputConflict is returned when a recorded confirmed transaction
	// already spends an input, or selected input ancestry is incompatible.
	ErrTxInputConflict = errors.New(
		"transaction input conflicts with another wallet spend",
	)

	// ErrTxInputInvalidParent is returned when an unconfirmed CreateTx
	// references a known invalid parent transaction.
	ErrTxInputInvalidParent = errors.New(
		"transaction input spends wallet output with invalid parent",
	)
)

// Store defines the set of database operations used by the wallet.
//
// NOTE: Ideally each wallet component/manager should depend on a small,
// purpose-built interface (for example, the UtxoManager should only depend on
// UTXOStore). However, the wallet is still a monolithic struct and its managers
// are currently only separated by files, all implemented as methods on Wallet.
// Until we break the wallet into independent components, we use this monolithic
// Store abstraction as a transitional step.
//
// For this PR, Store includes wallet, account, address, UTXO, and tx store
// interfaces.
//
// TODO(yy): Break down wallet managers into independent components.
type Store interface {
	WalletStore
	AccountStore
	AddressStore
	UTXOStore
	TxStore

	// StatsSnapshot returns the current runtime counters tracked by the
	// backend.
	// Backends without SQL classification support may return an empty snapshot.
	StatsSnapshot() dbruntime.StatsSnapshot
}

// WalletStore defines the methods for wallet-level operations.
type WalletStore interface {
	// LoadWatchSet returns eligible receiving scripts and spend outpoints
	// from one storage snapshot. It does not activate native subscriptions.
	// The outpoints include the foreign inputs (inputs that spend no wallet
	// credit) of the owned branch: the eligible unmined transactions that
	// create or spend a credit, plus the recorded unmined transactions they
	// descend from. A confirmed competitor that spends one is then delivered
	// and replaces the unmined claimant. A transaction recorded only because
	// it spends a watched input is not on the branch, so a chain of
	// replacements cannot grow the set.
	LoadWatchSet(ctx context.Context, walletID uint32) (WatchSet, error)

	// CreateWallet creates a wallet and returns its information. An occupied
	// name returns ErrWalletExists without modifying the existing wallet.
	CreateWallet(ctx context.Context, params CreateWalletParams) (
		*WalletInfo, error)

	// GetWallet retrieves information about a wallet given its name. SQL
	// multi-wallet backends return ErrWalletNotFound when the wallet name is
	// unknown. The legacy kvdb backend is a single-wallet adapter and echoes
	// the requested name without validating it.
	GetWallet(ctx context.Context, name string) (*WalletInfo, error)

	// ListWallets returns one page of wallets for the given query, including a
	// next-cursor for the following page.
	ListWallets(ctx context.Context, query ListWalletsQuery) (
		page.Result[WalletInfo, uint32], error)

	// IterWallets returns an iterator that fetches pages transparently and
	// yields wallets one by one until exhaustion or error.
	IterWallets(ctx context.Context,
		query ListWalletsQuery) iter.Seq2[WalletInfo, error]

	// ListSyncedBlocks returns the wallet's synced block metadata for the
	// requested inclusive height range, returning ErrBlockNotFound if any
	// requested height has no recorded block.
	ListSyncedBlocks(ctx context.Context,
		query ListSyncedBlocksQuery) ([]Block, error)

	// UpdateWallet updates various properties of a wallet, such as its
	// birthday, birthday block, or sync state. SQL multi-wallet backends
	// return ErrWalletNotFound when the wallet ID is unknown. The legacy kvdb
	// backend is a single-wallet adapter and ignores WalletID.
	UpdateWallet(ctx context.Context, params UpdateWalletParams) error

	// GetEncryptedHDSeed retrieves the encrypted Hierarchical
	// Deterministic (HD) seed (the encrypted master HD private key) of
	// the wallet. This seed is sensitive information and is returned in
	// its encrypted form. It returns the encrypted seed as a byte slice
	// or an error if the retrieval fails.
	GetEncryptedHDSeed(ctx context.Context, walletID uint32) ([]byte, error)

	// GetWalletSecrets retrieves the encrypted wallet secret material for the
	// given wallet. Every wallet secret row includes master private parameters
	// and the encrypted script crypto key; watch-only wallets omit only private
	// key material. If the wallet exists but its wallet_secrets row is missing,
	// it returns ErrSecretNotFound rather than ErrWalletNotFound.
	GetWalletSecrets(ctx context.Context, walletID uint32) (*WalletSecrets,
		error)

	// UpdateWalletSecrets updates the secrets for the wallet.
	UpdateWalletSecrets(ctx context.Context,
		params UpdateWalletSecretsParams) error
}

// AccountStore defines the database actions for managing accounts.
// Creation rejects overlapping XPub identities wallet-wide without committing
// rows, allocation, or secrets. Name and supported exact-number conflicts take
// precedence over ErrAccountIdentityCollision, even before children exist.
type AccountStore interface {
	// GetKeyScopeSchema reads the persisted scope schema, independently of
	// account overrides, or returns ErrKeyScopeNotFound when absent.
	GetKeyScopeSchema(ctx context.Context, walletID uint32,
		scope KeyScope) (ScopeAddrSchema, error)

	// CreateDerivedAccount creates a new derived account with the given
	// name and scope. Stores honor an optional exact AccountNumber and
	// advance the cursor without consuming lower holes. Occupied names or
	// numbers are rejected without replacing their keys. The store
	// invokes deriveFn to obtain the wallet-derived account material
	// and persists it with the row.
	//
	// SQL creates a missing scope using AddrSchema or the canonical default,
	// without coin keys; spendable scopes may later gain key_scope_secrets.
	// KVDB exact creation uses its native scope, coin keys and default account
	// zero, reusing that default for a same-transaction zero request.
	// Sequential KVDB creation requires an existing scope. Supplied schemas
	// must match.
	CreateDerivedAccount(ctx context.Context,
		params CreateDerivedAccountParams,
		deriveFn AccountDerivationFunc) (*AccountInfo, error)

	// CreateDerivedAccounts atomically validates, classifies, derives, and
	// inserts missing exact-numbered accounts for one scope in a single
	// Store write tx. On SQL an existing account matches only when it is
	// derived with the same name and NoChainSync policy, and otherwise
	// fails the batch with ErrAccountNumberConflict (or
	// ErrAccountNameConflict on name conflicts). KVDB ignores NoChainSync
	// and reports false. Returned balances are not loaded and are always
	// zero for both newly created and reused accounts.
	CreateDerivedAccounts(ctx context.Context,
		params CreateDerivedAccountsParams,
		deriveFn AccountDerivationFunc) ([]AccountInfo, error)

	// CreateImportedAccount stores an imported account identified by
	// an extended public key. Returns the persisted account as an
	// AccountInfo populated with the durable fields the wallet
	// expects (PublicKey, MasterKeyFingerprint, etc.). A known AccountNumber
	// occupies the account-number namespace and advances its sequential cursor.
	// kvdb retains that number in its existing watch-only row and metadata.
	//
	// If the key scope does not exist, it will be automatically created
	// using the address schema from ScopeAddrMap with no coin public/private
	// key material. Spendable scopes may later gain a key_scope_secrets row;
	// watch-only scopes remain absent from that table.
	CreateImportedAccount(ctx context.Context,
		params CreateImportedAccountParams) (*AccountInfo, error)

	// CreateImportedAccounts atomically validates and inserts all
	// imported accounts in a single Store write tx, rolling back every
	// created scope, row, and secret on error. DryRun entries are
	// rejected with ErrInvalidParam.
	CreateImportedAccounts(ctx context.Context,
		params []CreateImportedAccountParams) ([]AccountInfo, error)

	// GetAccount retrieves information about a specific account,
	// identified by its name or account number within a given key scope.
	// It returns an AccountInfo struct containing the account's properties
	// or an error if the account is not found.
	GetAccount(ctx context.Context, query GetAccountQuery) (
		*AccountInfo, error)

	// GetAccountSecret retrieves encrypted account-level signing material
	// for one account. The result contains encrypted material only; callers
	// must use the wallet key vault to decrypt it.
	GetAccountSecret(ctx context.Context, query GetAccountSecretQuery) (
		*AccountSecret, error)

	// ListAccounts returns a slice of AccountInfo for all accounts,
	// optionally filtered by name or key scope. It returns an empty slice
	// if no accounts are found.
	ListAccounts(ctx context.Context, query ListAccountsQuery) (
		[]AccountInfo, error)

	// RenameAccount changes the name of an account. The account can be
	// identified by its old name or its account number. It returns an
	// error if the renaming fails.
	RenameAccount(ctx context.Context, params RenameAccountParams) error
}

// AddressDerivationFunc derives address data after a SQL backend allocates an
// address index. The callback receives a value struct so new derivation inputs
// can be added without changing every call site again.
type AddressDerivationFunc func(ctx context.Context,
	params AddressDerivationParams) (*DerivedAddressData, error)

// AccountDerivationFunc obtains wallet-derived account material without
// touching database transactions. Single-account creation calls it after
// allocating the account number. Batch creation calls it during preflight for
// each missing requested account number before advancing the scope cursor.
//
// The callback receives the wallet mode loaded by
// ops.PrepareWalletForAccountCreation. It MUST NOT call db.Store methods or
// open a walletdb transaction: the store is already inside a write tx and
// nested access can deadlock (SQLite) or break tx semantics.
//
// Return an error matching ErrAccountChildUnavailable only when the account
// child itself is invalid, so sequential creation can move past it.
type AccountDerivationFunc func(ctx context.Context, scope KeyScope,
	accountNumber uint32,
	walletIsWatchOnly bool) (*DerivedAccountData, error)

// DerivedAccountData carries the wallet-derived account material persisted
// alongside an allocated derived account number.
//
// Validation rules enforced by CreateDerivedAccountWithOps:
//   - PublicKey must be non-empty.
//   - EncryptedPrivateKey may be nil only if walletIsWatchOnly is true.
type DerivedAccountData struct {
	// PublicKey is the plaintext account-level extended public key.
	PublicKey []byte

	// EncryptedPrivateKey is the encrypted account-level extended private
	// key. Nil only when the wallet is watch-only.
	EncryptedPrivateKey []byte

	// MasterKeyFingerprint is the fingerprint of the root master key
	// (BIP32 m/) corresponding to PublicKey.
	MasterKeyFingerprint uint32
}

// AddressStore defines the database actions for managing addresses.
//
//nolint:interfacebloat // Address reads and writes share one Store boundary.
type AddressStore interface {
	// NewDerivedAddresses atomically allocates count children (count must
	// be at least 1) in order. Errors return no addresses. SQL backends skip
	// already-owned scripts to allocate fresh addresses, and on terminal
	// exhaustion commit all attempted indexes (including valid candidates)
	// without inserting any batch rows. Kvdb preserves legacy waddrmgr
	// derivation semantics without skipping colliding raw imports, so a
	// colliding child returns that script and reassigns its owner to the
	// derived account. An ambiguous commit must never be retried
	// automatically. RequireChainSync applies before mutation.
	NewDerivedAddresses(ctx context.Context, params NewDerivedAddressParams,
		count uint32) ([]AddressInfo, error)

	// NewDerivedAddress creates a new HD-derived address for the specified
	// account and key scope. The concrete backend owns address derivation:
	// SQL backends use their configured AddressDerivationFunc, while kvdb
	// preserves legacy waddrmgr derivation semantics.
	// RequireChainSync rejects an excluded account before counter allocation
	// or derivation, using the account read already required by the operation.
	NewDerivedAddress(ctx context.Context,
		params NewDerivedAddressParams) (*AddressInfo, error)

	// NewImportedAddress imports a new address, script, or private key.
	// If a private key is provided in the parameters, the address will
	// be spendable. Otherwise, it will be imported as watch-only. It
	// returns information about the imported address or an error if the
	// import fails.
	// Imports without private keys reuse an existing wallet/script record
	// after admission, preserving ownership, metadata, and secrets.
	// Private-key imports retain their existing duplicate errors.
	// ErrIndeterminateCommit returns no record and must not be retried.
	NewImportedAddress(ctx context.Context,
		params NewImportedAddressParams) (*AddressInfo, error)

	// GetAddress retrieves information about a specific address. It
	// returns an AddressInfo struct containing the address's properties or
	// an error if the address is not found.
	GetAddress(ctx context.Context, query GetAddressQuery) (*AddressInfo, error)

	// ResolveOwnedAddresses resolves a batch of script pubkeys to the subset
	// that is owned by the wallet in a single store operation. It is intended
	// to replace a per-script GetAddress loop on hot paths such as transaction-
	// output ownership filtering.
	//
	// The result is keyed by string(ScriptPubKey). Only wallet-owned scripts
	// appear in the map: a script absent from the result is simply not owned
	// by the wallet (the batched equivalent of GetAddress returning
	// ErrAddressNotFound), which is not an error. Both the wallet ID and the
	// supplied script set constrain the lookup.
	//
	// An empty or nil ScriptPubKeys slice returns an empty, non-nil map
	// without issuing a backend query or returning an error.
	ResolveOwnedAddresses(ctx context.Context,
		query ResolveOwnedAddressesQuery) (
		map[string]*AddressInfo, error)

	// ListAddresses returns one page of addresses for the given query,
	// including a next-cursor for the following page.
	ListAddresses(ctx context.Context, query ListAddressesQuery) (
		page.Result[AddressInfo, uint32], error)

	// IterAddresses returns an iterator that fetches pages transparently and
	// yields addresses one by one until exhaustion or error.
	IterAddresses(ctx context.Context,
		query ListAddressesQuery) iter.Seq2[AddressInfo, error]

	// ListAddressBalances sums the current credits of each address owned by
	// the named account. It counts the outputs ListUTXOs would return for
	// that account, minus those marked HasConflictingTx, so callers get the
	// same sums without materializing a ListUTXOs listing themselves.
	//
	// The result is keyed by string(ScriptPubKey). Addresses without counted
	// credits are absent, as is every address of an unknown account; neither
	// case is an error.
	ListAddressBalances(ctx context.Context,
		query ListAddressBalancesQuery) (map[string]btcutil.Amount, error)

	// OldestUnusedOrNewAddress returns the unused HD-derived child with the
	// lowest index on the selected branch, or allocates exactly one when the
	// branch has none. The check and the fallback allocation are atomic
	// against every allocation on the account, including from other
	// processes, so concurrent callers on an empty branch receive the same
	// child. Account resolution and RequireChainSync follow
	// NewDerivedAddresses. A found child is read without taking the
	// allocation lock; only a miss pays for a write transaction. Errors
	// return no address, and the allocation path reports the same error
	// identities as NewDerivedAddresses.
	OldestUnusedOrNewAddress(ctx context.Context,
		params NewDerivedAddressParams) (*AddressInfo, error)

	// GetAddressSecret retrieves the encrypted secret material for a given
	// address. Returns the AddressSecret containing encrypted private key
	// and scripts, or an error if the secret does not exist.
	GetAddressSecret(ctx context.Context,
		query GetAddressSecretQuery) (*AddressSecret, error)

	// ListAddressTypes returns all supported address types along with their
	// readable descriptions, wrapped in AddressTypeInfo values.
	ListAddressTypes(ctx context.Context) ([]AddressTypeInfo, error)

	// GetAddressType returns the AddressTypeInfo associated with the given
	// address type identifier. An error is returned if the type is unknown.
	GetAddressType(ctx context.Context, id AddressType) (AddressTypeInfo, error)
}

// TxStore defines the database actions for managing transaction records.
//
// Every write that changes the transaction graph (CreateTx, UpdateTx,
// ApplyTxBatch, ApplyScanBatch, DeleteTx, DeleteUnminedTx,
// InvalidateUnminedTx, RewindWallet and DisconnectBlock) keeps the anchor
// invariant in the same database transaction: an unmined transaction that
// creates and spends no credit stays recorded only while it is on the owned
// branch of LoadWatchSet or shares an input with a transaction on it. Such a
// transaction is recorded because it spends a watched foreign input, and once
// the write ends that anchor the watch set can no longer see it confirm, so
// the write deletes it rather than leave it unmined for good.
//
//nolint:interfacebloat // Transitional tx migration keeps routes grouped.
type TxStore interface {
	// CreateTx atomically records a transaction row and its associated credits
	// in the database. This Store-layer API persists already-constructed
	// wallet history; it does not build or publish transactions on the
	// caller's behalf.
	//
	// Records all transaction inputs and wallet-owned outputs. Unconfirmed
	// competitors may coexist until a transaction confirms, replacing its
	// direct competitors and failing their unconfirmed descendants.
	// Re-observing a confirmed, Replaced or Failed transaction without a
	// confirming block does not revive it or add credits. A confirming block
	// can restore a previously Replaced or Failed transaction.
	//
	// CreateTx is also responsible for recording transaction metadata
	// required by higher-level wallet policy:
	//   - the received timestamp (stored in UTC),
	//   - the optional block assignment (confirmed vs unconfirmed),
	//   - the caller-selected initial transaction status.
	//
	// The create path does not infer whether an unmined transaction should
	// start in TxStatusPending or TxStatusPublished; callers must provide that
	// choice explicitly in CreateTxParams.
	CreateTx(ctx context.Context, params CreateTxParams) error

	// UpdateTx patches the mutable metadata for one existing wallet-scoped
	// transaction record.
	//
	// UpdateTx can update the user-visible label, the chain-state view
	// (block/status), or both in one atomic write. It never rewrites
	// immutable transaction facts such as the serialized transaction bytes,
	// created credits, or spent-input edges.
	//
	// UpdateTx changes only the requested transaction's metadata. Use
	// CreateTx, InvalidateUnminedTx or DisconnectBlock when competing or
	// dependent transactions also need their states changed.
	// SQL stores return ErrInvalidParam before changing state or label if a
	// status/block update targets a Replaced, Failed or Orphaned row, or
	// changes confirmation for a transaction sharing an input with another
	// recorded transaction.
	UpdateTx(ctx context.Context, params UpdateTxParams) error

	// ApplyTxBatch atomically records a batch of transaction records and an
	// optional wallet sync-tip update.
	//
	// Replayed transactions with an empty Label preserve their stored label,
	// whether confirmed or unmined. Use UpdateTx to change or clear a label.
	// In SQL stores, unmined echoes of confirmed or terminal rows return
	// success without adding credits or reviving the stored transaction.
	ApplyTxBatch(ctx context.Context, params TxBatchParams) error

	// ApplyScanBatch atomically records recovery scan writes for one wallet.
	// Transaction observations follow ApplyTxBatch's omitted-label rule.
	ApplyScanBatch(ctx context.Context, params ScanBatchParams) error

	// RewindWallet atomically detaches one wallet's confirmed transactions at
	// and above the block after params.Block, and updates only that wallet's
	// synced tip to params.Block. Unlike DisconnectBlock, this method is for
	// manual rescans and preserves existing block history rows.
	//
	// Coinbases are the exception: the rewind disconnects no block, so they
	// stay confirmed, since a coinbase has no unconfirmed state, and their
	// spends stay valid: an unmined spend is untouched and a confirmed one is
	// detached like other transactions. DisconnectBlock orphans a coinbase
	// whose block is disconnected.
	//
	// SQL stores return ErrBlockMismatch and change nothing when the wallet
	// records a different block at params.Block's height: that block is
	// stale, and the rescan above params.Block would never disconnect it.
	// Legacy KVDB checks only heights where it records mined wallet
	// transactions.
	RewindWallet(ctx context.Context, params RewindWalletParams) error

	// GetTx retrieves a transaction record by its hash. It takes a context
	// and GetTxQuery, returning a TxInfo struct or an error if the
	// transaction is not found.
	GetTx(ctx context.Context, query GetTxQuery) (*TxInfo, error)

	// GetTxDetail retrieves one detailed wallet-scoped transaction view by
	// hash.
	GetTxDetail(ctx context.Context, query GetTxDetailQuery) (*TxDetailInfo,
		error)

	// ListTxDetails lists detailed wallet-scoped transaction views using
	// wallet tx-reader range semantics.
	ListTxDetails(ctx context.Context,
		query ListTxDetailsQuery) ([]TxDetailInfo, error)

	// ListTxns returns a slice of transaction information based on the
	// provided query parameters. It takes a context and ListTxnsQuery,
	// returning a slice of TxInfo or an error if the retrieval fails.
	ListTxns(ctx context.Context, query ListTxnsQuery) ([]TxInfo, error)

	// DeleteTx removes an unmined pending or published transaction from the
	// store. It takes a context and DeleteTxParams, returning an error if the
	// transaction is not found or the deletion fails.
	//
	// DeleteTx is intentionally narrower than a generic
	// "delete any transaction" API. Orphaned, replaced, and failed rows remain
	// part of the wallet's historical view for audit, reorg, and replacement
	// handling and therefore must not be erased through the ordinary
	// unconfirmed-deletion path.
	DeleteTx(ctx context.Context, params DeleteTxParams) error

	// InvalidateUnminedTx invalidates one unmined transaction branch as a
	// single atomic wallet event.
	//
	// This method is intended for system-driven cleanup when the wallet has
	// authoritative evidence a wallet-owned unmined transaction is no longer
	// valid, which today only conflict handling and rollback produce.
	// Implementations must invalidate the root transaction and reconcile any
	// dependent descendant state inside one database transaction.
	InvalidateUnminedTx(ctx context.Context,
		params InvalidateUnminedTxParams) error

	// DeleteUnminedTx removes one unmined transaction branch as a single
	// atomic wallet event. Unlike InvalidateUnminedTx it retains no
	// history.
	//
	// Implementations must remove the root, its descendants and the outputs
	// they created inside one database transaction. Outputs the branch spent
	// become available only if no other eligible transaction still claims them.
	// Descendants an earlier event already made terminal are removed with the
	// branch, while a root the wallet already made terminal is reported with
	// ErrTxNotFound.
	DeleteUnminedTx(ctx context.Context,
		params DeleteUnminedTxParams) error

	// DisconnectBlock atomically reconciles one Wallet's persisted block
	// history for a disconnected block identity against caller-resolved
	// canonical hashes and rewinds the Wallet checkpoint to previous when
	// needed.
	//
	// Callers must pass a verified canonical previous block strictly below
	// block.Height, or nil when no retained fork exists below the
	// disconnect (clearing the SQL sync tip or resetting KVDB to its start
	// block). Callers must also populate canonical from one verified source
	// tip for block.Height, every committed height from the fork up to the
	// saved checkpoint, and every confirmed height above the fork, using a
	// non-nil hash for canonical blocks and an explicit nil entry for
	// heights above the source tip. Other empty retained rows above the
	// saved checkpoint are left untouched.
	//
	// SQL stores validate these preconditions before mutating an owned
	// orphaned block (returning ErrInvalidParam for a missing canonical key
	// or a previous at or above block.Height, ErrBlockNotFound for an
	// unretained previous, and ErrBlockMismatch for a retained previous
	// with a different hash). Legacy KVDB validates canonical entries for
	// affected mined history and trusts the caller-verified previous fork.
	DisconnectBlock(ctx context.Context, walletID uint32, block Block,
		previous *Block, canonical map[uint32]*chainhash.Hash) error
}

// UTXOStore defines the database actions for managing the UTXO set.
type UTXOStore interface {
	// GetUtxo retrieves a single unspent transaction output (UTXO) by its
	// outpoint. It returns a UtxoInfo struct containing the UTXO's details
	// or an error if the UTXO is not found or has an eligible spending claim.
	// Outputs on competing branches remain available with HasConflictingTx
	// metadata, so explicit selection can choose one compatible branch.
	//
	// GetUtxo treats outputs created by unmined `pending` and `published`
	// transactions as present in the wallet's UTXO set.
	GetUtxo(ctx context.Context, query GetUtxoQuery) (*UtxoInfo, error)

	// GetUtxos looks up each query outpoint as GetUtxo would, but from one
	// consistent view of the UTXO set. The result holds one entry per
	// query outpoint, in query order. An entry is nil where GetUtxo would
	// return ErrUtxoNotFound; any other failure fails the whole call.
	GetUtxos(ctx context.Context, query GetUtxosQuery) ([]*UtxoInfo, error)

	// ListUTXOs lists matching unspent outputs visible for discovery.
	// Local Pending outputs may be omitted; GetUtxo supports explicit
	// chaining before publication. Listed outputs can carry HasConflictingTx
	// and are then excluded from balances and automatic input selection.
	//
	// Coinbase maturity and leases are applied during input selection.
	ListUTXOs(ctx context.Context, query ListUtxosQuery) ([]UtxoInfo, error)

	// LeaseOutput locks a specific UTXO for a given duration, preventing
	// it from being used in coin selection. This is useful for reserving
	// UTXOs for a specific purpose, such as a pending transaction. The
	// method returns the full lease information, including its expiration
	// time. If another active lease already exists with a different lock ID,
	// the call returns ErrOutputAlreadyLeased.
	LeaseOutput(ctx context.Context, params LeaseOutputParams) (
		*LeasedOutput, error)

	// LeaseOutputs atomically acquires or renews leases for a complete set
	// of UTXOs under one lock ID. Either every outpoint ends up leased under
	// the ID, or the call fails and no lease from this call remains. A
	// definite conflict on any outpoint returns ErrOutputAlreadyLeased and a
	// missing outpoint returns ErrUtxoNotFound, both without acquiring any
	// part of the set. The returned leases follow the request order.
	LeaseOutputs(ctx context.Context, params LeaseOutputsParams) (
		[]LeasedOutput, error)

	// ReleaseOutput unlocks a previously leased UTXO, making it available
	// for coin selection again. Unlocking an already-unlocked or expired lease
	// is a no-op. If another active lease still exists for the output, the lock
	// ID must match the one that holds it or the call returns
	// ErrOutputUnlockNotAllowed.
	ReleaseOutput(ctx context.Context, params ReleaseOutputParams) error

	// ListLeasedOutputs returns a slice of all currently leased UTXOs whose
	// parent transaction is still `pending` or `published`.
	// This can be used to inspect which still-unspent outputs are currently
	// locked and when their leases expire.
	ListLeasedOutputs(ctx context.Context, walletID uint32) (
		[]LeasedOutput, error)

	// DeleteExpiredLeases removes expired UTXO lease records for the wallet.
	DeleteExpiredLeases(ctx context.Context, walletID uint32) error

	// ListOutputsToWatch returns UTXOs that recovery scans should watch.
	// Accounts marked NoChainSync do not contribute recovery outputs. The
	// result also holds the foreign inputs of the owned branch, as
	// LoadWatchSet defines it, once per claimant, with PkScript derived as
	// WatchInput documents.
	ListOutputsToWatch(ctx context.Context, walletID uint32) ([]UtxoInfo,
		error)

	// Balance returns a wallet-scoped balance view for the current unspent UTXO
	// set after applying any optional caller-supplied filters.
	//
	// Outputs marked HasConflictingTx are excluded, so this balance can
	// understate available funds.
	//
	// The zero-value BalanceParams apply no optional filters. Local Pending
	// credits can contribute even when omitted from ListUTXOs.
	// Callers may narrow that view by account, confirmation range, lease
	// or coinbase maturity when they need a workflow-specific balance policy
	// from the public store interface. The returned BalanceResult always uses
	// the same filtered base set for both Total and Locked so callers can
	// reason about lease state without issuing a second balance query.
	Balance(ctx context.Context, params BalanceParams) (
		BalanceResult, error)
}
