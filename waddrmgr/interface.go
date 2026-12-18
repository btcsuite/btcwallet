// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package waddrmgr

import (
	"context"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/walletdb"
)

// TODO(yy) This file provides a set of interfaces that abstract the
// functionality of the waddrmgr package. The interfaces are designed to be
// composable, allowing for a clean separation of concerns and making it easier
// to test and maintain the codebase.
//
// The AddrStore interface is the top-level interface that composes all the
// other interfaces. It is responsible for managing its own database
// transactions, which means that the walletdb.ReadWriteBucket and
// walletdb.ReadBucket arguments are not present in the interface methods.
//
// The breakdown of the interfaces is as follows:
//
// ChainState: Manages the wallet's sync state with the blockchain.
// KeyScopeManager: Manages key scopes.
// AddressManager: Manages addresses.
// AccountManager: Manages accounts.
// CryptoManager: Manages the encrypted state of the wallet.
// WatchOnlyManager: Manages watch-only functionality.
//
// The current AddrStore interface has several design flaws that should be
// addressed in a future refactoring:
//
// 1. Leaky Abstraction & Lack of Encapsulation:
//    - Problem: Nearly every method in the interface requires the caller (the
//      `wallet` package) to pass in a `walletdb.ReadWriteBucket` or
//      `walletdb.ReadBucket`.
//    - Why it's an issue: This is a classic "leaky abstraction." The
//      `AddrStore` is supposed to abstract away the details of address
//      management, but it's forcing its consumer to know about and manage its
//      internal database structure and transactions. The `wallet` package
//      should not be responsible for starting a database transaction just to
//      call a method on the `AddrStore`. The `AddrStore` should manage its own
//      persistence internally.
//
// 2. Violation of the Interface Segregation Principle (ISP):
//    - Problem: The `AddrStore` is a "fat" interface. It includes dozens of
//      methods covering many distinct areas of responsibility: cryptographic
//      operations (`Lock`, `Unlock`), chain synchronization (`SyncedTo`), key
//      management (`NewScopedKeyManager`), and address lookups (`Address`).
//    - Why it's an issue: Consumers of the interface are forced to depend on
//      methods they don't use. For example, a component that only needs to
//      look up an address (`Address`) is also coupled to methods for changing
//      passphrases. This leads to unnecessary dependencies and makes the code
//      harder to test, as mocks become massive and unwieldy.
//
// 3. Violation of the Single Responsibility Principle (SRP):
//    - Problem: The interface combines multiple, distinct responsibilities
//      into one unit. It acts as a key manager, an address book, a crypto
//      manager, and a chain state tracker all at once.
//    - Why it's an issue: This makes the `AddrStore` difficult to reason about
//      and maintain. A change in how we manage chain state, for example, could
//      require modifying an interface that is also responsible for
//      cryptography. These concerns should be separate.

// AddrStore is an interface that describes a wallet address store.
//
//nolint:interfacebloat
type AddrStore interface {
	// Birthday returns the birthday of the address store.
	Birthday() time.Time

	// SetSyncedTo marks the address manager to be in sync with the
	// recently-seen block described by the blockstamp.
	SetSyncedTo(ns walletdb.ReadWriteBucket, bs *BlockStamp) error

	// SetBirthdayBlock sets the birthday block, or earliest time a key
	// could have been used, for the manager.
	SetBirthdayBlock(ns walletdb.ReadWriteBucket, block BlockStamp,
		verified bool) error

	// SyncedTo returns details about the block height and hash that the
	// address manager is synced through at the very least.
	SyncedTo() BlockStamp

	// RestoreSyncedToIfCurrent restores the in-memory synced-to block after a
	// failed write transaction rolls back the matching database update, but
	// only if the live tip still equals the expected current tip.
	RestoreSyncedToIfCurrent(previous, current BlockStamp) bool

	// BlockHash returns the block hash at a particular block height.
	BlockHash(ns walletdb.ReadBucket, height int32) (*chainhash.Hash, error)

	// ActiveScopedKeyManagers returns a slice of all the active scoped key
	// managers currently known by the root key manager.
	ActiveScopedKeyManagers() []AccountStore

	// FetchScopedKeyManager attempts to fetch an active scoped manager
	// according to its registered scope.
	FetchScopedKeyManager(scope KeyScope) (AccountStore, error)

	// Address returns a managed address given the passed address if it is
	// known to the address manager.
	Address(ns walletdb.ReadBucket,
		address address.Address) (ManagedAddress, error)

	// AddrAccount returns the account to which the given address belongs.
	AddrAccount(ns walletdb.ReadBucket,
		address address.Address) (AccountStore, uint32, error)

	// AddressDetails determines whether the wallet has access to the
	// private keys required to sign for a given address, and returns other
	// address details.
	AddressDetails(ns walletdb.ReadBucket,
		addr address.Address) (bool, string, AddressType)

	// ForEachRelevantActiveAddress invokes the given closure on each active
	// address relevant to the wallet.
	ForEachRelevantActiveAddress(ns walletdb.ReadBucket,
		fn func(addr address.Address) error) error

	// ForEachWatchAddress visits eligible addresses from the supplied
	// snapshot, including imported addresses in custom scopes.
	// Cancellation stops the scan between address rows.
	ForEachWatchAddress(ctx context.Context, ns walletdb.ReadBucket,
		fn func(addr address.Address) error) error

	// ForEachAddressOwner visits scoped owners of addr persisted in ns,
	// including legacy hash-only aliases. The root read lock protects scoped
	// loading and callback metadata reads from Unlock. The callback may use
	// its AccountStore, but must not re-enter root manager locking methods.
	// A derived address may come without its private key even while the
	// manager is unlocked, so the callback must not sign with it.
	ForEachAddressOwner(ns walletdb.ReadBucket, addr address.Address,
		fn func(AccountStore, uint32, ManagedAddress) error) error

	// Unlock derives the master private key from the specified passphrase.
	Unlock(ns walletdb.ReadBucket, passphrase []byte) error

	// Lock performs a best try effort to remove and zero all secret keys
	// associated with the address manager.
	Lock() error

	// IsLocked returns whether or not the address managed is locked.
	IsLocked() bool

	// ChangePassphrase changes either the public or private passphrase to
	// the provided value depending on the private flag.
	ChangePassphrase(ns walletdb.ReadWriteBucket, oldPass, newPass []byte,
		private bool, scryptOptions *ScryptOptions) error

	// WatchOnly returns true if the root manager is in watch only mode, and
	// false otherwise.
	WatchOnly() bool

	// MarkUsed updates the used flag for the provided address.
	MarkUsed(ns walletdb.ReadWriteBucket, address address.Address) error

	// BirthdayBlock returns the birthday block of the address store.
	BirthdayBlock(ns walletdb.ReadBucket) (BlockStamp, bool, error)

	// MasterHDPubKey returns the plaintext master HD public key bytes
	// persisted for the wallet, or ErrNoExist when none is persisted (shell,
	// watch-only, or pre-master-key wallets).
	MasterHDPubKey(ns walletdb.ReadBucket) ([]byte, error)

	// IsWatchOnlyAccount determines if the account with the given key scope
	// is set up as watch-only.
	IsWatchOnlyAccount(ns walletdb.ReadBucket, keyScope KeyScope,
		account uint32) (bool, error)

	// NewScopedKeyManager creates a new scoped key manager from the root
	// manager. Use the returned manager inside the transaction; root lookups
	// and address-type indexes include it only after commit.
	NewScopedKeyManager(ns walletdb.ReadWriteBucket,
		scope KeyScope,
		addrSchema ScopeAddrSchema) (AccountStore, error)

	// SetBirthday sets the birthday of the address store.
	SetBirthday(ns walletdb.ReadWriteBucket, birthday time.Time) error

	// ForEachAccountAddress calls the given function with each address of
	// the given account stored in the manager, breaking early on error.
	ForEachAccountAddress(ns walletdb.ReadBucket, account uint32,
		fn func(maddr ManagedAddress) error) error

	// LookupAccount returns the corresponding key scope and account number
	// for the account with the given name.
	LookupAccount(ns walletdb.ReadBucket,
		name string) (KeyScope, uint32, error)

	// ForEachActiveAddress calls the given function with each active
	// address stored in the manager, breaking early on error.
	ForEachActiveAddress(ns walletdb.ReadBucket,
		fn func(addr address.Address) error) error

	// ConvertToWatchingOnly converts the current address manager to a
	// locked watching-only address manager.
	ConvertToWatchingOnly(ns walletdb.ReadWriteBucket) error

	// ChainParams returns the chain parameters for this address manager.
	ChainParams() *chaincfg.Params

	// Close cleanly shuts down the manager.
	Close()

	// EncryptedMasterHDPriv reads the encrypted master HD private key
	// from the manager's main bucket. Returns ErrWatchingOnly when no
	// encrypted master HD private key is persisted.
	EncryptedMasterHDPriv(ns walletdb.ReadBucket) ([]byte, error)

	// Decrypt decrypts the supplied ciphertext with the address
	// manager crypto key identified by keyType. Returns an error if
	// the manager is locked or the ciphertext is malformed.
	Decrypt(keyType CryptoKeyType, in []byte) ([]byte, error)
}

// AccountStore is an interface that describes a scoped key manager.
//
// TODO(yy): remove this interface and hide the details inside AddrStore.
//
//nolint:interfacebloat
type AccountStore interface {
	// Scope returns the key scope of the manager.
	Scope() KeyScope

	// AddrSchema returns the persisted address schema for this scope. The
	// returned value matches what was passed to the underlying
	// ScopedKeyManager at creation time, so callers building public
	// AccountInfo rows can use it instead of recomputing from the global
	// default map.
	AddrSchema() ScopeAddrSchema

	// AccountProperties returns the properties of an account, including
	// address indexes and name.
	AccountProperties(ns walletdb.ReadBucket,
		account uint32) (*AccountProperties, error)

	// AccountPropertiesUncached returns the properties of an account
	// directly from ns without reading or populating the in-memory cache.
	AccountPropertiesUncached(ns walletdb.ReadBucket,
		account uint32) (*AccountProperties, error)

	// LastExternalAddress returns the last external address for an account.
	LastExternalAddress(ns walletdb.ReadBucket,
		account uint32) (ManagedAddress, error)

	// LastInternalAddress returns the last internal address for an account.
	LastInternalAddress(ns walletdb.ReadBucket,
		account uint32) (ManagedAddress, error)

	// ForEachAccountAddress calls the given function with each address of
	// the given account stored in the manager, breaking early on error.
	ForEachAccountAddress(ns walletdb.ReadBucket, account uint32,
		fn func(maddr ManagedAddress) error) error

	// LookupAccount returns the account number for the given account name.
	LookupAccount(ns walletdb.ReadBucket, name string) (uint32, error)

	// AccountName returns the name of an account.
	AccountName(ns walletdb.ReadBucket, account uint32) (string, error)

	// ExtendExternalAddresses extends the external addresses for an
	// account.
	ExtendExternalAddresses(ns walletdb.ReadWriteBucket, account uint32,
		count uint32) error

	// ExtendInternalAddresses extends the internal addresses for an
	// account.
	ExtendInternalAddresses(ns walletdb.ReadWriteBucket, account uint32,
		count uint32) error

	// ExtendAddresses ensures that all valid keys through lastIndex are
	// derived and stored in the wallet for the specified branch.
	ExtendAddresses(ns walletdb.ReadWriteBucket, account uint32,
		lastIndex uint32, branch uint32) error

	// MarkUsed updates the used flag for the provided address.
	MarkUsed(ns walletdb.ReadWriteBucket, address address.Address) error

	// DeriveFromKeyPath derives a key from the given key path.
	DeriveFromKeyPath(ns walletdb.ReadBucket,
		path DerivationPath) (ManagedAddress, error)

	// CanAddAccountDeprecated returns an error if a new account cannot be
	// created.
	//
	// Deprecated: use NewAccount directly so validation stays coupled to the
	// mutation path. This is only kept for legacy callers.
	CanAddAccountDeprecated() error

	// NewAccount creates a new account.
	NewAccount(ns walletdb.ReadWriteBucket, name string) (uint32, error)

	// AllocateDerivedAccountNumber advances the scoped manager's
	// lastAccount counter and returns the next derived account number.
	AllocateDerivedAccountNumber(ns walletdb.ReadWriteBucket) (
		uint32, error)

	// PutDerivedAccountWithKeys persists a derived account row using
	// caller-supplied material and advances lastAccount without consuming
	// lower holes. Run inside walletdb.Update; sequential callers may first
	// use AllocateDerivedAccountNumber in that same transaction.
	PutDerivedAccountWithKeys(ns walletdb.ReadWriteBucket,
		account uint32, name string, plaintextPubKey []byte,
		encryptedPrivKey []byte) error

	// AllocateImportedAccountNumber advances the scoped manager's
	// lastAccount counter and returns the next account number for an
	// imported (watch-only) account.
	AllocateImportedAccountNumber(ns walletdb.ReadWriteBucket) (
		uint32, error)

	// PutWatchOnlyAccountWithKeys persists an imported (watch-only)
	// account row at the supplied number and advances the account cursor.
	// Run in walletdb.Update; sequential callers may allocate first with
	// AllocateImportedAccountNumber in the same transaction.
	PutWatchOnlyAccountWithKeys(ns walletdb.ReadWriteBucket,
		account uint32, name string,
		pubKey *hdkeychain.ExtendedKey,
		masterKeyFingerprint uint32,
		addrSchema *ScopeAddrSchema) error

	// LastAccount returns the last account number.
	LastAccount(ns walletdb.ReadBucket) (uint32, error)

	// RenameAccount renames an account.
	RenameAccount(ns walletdb.ReadWriteBucket, account uint32,
		name string) error

	// NextExternalAddresses returns the next external addresses for an
	// account.
	NextExternalAddresses(ns walletdb.ReadWriteBucket, account uint32,
		count uint32) ([]ManagedAddress, error)

	// NextInternalAddresses returns the next internal addresses for an
	// account.
	NextInternalAddresses(ns walletdb.ReadWriteBucket, account uint32,
		count uint32) ([]ManagedAddress, error)

	// NewAddress creates a new address for an account.
	NewAddress(ns walletdb.ReadWriteBucket, account string,
		internal bool) (address.Address, error)

	// ImportPublicKey imports a public key.
	ImportPublicKey(ns walletdb.ReadWriteBucket, pubKey *btcec.PublicKey,
		bs *BlockStamp) (ManagedAddress, error)

	// ImportTaprootScript imports a taproot script.
	ImportTaprootScript(ns walletdb.ReadWriteBucket,
		script *Tapscript, bs *BlockStamp, privKeyType byte,
		isInternal bool) (ManagedTaprootScriptAddress, error)

	// ForEachAccount calls the given function with each account stored in
	// the manager, breaking early on error.
	ForEachAccount(ns walletdb.ReadBucket,
		fn func(account uint32) error) error

	// IsWatchOnlyAccount determines if the account is watch-only.
	IsWatchOnlyAccount(ns walletdb.ReadBucket, account uint32) (bool, error)

	// IsImportedAccount reports whether the persisted account row is
	// a watch-only (imported) row. Unlike IsWatchOnlyAccount this is
	// independent of wallet lock state: a derived account in a
	// locked wallet returns false here.
	IsImportedAccount(ns walletdb.ReadBucket, account uint32) (
		bool, error)

	// NewAccountWatchingOnly creates a new watch-only account.
	NewAccountWatchingOnly(ns walletdb.ReadWriteBucket, name string,
		pubKey *hdkeychain.ExtendedKey, masterKeyFingerprint uint32,
		addrSchema *ScopeAddrSchema) (uint32, error)

	// InvalidateAccountCache invalidates the account cache.
	InvalidateAccountCache(account uint32)

	// EvictDerivedAddresses removes the in-memory traces (recent-address
	// cache entries and pending unlock-derivation entries) of the
	// addresses derived for the given account branch over the half-open
	// index range [fromIndex, toIndex), undoing a rolled-back horizon
	// extension.
	EvictDerivedAddresses(account, branch, fromIndex, toIndex uint32)

	// ImportPrivateKey imports a private key.
	ImportPrivateKey(ns walletdb.ReadWriteBucket, wif *btcutil.WIF,
		bs *BlockStamp) (ManagedPubKeyAddress, error)

	// AddrAccount returns the account for a given address.
	AddrAccount(ns walletdb.ReadBucket,
		address address.Address) (uint32, error)

	// DeriveFromKeyPathCache derives a key from the given key path, using
	// the cache.
	DeriveFromKeyPathCache(kp DerivationPath) (*btcec.PrivateKey, error)

	// NewRawAccount creates a new account with a raw account number.
	NewRawAccount(ns walletdb.ReadWriteBucket, number uint32) error

	// ImportScript imports a script.
	ImportScript(ns walletdb.ReadWriteBucket, script []byte,
		bs *BlockStamp) (ManagedScriptAddress, error)

	// ActiveAccounts returns the account numbers of all accounts currently
	// loaded in memory.
	ActiveAccounts() []uint32

	// DeriveAddr derives a single address for the given account, branch,
	// and index.
	DeriveAddr(account uint32, branch uint32, index uint32) (
		address.Address, []byte, error)

	// ImportWitnessScript imports a user-provided native witness
	// script under this scoped manager and returns a managed
	// address that wraps the script. The script is encrypted with
	// the manager's CryptoKeyScript when isSecretScript is true.
	ImportWitnessScript(ns walletdb.ReadWriteBucket, script []byte,
		bs *BlockStamp, witnessVersion byte,
		isSecretScript bool) (ManagedScriptAddress, error)
}
