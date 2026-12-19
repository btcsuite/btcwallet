package waddrmgr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/internal/zero"
	"github.com/btcsuite/btcwallet/netparams"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/lightninglabs/neutrino/cache/lru"
)

// HDVersion represents the different supported schemes of hierarchical
// derivation.
type HDVersion uint32

const (
	// HDVersionMainNetBIP0044 is the HDVersion for BIP-0044 on the main
	// network.
	HDVersionMainNetBIP0044 HDVersion = 0x0488b21e // xpub

	// HDVersionMainNetBIP0049 is the HDVersion for BIP-0049 on the main
	// network.
	HDVersionMainNetBIP0049 HDVersion = 0x049d7cb2 // ypub

	// HDVersionMainNetBIP0084 is the HDVersion for BIP-0084 on the main
	// network.
	HDVersionMainNetBIP0084 HDVersion = 0x04b24746 // zpub

	// HDVersionTestNetBIP0044 is the HDVersion for BIP-0044 on the test
	// network.
	HDVersionTestNetBIP0044 HDVersion = 0x043587cf // tpub

	// HDVersionTestNetBIP0049 is the HDVersion for BIP-0049 on the test
	// network.
	HDVersionTestNetBIP0049 HDVersion = 0x044a5262 // upub

	// HDVersionTestNetBIP0084 is the HDVersion for BIP-0084 on the test
	// network.
	HDVersionTestNetBIP0084 HDVersion = 0x045f1cf6 // vpub

	// HDVersionSimNetBIP0044 is the HDVersion for BIP-0044 on the
	// simulation test network. There aren't any other versions defined for
	// the simulation test network.
	HDVersionSimNetBIP0044 HDVersion = 0x0420bd3a // spub
)

const (
	// defaultPrivKeyCacheSize is the default size of the LRU cache that
	// we'll use to cache private keys to avoid DB and EC operations within
	// the wallet. With the default sisize, we'll allocate up to 320 KB to
	// caching private keys (ignoring pointer overhead, etc).
	defaultPrivKeyCacheSize = 10_000

	// defaultAddrCacheSize is the default number of managed addresses that
	// each scoped manager keeps hot in memory. We bound this by entry count
	// rather than bytes because cached address records vary by type, but at
	// the default size the LRU bookkeeping is still only on the order of
	// 10 MiB while covering recent lookups for large wallets.
	defaultAddrCacheSize = 100_000
)

// DerivationPath represents a derivation path from a particular key manager's
// scope.  Each ScopedKeyManager starts key derivation from the end of their
// cointype hardened key: m/purpose'/cointype'. The fields in this struct allow
// further derivation to the next three child levels after the coin type key.
// This restriction is in the spriti of BIP0044 type derivation. We maintain a
// degree of coherency with the standard, but allow arbitrary derivations
// beyond the cointype key. The key derived using this path will be exactly:
// m/purpose'/cointype'/account/branch/index, where purpose' and cointype' are
// bound by the scope of a particular manager.
type DerivationPath struct {
	// InternalAccount is the internal account number used within the
	// wallet's database to identify accounts.
	InternalAccount uint32

	// Account is the account, or the first immediate child from the scoped
	// manager's hardened coin type key.
	Account uint32

	// Branch is the branch to be derived from the account index above. For
	// BIP0044-like derivation, this is either 0 (external) or 1
	// (internal). However, we allow this value to vary arbitrarily within
	// its size range.
	Branch uint32

	// Index is the final child in the derivation path. This denotes the
	// key index within as a child of the account and branch.
	Index uint32

	// MasterKeyFingerprint represents the fingerprint of the root key (also
	// known as the key with derivation path m/) corresponding to the
	// account public key. This may be required by some hardware wallets for
	// proper identification and signing.
	MasterKeyFingerprint uint32
}

// KeyScope represents a restricted key scope from the primary root key within
// the HD chain. From the root manager (m/) we can create a nearly arbitrary
// number of ScopedKeyManagers of key derivation path: m/purpose'/cointype'.
// These scoped managers can then me managed indecently, as they house the
// encrypted cointype key and can derive any child keys from there on.
type KeyScope struct {
	// Purpose is the purpose of this key scope. This is the first child of
	// the master HD key.
	Purpose uint32

	// Coin is a value that represents the particular coin which is the
	// child of the purpose key. With this key, any accounts, or other
	// children can be derived at all.
	Coin uint32
}

// ScopedIndex is a tuple of KeyScope and child Index. This is used to compactly
// identify a particular child key, when the account and branch can be inferred
// from context.
type ScopedIndex struct {
	// Scope is the BIP44 account' used to derive the child key.
	Scope KeyScope

	// Index is the BIP44 address_index used to derive the child key.
	Index uint32
}

// String returns a human readable version describing the keypath encapsulated
// by the target key scope.
func (k KeyScope) String() string {
	return fmt.Sprintf("m/%v'/%v'", k.Purpose, k.Coin)
}

// AccountScope uniquely identifies a specific account within a key scope.
type AccountScope struct {
	// Scope is the BIP44 account' used to derive the child key.
	Scope KeyScope

	// Account is the account number.
	Account uint32
}

// String returns a human readable version describing the account scope.
func (as AccountScope) String() string {
	return fmt.Sprintf("%s/%d'", as.Scope, as.Account)
}

// BranchScope uniquely identifies a specific derivation branch within an
// account.
type BranchScope struct {
	// Scope is the key scope of the branch.
	Scope KeyScope

	// Account is the account number of the branch.
	Account uint32

	// Branch is the branch number (e.g. waddrmgr.ExternalBranch or
	// waddrmgr.InternalBranch).
	Branch uint32
}

// String returns a human readable version describing the branch scope.
func (bs BranchScope) String() string {
	return fmt.Sprintf("%s/%d/%d'", bs.Scope, bs.Account, bs.Branch)
}

// IsChange returns true if the branch matches the internal (change) branch.
func (bs BranchScope) IsChange() bool {
	return bs.Branch == InternalBranch
}

// AddrScope uniquely identifies a specific address within a derivation branch.
type AddrScope struct {
	BranchScope BranchScope
	Index       uint32
}

// String returns a human readable version describing the address scope.
func (as AddrScope) String() string {
	return fmt.Sprintf("%s/%d", as.BranchScope, as.Index)
}

// IsChange returns true if the address belongs to an internal (change) branch.
func (as AddrScope) IsChange() bool {
	return as.BranchScope.IsChange()
}

// Identity is a closure that returns the identifier of an address.
type Identity func() []byte

// ScriptHashIdentity returns the identity closure for a p2sh script.
func ScriptHashIdentity(script []byte) Identity {
	return func() []byte {
		return address.Hash160(script)
	}
}

// WitnessScriptHashIdentity returns the identity closure for a p2wsh script.
func WitnessScriptHashIdentity(script []byte) Identity {
	return func() []byte {
		digest := sha256.Sum256(script)
		return digest[:]
	}
}

// TaprootIdentity returns the identity closure for a p2tr script.
func TaprootIdentity(taprootKey *btcec.PublicKey) Identity {
	return func() []byte {
		return schnorr.SerializePubKey(taprootKey)
	}
}

// ScopeAddrSchema is the address schema of a particular KeyScope. This will be
// persisted within the database, and will be consulted when deriving any keys
// for a particular scope to know how to encode the public keys as addresses.
type ScopeAddrSchema struct {
	// ExternalAddrType is the address type for all keys within branch 0.
	ExternalAddrType AddressType

	// InternalAddrType is the address type for all keys within branch 1
	// (change addresses).
	InternalAddrType AddressType
}

var (
	// KeyScopeBIP0049Plus is the key scope of our modified BIP0049
	// derivation. We say this is BIP0049 "plus", as we'll actually use
	// p2wkh change all change addresses.
	KeyScopeBIP0049Plus = KeyScope{
		Purpose: 49,
		Coin:    0,
	}

	// KeyScopeBIP0084 is the key scope for BIP0084 derivation. BIP0084
	// will be used to derive all p2wkh addresses.
	KeyScopeBIP0084 = KeyScope{
		Purpose: 84,
		Coin:    0,
	}

	// KeyScopeBIP0086 is the key scope for BIP0086 derivation. BIP0086
	// will be used to derive all p2tr addresses.
	KeyScopeBIP0086 = KeyScope{
		Purpose: 86,
		Coin:    0,
	}

	// KeyScopeBIP0044 is the key scope for BIP0044 derivation. Legacy
	// wallets will only be able to use this key scope, and no keys beyond
	// it.
	KeyScopeBIP0044 = KeyScope{
		Purpose: 44,
		Coin:    0,
	}

	// DefaultKeyScopes is the set of default key scopes that will be
	// created by the root manager upon initial creation.
	DefaultKeyScopes = []KeyScope{
		KeyScopeBIP0049Plus,
		KeyScopeBIP0084,
		KeyScopeBIP0086,
		KeyScopeBIP0044,
	}

	// ScopeAddrMap is a map from the default key scopes to the scope
	// address schema for each scope type. This will be consulted during
	// the initial creation of the root key manager.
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

	// KeyScopeBIP0049AddrSchema is the address schema for the traditional
	// BIP-0049 derivation scheme. This exists in order to support importing
	// accounts from other wallets that don't use our modified BIP-0049
	// derivation scheme (internal addresses are P2WKH instead of NP2WKH).
	KeyScopeBIP0049AddrSchema = ScopeAddrSchema{
		ExternalAddrType: NestedWitnessPubKey,
		InternalAddrType: NestedWitnessPubKey,
	}

	// ImportedDerivationPath is the derivation path for an imported
	// address. The Account, Branch, and Index members are not known, so
	// they are left blank.
	ImportedDerivationPath = DerivationPath{
		InternalAccount: ImportedAddrAccount,
	}
)

// IsDefaultScope return true if the given scope belongs to the list of default
// scopes.
func IsDefaultScope(scope KeyScope) bool {
	for _, defaultScope := range DefaultKeyScopes {
		if defaultScope == scope {
			return true
		}
	}

	return false
}

// ScopedKeyManager is a sub key manager under the main root key manager. The
// root key manager will handle the root HD key (m/), while each sub scoped key
// manager will handle the cointype key for a particular key scope
// (m/purpose'/cointype'). This abstraction allows higher-level applications
// built upon the root key manager to perform their own arbitrary key
// derivation, while still being protected under the encryption of the root key
// manager.
type ScopedKeyManager struct {
	// scope is the scope of this key manager. We can only generate keys
	// that are direct children of this scope.
	scope KeyScope

	// addrSchema is the address schema for this sub manager. This will be
	// consulted when encoding addresses from derived keys.
	addrSchema ScopeAddrSchema

	// rootManager is a pointer to the root key manager. We'll maintain
	// this as we need access to the crypto encryption keys before we can
	// derive any new accounts of child keys of accounts.
	rootManager *Manager

	// addrs caches recently used managed addresses. The cache is bounded so a
	// long-lived wallet does not retain an ever-growing in-memory address map.
	addrs *lru.Cache[addrKey, *cachedAddr]

	// acctInfo houses information about accounts including what is needed
	// to generate deterministic chained keys for each created account.
	acctInfo map[uint32]*accountInfo

	// deriveOnUnlock is a list of private keys which needs to be derived
	// on the next unlock.  This occurs when a public address is derived
	// while the address manager is locked since it does not have access to
	// the private extended key (hence nor the underlying private key) in
	// order to encrypt it.
	deriveOnUnlock []*unlockDeriveInfo

	// privKeyCache stores the set of private keys that have been marked as
	// items to be cached to allow us to avoid the database and EC
	// operations each time a key need to be obtained.
	privKeyCache *lru.Cache[DerivationPath, *cachedKey]

	mtx sync.RWMutex
}

// A compile-time assertion to ensure that ScopedKeyManager implements the
// AccountStore interface.
var _ AccountStore = (*ScopedKeyManager)(nil)

// ActiveAccounts returns the account numbers of all accounts currently loaded
// in memory.
func (s *ScopedKeyManager) ActiveAccounts() []uint32 {
	s.mtx.RLock()
	defer s.mtx.RUnlock()

	accounts := make([]uint32, 0, len(s.acctInfo))
	for account := range s.acctInfo {
		accounts = append(accounts, account)
	}

	return accounts
}

// Scope returns the exact KeyScope of this scoped key manager.
func (s *ScopedKeyManager) Scope() KeyScope {
	return s.scope
}

// AddrSchema returns the set address schema for the target ScopedKeyManager.
func (s *ScopedKeyManager) AddrSchema() ScopeAddrSchema {
	return s.addrSchema
}

// zeroSensitivePublicData performs a best try effort to remove and zero all
// sensitive public data associated with the address manager such as
// hierarchical deterministic extended public keys and the crypto public keys.
func (s *ScopedKeyManager) zeroSensitivePublicData() {
	// Clear all of the account private keys.
	for _, acctInfo := range s.acctInfo {
		acctInfo.acctKeyPub.Zero()
		acctInfo.acctKeyPub = nil
	}
}

// Close cleanly shuts down the manager.  It makes a best try effort to remove
// and zero all private key and sensitive public key material associated with
// the address manager from memory.
func (s *ScopedKeyManager) Close() {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Attempt to clear sensitive public key material from memory too.
	s.zeroSensitivePublicData()
}

// keyToManaged returns a new managed address for the provided derived key and
// its derivation path which consists of the account, branch, and index.
//
// The passed derivedKey is zeroed after the new address is created.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) keyToManaged(derivedKey *hdkeychain.ExtendedKey,
	derivationPath DerivationPath, acctInfo *accountInfo) (
	ManagedAddress, error) {

	ma, err := s.keyToManagedMode(
		derivedKey, derivationPath, acctInfo, true,
	)
	if err != nil {
		return nil, err
	}

	return ma, nil
}

// keyToManagedMode converts a derived extended key into a managed address and
// zeroes derivedKey on return. When trackUnlock is true, locked
// non-watch-only derivations are queued for unlock hydration.
func (s *ScopedKeyManager) keyToManagedMode(
	derivedKey *hdkeychain.ExtendedKey, derivationPath DerivationPath,
	acctInfo *accountInfo, trackUnlock bool) (*managedAddress, error) {

	// Ensure derivedKey is always cleared after address construction.
	defer derivedKey.Zero()

	// Choose the appropriate type of address to derive since it's possible
	// for a watch-only account to have a different schema from the
	// manager's.
	internal := derivationPath.Branch == InternalBranch
	addrType := s.accountAddrType(acctInfo, internal)

	// Create a new managed address based on the public or private key
	// depending on whether the passed key is private.
	ma, err := newManagedAddressFromExtKey(
		s, derivationPath, derivedKey, addrType, acctInfo,
	)
	if err != nil {
		return nil, err
	}

	// External children remain public-only; only local children can acquire
	// private material when the signing manager is later unlocked.
	if trackUnlock && !derivedKey.IsPrivate() &&
		acctInfo.acctType != accountWatchOnly {

		info := unlockDeriveInfo{
			managedAddr: ma,
			branch:      derivationPath.Branch,
			index:       derivationPath.Index,
		}
		s.deriveOnUnlock = append(s.deriveOnUnlock, &info)
	}

	if internal {
		ma.internal = true
	}

	return ma, nil
}

// deriveKey returns either a public or private derived extended key based on
// the private flag for the given an account info, branch, and index.
func (s *ScopedKeyManager) deriveKey(acctInfo *accountInfo, branch,
	index uint32, private bool) (*hdkeychain.ExtendedKey, error) {

	// Choose the public or private extended key based on whether or not
	// the private flag was specified.  This, in turn, allows for public or
	// private child derivation.
	acctKey := acctInfo.acctKeyPub
	if private {
		acctKey = acctInfo.acctKeyPriv
	}

	// Derive and return the key.
	branchKey, err := acctKey.DeriveNonStandard(branch) // nolint:staticcheck
	if err != nil {
		str := fmt.Sprintf("failed to derive extended key branch %d",
			branch)
		return nil, managerError(ErrKeyChain, str, err)
	}

	addressKey, err := branchKey.DeriveNonStandard(index) // nolint:staticcheck

	// Zero branch key after it's used.
	branchKey.Zero()
	if err != nil {
		str := fmt.Sprintf("failed to derive child extended key -- "+
			"branch %d, child %d",
			branch, index)
		return nil, managerError(ErrKeyChain, str, err)
	}

	return addressKey, nil
}

// decryptAccountKey decrypts a persisted extended key string using cryptoKey.
func decryptAccountKey(cryptoKey EncryptorDecryptor,
	encryptedKey []byte) (*hdkeychain.ExtendedKey, error) {

	serializedKey, err := cryptoKey.Decrypt(encryptedKey)
	if err != nil {
		return nil, err
	}
	defer zero.Bytes(serializedKey)

	return hdkeychain.NewKeyFromString(string(serializedKey))
}

// fetchAccountInfoDecrypted reads and decrypts the persisted account row
// without reading or mutating in-memory caches. It returns the decrypted
// accountInfo, whether private key material was populated, and any error.
func (s *ScopedKeyManager) fetchAccountInfoDecrypted(ns walletdb.ReadBucket,
	account uint32) (*accountInfo, bool, error) {

	rowInterface, err := fetchAccountInfo(ns, &s.scope, account)
	if err != nil {
		return nil, false, maybeConvertDbError(err)
	}

	// The wallet will only contain private keys for default accounts if the
	// wallet's not set up as watch-only and it's been unlocked.
	watchOnly := s.rootManager.WatchOnly()
	hasPrivateKey := !s.rootManager.IsLocked() && !watchOnly

	var acctInfo *accountInfo
	switch row := rowInterface.(type) {
	case *dbDefaultAccountRow:
		acctInfo = &accountInfo{
			acctName:          row.name,
			acctType:          row.acctType,
			acctKeyEncrypted:  row.privKeyEncrypted,
			nextExternalIndex: row.nextExternalIndex,
			nextInternalIndex: row.nextInternalIndex,
		}

		// Use the crypto public key to decrypt the account public
		// extended key.
		acctInfo.acctKeyPub, err = decryptAccountKey(
			s.rootManager.cryptoKeyPub, row.pubKeyEncrypted,
		)
		if err != nil {
			str := fmt.Sprintf("failed to decrypt public key for "+
				"account %d", account)

			return nil, false, managerError(ErrCrypto, str, err)
		}

		if hasPrivateKey {
			// Use the crypto private key to decrypt the account
			// private extended keys.
			acctInfo.acctKeyPriv, err = decryptAccountKey(
				s.rootManager.cryptoKeyPriv, row.privKeyEncrypted,
			)
			if err != nil {
				str := fmt.Sprintf("failed to decrypt private "+
					"key for account %d", account)

				return nil, false, managerError(
					ErrCrypto, str, err,
				)
			}
		}

	case *dbWatchOnlyAccountRow:
		acctInfo = &accountInfo{
			acctName:             row.name,
			acctType:             row.acctType,
			nextExternalIndex:    row.nextExternalIndex,
			nextInternalIndex:    row.nextInternalIndex,
			addrSchema:           row.addrSchema,
			masterKeyFingerprint: row.masterKeyFingerprint,
		}

		// Use the crypto public key to decrypt the account public
		// extended key.
		acctInfo.acctKeyPub, err = decryptAccountKey(
			s.rootManager.cryptoKeyPub, row.pubKeyEncrypted,
		)
		if err != nil {
			str := fmt.Sprintf("failed to decrypt public key for "+
				"account %d", account)

			return nil, false, managerError(ErrCrypto, str, err)
		}

		hasPrivateKey = false

	default:
		str := fmt.Sprintf("unsupported account type %T", row)
		return nil, false, managerError(ErrDatabase, str, nil)
	}

	return acctInfo, hasPrivateKey, nil
}

// deriveBranchLastAddress derives the managed address at the latest used
// index of branch (or index 0 when unused). When trackUnlock is true, locked
// derivations register for unlock hydration; otherwise manager caches stay
// untouched.
func (s *ScopedKeyManager) deriveBranchLastAddress(acctInfo *accountInfo,
	account, branch, nextIndex uint32, hasPrivateKey,
	trackUnlock bool) (*managedAddress, error) {

	index := nextIndex
	if index > 0 {
		index--
	}

	path := DerivationPath{
		InternalAccount:      account,
		Account:              acctInfo.acctKeyPub.ChildIndex(),
		Branch:               branch,
		Index:                index,
		MasterKeyFingerprint: acctInfo.masterKeyFingerprint,
	}

	derivedKey, err := s.deriveKey(acctInfo, branch, index, hasPrivateKey)
	if err != nil {
		return nil, err
	}

	return s.keyToManagedMode(derivedKey, path, acctInfo, trackUnlock)
}

// validateAccountInfoUncached verifies a newly written account row and its
// initial branch derivations directly from ns without populating live caches,
// wiping temporary branch private keys before returning.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) validateAccountInfoUncached(ns walletdb.ReadBucket,
	account uint32) error {

	acctInfo, hasPrivateKey, err := s.fetchAccountInfoDecrypted(ns, account)
	if err != nil {
		return err
	}

	defer func() {
		if acctInfo.acctKeyPriv != nil {
			acctInfo.acctKeyPriv.Zero()
		}
	}()

	extAddr, err := s.deriveBranchLastAddress(
		acctInfo, account, ExternalBranch, acctInfo.nextExternalIndex,
		hasPrivateKey, false,
	)
	if err != nil {
		return err
	}

	defer extAddr.lock()

	intAddr, err := s.deriveBranchLastAddress(
		acctInfo, account, InternalBranch, acctInfo.nextInternalIndex,
		hasPrivateKey, false,
	)
	if err != nil {
		return err
	}

	defer intAddr.lock()

	return nil
}

// loadAccountInfo attempts to load and cache information about the given
// account from the database.   This includes what is necessary to derive new
// keys for it and track the state of the internal and external branches.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) loadAccountInfo(ns walletdb.ReadBucket,
	account uint32) (*accountInfo, error) {

	// Return the account info from cache if it's available.
	if acctInfo, ok := s.acctInfo[account]; ok {
		return acctInfo, nil
	}

	acctInfo, hasPrivateKey, err := s.fetchAccountInfoDecrypted(ns, account)
	if err != nil {
		return nil, err
	}

	// Derive and cache the managed addresses for the last external and
	// internal addresses.
	lastExtAddr, err := s.deriveBranchLastAddress(
		acctInfo, account, ExternalBranch, acctInfo.nextExternalIndex,
		hasPrivateKey, true,
	)
	if err != nil {
		return nil, err
	}

	acctInfo.lastExternalAddr = lastExtAddr

	lastIntAddr, err := s.deriveBranchLastAddress(
		acctInfo, account, InternalBranch, acctInfo.nextInternalIndex,
		hasPrivateKey, true,
	)
	if err != nil {
		return nil, err
	}

	acctInfo.lastInternalAddr = lastIntAddr

	// Add it to the cache and return it when everything is successful.
	s.acctInfo[account] = acctInfo
	return acctInfo, nil
}

// buildAccountProperties constructs AccountProperties from a decrypted
// accountInfo record, normalizing version bytes for default key scopes.
func (s *ScopedKeyManager) buildAccountProperties(account uint32,
	acctInfo *accountInfo) (*AccountProperties, error) {

	props := &AccountProperties{
		AccountNumber:        account,
		KeyScope:             s.scope,
		AccountName:          acctInfo.acctName,
		ExternalKeyCount:     acctInfo.nextExternalIndex,
		InternalKeyCount:     acctInfo.nextInternalIndex,
		AccountPubKey:        acctInfo.acctKeyPub,
		MasterKeyFingerprint: acctInfo.masterKeyFingerprint,
		IsWatchOnly: s.rootManager.WatchOnly() ||
			acctInfo.acctKeyPriv == nil,
		AddrSchema: acctInfo.addrSchema,
	}

	// Export the account public key with the correct version
	// corresponding to the manager's key scope for non-watch-only
	// accounts. This isn't done for watch-only accounts to maintain
	// the account public key consistent with what the caller
	// provided. Note that his is only done for the default key
	// scopes, as we only know the HD versions for those.
	isDefaultKeyScope := IsDefaultScope(s.scope)
	if acctInfo.acctType == accountDefault && isDefaultKeyScope {
		var err error

		props.AccountPubKey, err = s.cloneKeyWithVersion(
			acctInfo.acctKeyPub,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to retrieve "+
				"account public key: %w", err)
		}
	}

	return props, nil
}

// AccountProperties returns properties associated with the account, such as
// the account number, name, and the number of derived and imported keys.
func (s *ScopedKeyManager) AccountProperties(ns walletdb.ReadBucket,
	account uint32) (*AccountProperties, error) {

	return s.accountProperties(ns, account, true)
}

// AccountPropertiesUncached returns properties associated with the account
// directly from the supplied bucket without reading or populating the in-memory
// account cache. Use this inside open write transactions so uncommitted rows
// never become visible to concurrent readers via the live cache.
func (s *ScopedKeyManager) AccountPropertiesUncached(ns walletdb.ReadBucket,
	account uint32) (*AccountProperties, error) {

	return s.accountProperties(ns, account, false)
}

// accountProperties reads AccountProperties with optional live cache usage.
func (s *ScopedKeyManager) accountProperties(ns walletdb.ReadBucket,
	account uint32, useCache bool) (*AccountProperties, error) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	if account == ImportedAddrAccount {
		props := &AccountProperties{
			AccountNumber: account,
			KeyScope:      s.scope,
			// Reserved, non-changeable name.
			AccountName: ImportedAddrAccountName,
			IsWatchOnly: s.rootManager.WatchOnly(),
		}

		// Could be more efficient if this was tracked by the db.
		var importedKeyCount uint32
		count := func(interface{}) error {
			importedKeyCount++
			return nil
		}
		err := forEachAccountAddress(ns, &s.scope, ImportedAddrAccount, count)
		if err != nil {
			return nil, err
		}
		props.ImportedKeyCount = importedKeyCount

		return props, nil
	}

	if useCache {
		acctInfo, err := s.loadAccountInfo(ns, account)
		if err != nil {
			return nil, err
		}

		return s.buildAccountProperties(account, acctInfo)
	}

	acctInfo, _, err := s.fetchAccountInfoDecrypted(ns, account)
	if err != nil {
		return nil, err
	}

	if acctInfo.acctKeyPriv != nil {
		defer acctInfo.acctKeyPriv.Zero()
	}

	return s.buildAccountProperties(account, acctInfo)
}

// AccountSecret reads the persisted account row and returns the stored
// encrypted account extended private key exactly as persisted, so an account's
// secret can be relocated to another store without decrypting or re-deriving
// it. The ciphertext is cloned, so the returned buffer never aliases
// manager-held state.
//
// Watch-only, imported-xpub, or otherwise private-less accounts return a nil
// blob (not an error). An absent account returns ErrAccountNotFound.
func (s *ScopedKeyManager) AccountSecret(ns walletdb.ReadBucket,
	account uint32) ([]byte, error) {

	// Read the raw account row directly rather than going through
	// loadAccountInfo, which would decrypt and cache the private key and
	// require the manager to be unlocked. We only need the persisted
	// material here.
	rowInterface, err := fetchAccountInfo(ns, &s.scope, account)
	if err != nil {
		return nil, maybeConvertDbError(err)
	}

	switch row := rowInterface.(type) {
	case *dbDefaultAccountRow:
		// A default account row that carries no encrypted private key
		// (e.g. an imported xpub persisted as a default row) reports a
		// nil ciphertext rather than an empty slice. Clone a present
		// ciphertext so the returned buffer is caller-owned.
		if len(row.privKeyEncrypted) == 0 {
			return nil, nil
		}

		return bytes.Clone(row.privKeyEncrypted), nil

	case *dbWatchOnlyAccountRow:
		// Watch-only accounts never hold a private key.
		return nil, nil

	default:
		str := fmt.Sprintf("unsupported account type %T", row)

		return nil, managerError(ErrDatabase, str, nil)
	}
}

// ManagedAddressSecret resolves the given address and returns its persisted
// secret material without decrypting it. For a public-key address it returns
// the stored encrypted private key (nil when the address is watch-only or has
// no private key); for a script address it returns the stored encrypted script
// along with scriptSecret, which reports whether that ciphertext is encrypted
// under the script crypto key (CKTScript) rather than the public crypto key
// (CKTPublic) so the caller decrypts it with the matching key. An address that
// exists but carries neither returns (nil, nil, false, nil), while an address
// that cannot be resolved returns the ErrAddressNotFound error, keeping "found
// but has no secret" distinguishable from "not found".
func (s *ScopedKeyManager) ManagedAddressSecret(ns walletdb.ReadBucket,
	addr address.Address) ([]byte, []byte, bool, error) {

	// Reuse the standard address resolution path so caching and PK->PKH
	// normalization behave identically to other reads.
	managedAddr, err := s.Address(ns, addr)
	if err != nil {
		return nil, nil, false, err
	}

	// The ciphertext lives in the cached address's own buffers, which
	// ConvertToWatchingOnly zeroes under s.mtx. Read and clone it while
	// holding the same lock so the returned slice is an independent copy
	// that neither races that zeroing nor lets a caller mutate cached
	// state.
	s.mtx.RLock()
	defer s.mtx.RUnlock()

	// Read the encrypted material straight from the concrete address types'
	// unexported fields; we deliberately avoid the decrypting accessors.
	switch a := managedAddr.(type) {
	case *managedAddress:
		// Guard privKeyEncrypted with privKeyMutex alongside s.mtx so
		// reads serialize with Unlock's deriveOnUnlock updates and
		// ConvertToWatchingOnly's zeroing.
		a.privKeyMutex.Lock()
		encPriv := bytes.Clone(a.privKeyEncrypted)
		a.privKeyMutex.Unlock()

		if len(encPriv) == 0 {
			return nil, nil, false, nil
		}

		return encPriv, nil, false, nil

	case encryptedScriptGetter:
		// All script address types embed baseScriptAddress and thus
		// expose the stored ciphertext and the crypto key it is
		// encrypted under through these accessors.
		script := a.encryptedScript()
		if len(script) == 0 {
			return nil, nil, false, nil
		}

		return nil, bytes.Clone(script), a.scriptIsSecret(), nil

	default:
		// The address resolved but is of a type that holds no secret
		// material we can export.
		return nil, nil, false, nil
	}
}

// encryptedScriptGetter is implemented by the script-based managed address
// types so ManagedAddressSecret can read their stored ciphertext and the
// crypto key it is encrypted under uniformly.
type encryptedScriptGetter interface {
	encryptedScript() []byte

	// scriptIsSecret reports whether encryptedScript is encrypted under the
	// script crypto key (CKTScript) rather than the public crypto key
	// (CKTPublic), so a reader can decrypt it with the matching key.
	scriptIsSecret() bool
}

// cachedKey is an entry within the LRU map that stores private keys that are
// to be used frequently. We use this wrapper struct to be able too report the
// size of a given element to the cache.
type cachedKey struct {
	key btcec.PrivateKey
}

// cachedAddr is an address-cache entry in the scoped manager LRU.
type cachedAddr struct {
	addr ManagedAddress

	// publicOnly is true when a public-only lookup derived addr while the
	// manager could have derived its private key, so addr lacks that key.
	// A full lookup reloads such an entry once the manager can sign.
	publicOnly bool
}

// secretWiper is implemented by cached address types that can eagerly zero
// sensitive material from memory.
type secretWiper interface {
	lock()
}

// wipeAddressSecret zeroes any cleartext secret material held by one managed
// address when the concrete type supports eager wiping.
func wipeAddressSecret(addr ManagedAddress) {
	if addr == nil {
		return
	}

	if addr, ok := addr.(secretWiper); ok {
		addr.lock()
	}
}

// newAddrCache constructs one bounded address cache with eviction-time
// zeroing for cached secret material.
func newAddrCache(capacity uint64) *lru.Cache[addrKey, *cachedAddr] {
	return lru.NewCache[addrKey, *cachedAddr](
		capacity,
		lru.WithDeleteCallback(func(_ addrKey, cachedAddr *cachedAddr) {
			// The callback may be invoked with a nil entry during
			// cache-internal delete paths, so guard before touching cached
			// state.
			if cachedAddr == nil {
				return
			}

			// This zeroes cached secret material on eviction. It is not a mutex
			// lock, so there is no corresponding unlock step.
			wipeAddressSecret(cachedAddr.addr)
		}),
	)
}

// Size returns the size of this element. Rather than have the cache limit
// based on bytes, we simply report that each element is of size 1, meaning we
// can set our cached based on the amount of keys we want to store, rather than
// the total size of all the keys.
func (c *cachedKey) Size() (uint64, error) {
	return 1, nil
}

// Size returns the size of the cached address entry.
func (c *cachedAddr) Size() (uint64, error) {
	return 1, nil
}

// DeriveFromKeyPathCache is identical to DeriveFromKeyPath, however it'll fail
// if the account refracted in the DerivationPath isn't already in the
// in-memory cache. Callers looking for faster private key retrieval can opt to
// call this method, which may fail if things aren't in the cache, then fall
// back to the normal variant. The account can information can be drawn into
// the cache if the normal DeriveFromKeyPath method is used, or the account is
// looked up via any other means.
func (s *ScopedKeyManager) DeriveFromKeyPathCache(
	kp DerivationPath) (*btcec.PrivateKey, error) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// First, try to look up the key itself in the proper cache, if the key
	// is here, then we don't need to do anything further.
	privKeyVal, err := s.privKeyCache.Get(kp)
	if err == nil {
		privKey := privKeyVal.key
		return &privKey, nil
	}

	// If the key isn't already in the cache, then we'll try to look up the
	// account info in the cache, if this fails, then we exit here as we
	// can't move forward without creating a DB transaction, and the point
	// of this method is to avoid that.
	acctInfo, ok := s.acctInfo[kp.InternalAccount]
	if !ok {
		return nil, managerError(
			ErrAccountNotCached,
			"", fmt.Errorf("acct %v not cached", kp.InternalAccount),
		)
	}

	watchOnly := s.rootManager.WatchOnly()
	private := !s.rootManager.IsLocked() && !watchOnly

	// Now that we have the account information, we can derive the key
	// directly.
	addrKey, err := s.deriveKey(acctInfo, kp.Branch, kp.Index, private)
	if err != nil {
		return nil, err
	}

	// Now that we have the key, we'll attempt to insert it into the cache,
	// and return it as is.
	privKey, err := addrKey.ECPrivKey()
	if err != nil {
		return nil, err
	}
	_, err = s.privKeyCache.Put(kp, &cachedKey{key: *privKey})
	if err != nil {
		return nil, err
	}

	return privKey, nil
}

// DeriveFromKeyPath attempts to derive a maximal child key (under the BIP0044
// scheme) from a given key path. If key derivation isn't possible, then an
// error will be returned.
//
// NOTE: The key will be derived from the account stored in the database under
// the InternalAccount number.
func (s *ScopedKeyManager) DeriveFromKeyPath(ns walletdb.ReadBucket,
	kp DerivationPath) (ManagedAddress, error) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	watchOnly := s.rootManager.WatchOnly()
	private := !s.rootManager.IsLocked() && !watchOnly

	addrKey, _, _, err := s.deriveKeyFromPath(
		ns, kp.InternalAccount, kp.Branch, kp.Index, private,
	)
	if err != nil {
		return nil, err
	}

	acctInfo, err := s.loadAccountInfo(ns, kp.InternalAccount)
	if err != nil {
		return nil, err
	}
	return s.keyToManaged(addrKey, kp, acctInfo)
}

// deriveKeyFromPath returns either a public or private derived extended key
// based on the private flag for an address given an account, branch, and index.
// The account master key is also returned.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) deriveKeyFromPath(ns walletdb.ReadBucket,
	internalAccount, branch, index uint32, private bool) (
	*hdkeychain.ExtendedKey, *hdkeychain.ExtendedKey, uint32, error) {

	// Look up the account key information.
	acctInfo, err := s.loadAccountInfo(ns, internalAccount)
	if err != nil {
		return nil, nil, 0, err
	}
	private = private && acctInfo.acctKeyPriv != nil

	addrKey, err := s.deriveKey(acctInfo, branch, index, private)
	if err != nil {
		return nil, nil, 0, err
	}

	acctKey := acctInfo.acctKeyPub
	if private {
		acctKey = acctInfo.acctKeyPriv
	}

	return addrKey, acctKey, acctInfo.masterKeyFingerprint, nil
}

// chainAddressRowToManaged returns a new managed address based on chained
// address data loaded from the database. When publicOnly is true, the address
// is derived from the account's public key even if the manager is unlocked, so
// it skips the private derivation and its Validate checks, and it is not
// queued for private derivation on the next unlock.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) chainAddressRowToManaged(ns walletdb.ReadBucket,
	row *dbChainAddressRow, publicOnly bool) (ManagedAddress, error) {

	private := !publicOnly && !s.rootManager.IsLocked() &&
		!s.rootManager.WatchOnly()

	addressKey, acctKey, masterKeyFingerprint, err := s.deriveKeyFromPath(
		ns, row.account, row.branch, row.index, private,
	)
	if err != nil {
		return nil, err
	}

	acctInfo, err := s.loadAccountInfo(ns, row.account)
	if err != nil {
		return nil, err
	}

	ma, err := s.keyToManagedMode(
		addressKey, DerivationPath{
			InternalAccount:      row.account,
			Account:              acctKey.ChildIndex(),
			Branch:               row.branch,
			Index:                row.index,
			MasterKeyFingerprint: masterKeyFingerprint,
		}, acctInfo, !publicOnly,
	)
	if err != nil {
		return nil, err
	}

	return ma, nil
}

// watchBranch names one branch of one account within a scope.
type watchBranch struct {
	account uint32
	branch  uint32
}

// watchChainAddress returns the public address of a chained address row. It
// derives the child from the row's branch key in branchKeys, deriving and
// adding the branch key on first use, so a walk over many rows of one branch
// derives one key per row rather than two. The address is the one
// chainAddressRowToManaged returns for a locked manager.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) watchChainAddress(ns walletdb.ReadBucket,
	row *dbChainAddressRow,
	branchKeys map[watchBranch]*hdkeychain.ExtendedKey) (address.Address,
	error) {

	acctInfo, err := s.loadAccountInfo(ns, row.account)
	if err != nil {
		return nil, err
	}

	branch := watchBranch{account: row.account, branch: row.branch}

	branchKey, ok := branchKeys[branch]
	if !ok {
		//nolint:staticcheck
		branchKey, err = acctInfo.acctKeyPub.DeriveNonStandard(
			row.branch,
		)
		if err != nil {
			str := fmt.Sprintf("failed to derive extended key "+
				"branch %d", row.branch)

			return nil, managerError(ErrKeyChain, str, err)
		}

		branchKeys[branch] = branchKey
	}

	addrKey, err := branchKey.DeriveNonStandard(row.index) //nolint:staticcheck
	if err != nil {
		str := fmt.Sprintf("failed to derive child extended key -- "+
			"branch %d, child %d", row.branch, row.index)

		return nil, managerError(ErrKeyChain, str, err)
	}

	// The address is all a watch needs, so skip unlock tracking.
	ma, err := s.keyToManagedMode(
		addrKey, DerivationPath{
			InternalAccount:      row.account,
			Account:              acctInfo.acctKeyPub.ChildIndex(),
			Branch:               row.branch,
			Index:                row.index,
			MasterKeyFingerprint: acctInfo.masterKeyFingerprint,
		}, acctInfo, false,
	)
	if err != nil {
		return nil, err
	}

	return ma.Address(), nil
}

// importedAddressRowToManaged returns a new managed address based on imported
// address data loaded from the database.
func (s *ScopedKeyManager) importedAddressRowToManaged(
	row *dbImportedAddressRow) (ManagedAddress, error) {

	// Use the crypto public key to decrypt the imported public key.
	pubBytes, err := s.rootManager.cryptoKeyPub.Decrypt(row.encryptedPubKey)
	if err != nil {
		str := "failed to decrypt public key for imported address"
		return nil, managerError(ErrCrypto, str, err)
	}

	pubKey, err := btcec.ParsePubKey(pubBytes)
	if err != nil {
		str := "invalid public key for imported address"
		return nil, managerError(ErrCrypto, str, err)
	}

	// TODO: Handle imported key being part of internal branch.
	compressed := len(pubBytes) == btcec.PubKeyBytesLenCompressed
	ma, err := newManagedAddressWithoutPrivKey(
		s, ImportedDerivationPath, pubKey, compressed,
		s.addrSchema.ExternalAddrType,
	)
	if err != nil {
		return nil, err
	}
	ma.privKeyEncrypted = row.encryptedPrivKey
	ma.imported = true

	return ma, nil
}

// scriptAddressRowToManaged returns a new managed address based on script
// address data loaded from the database.
func (s *ScopedKeyManager) scriptAddressRowToManaged(
	row *dbScriptAddressRow) (ManagedAddress, error) {

	// Use the crypto public key to decrypt the imported script hash.
	scriptHash, err := s.rootManager.cryptoKeyPub.Decrypt(row.encryptedHash)
	if err != nil {
		str := "failed to decrypt imported script hash"
		return nil, managerError(ErrCrypto, str, err)
	}

	return newScriptAddress(s, row.account, scriptHash, row.encryptedScript)
}

// witnessScriptAddressRowToManaged returns a new managed address based on
// witness script address data loaded from the database.
func (s *ScopedKeyManager) witnessScriptAddressRowToManaged(
	row *dbWitnessScriptAddressRow) (ManagedAddress, error) {

	// Use the crypto public key to decrypt the imported script hash.
	scriptHash, err := s.rootManager.cryptoKeyPub.Decrypt(row.encryptedHash)
	if err != nil {
		str := "failed to decrypt imported witness script hash"
		return nil, managerError(ErrCrypto, str, err)
	}

	return newWitnessScriptAddress(
		s, row.account, scriptHash, row.encryptedScript,
		row.witnessVersion, row.isSecretScript,
	)
}

// rowInterfaceToManaged returns a new managed address based on the given
// address data loaded from the database.  It will automatically select the
// appropriate type.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) rowInterfaceToManaged(ns walletdb.ReadBucket,
	rowInterface interface{}) (ManagedAddress, error) {

	switch row := rowInterface.(type) {
	case *dbChainAddressRow:
		return s.chainAddressRowToManaged(ns, row, false)

	case *dbImportedAddressRow:
		return s.importedAddressRowToManaged(row)

	case *dbScriptAddressRow:
		return s.scriptAddressRowToManaged(row)

	case *dbWitnessScriptAddressRow:
		return s.witnessScriptAddressRowToManaged(row)
	}

	str := fmt.Sprintf("unsupported address type %T", rowInterface)
	return nil, managerError(ErrDatabase, str, nil)
}

// publicOnlyRowToManaged returns a managed address for enumeration callers
// that only need address.Address. Chained rows are rebuilt from the account
// public key. Imported and script rows keep their existing conversion.
//
// The chained result is not cached and is not appended to deriveOnUnlock.
// keyToManaged must not be used here: a public child is queued for private
// derivation on the next unlock, which enumeration must not retain.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) publicOnlyRowToManaged(ns walletdb.ReadBucket,
	rowInterface any) (ManagedAddress, error) {

	switch row := rowInterface.(type) {
	case *dbChainAddressRow:
		return s.publicOnlyChainAddressRowToManaged(ns, row)

	case *dbImportedAddressRow:
		return s.importedAddressRowToManaged(row)

	case *dbScriptAddressRow:
		return s.scriptAddressRowToManaged(row)

	case *dbWitnessScriptAddressRow:
		return s.witnessScriptAddressRowToManaged(row)
	}

	str := fmt.Sprintf("unsupported address type %T", rowInterface)

	return nil, managerError(ErrDatabase, str, nil)
}

// publicOnlyChainAddressRowToManaged reconstructs one chained address from
// the account public key. The temporary extended key is zeroed on every exit.
// No private child is derived, encrypted, or validated.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) publicOnlyChainAddressRowToManaged(
	ns walletdb.ReadBucket, row *dbChainAddressRow) (ManagedAddress, error) {

	// Always pass private=false. loadAccountInfo may still decrypt an
	// uncached account key, but the child itself stays public.
	addressKey, acctKey, masterKeyFingerprint, err := s.deriveKeyFromPath(
		ns, row.account, row.branch, row.index, false,
	)
	if err != nil {
		return nil, err
	}

	// Zero the derived extended key on every exit, including public-key
	// parsing and address construction failures.
	defer addressKey.Zero()

	acctInfo, err := s.loadAccountInfo(ns, row.account)
	if err != nil {
		return nil, err
	}

	pubKey, err := addressKey.ECPubKey()
	if err != nil {
		return nil, err
	}

	internal := row.branch == InternalBranch

	managedAddr, err := newManagedAddressWithoutPrivKey(
		s, DerivationPath{
			InternalAccount:      row.account,
			Account:              acctKey.ChildIndex(),
			Branch:               row.branch,
			Index:                row.index,
			MasterKeyFingerprint: masterKeyFingerprint,
		}, pubKey, true, s.accountAddrType(acctInfo, internal),
	)
	if err != nil {
		return nil, err
	}

	if internal {
		managedAddr.internal = true
	}

	return managedAddr, nil
}

// loadAndCacheAddress attempts to load the passed address from the database
// and caches the associated managed address.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) loadAndCacheAddress(ns walletdb.ReadBucket,
	address address.Address) (ManagedAddress, error) {

	scriptAddr := address.ScriptAddress()
	rowInterface, err := fetchAddress(ns, &s.scope, scriptAddr)

	return s.loadAndCacheAddressRow(
		ns, scriptAddr, rowInterface, err, false,
	)
}

// loadAndCacheAddressRow wraps any DB fetch error, converts rowInterface into
// a ManagedAddress, and inserts it into the LRU cache under the write lock.
// When publicOnly is true, a chained row is derived without its private key
// and the cache entry is marked so that a later full lookup reloads it.
func (s *ScopedKeyManager) loadAndCacheAddressRow(ns walletdb.ReadBucket,
	scriptAddr []byte, rowInterface any, fetchErr error,
	publicOnly bool) (ManagedAddress, error) {

	if fetchErr != nil {
		var merr *ManagerError
		if errors.As(fetchErr, &merr) {
			desc := fmt.Sprintf("failed to fetch address '%s': %v",
				scriptAddr, merr.Description)
			merr.Description = desc

			return nil, merr
		}

		return nil, maybeConvertDbError(fetchErr)
	}

	// Only chained rows derive a private key on load. Imported and script
	// rows load the same way in both modes, so they are never marked.
	chainRow, isChain := rowInterface.(*dbChainAddressRow)
	publicOnly = publicOnly && isChain

	// Create a new managed address for the specific type of address based
	// on type.
	var (
		managedAddr ManagedAddress
		err         error
	)
	if publicOnly {
		managedAddr, err = s.chainAddressRowToManaged(
			ns, chainRow, true,
		)
	} else {
		managedAddr, err = s.rowInterfaceToManaged(ns, rowInterface)
	}
	if err != nil {
		return nil, err
	}

	// Cache and return the new managed address.
	_, _ = s.addrs.Put(
		addrKey(managedAddr.Address().ScriptAddress()),
		&cachedAddr{addr: managedAddr, publicOnly: publicOnly},
	)

	return managedAddr, nil
}

// existsAddress returns whether or not the passed address is known to the
// address manager.
//
// This function MUST be called with the manager lock held for reads.
func (s *ScopedKeyManager) existsAddress(ns walletdb.ReadBucket, addressID []byte) bool {
	// Check the in-memory map first since it's faster than a db access.
	_, err := s.addrs.Get(addrKey(addressID))
	if err == nil {
		return true
	}

	// Check the database if not already found above.
	return existsAddress(ns, &s.scope, addressID)
}

// Address returns a managed address given the passed address if it is known to
// the address manager.  A managed address differs from the passed address in
// that it also potentially contains extra information needed to sign
// transactions such as the associated private key for pay-to-pubkey and
// pay-to-pubkey-hash addresses and the script associated with
// pay-to-script-hash addresses.
func (s *ScopedKeyManager) Address(ns walletdb.ReadBucket,
	addr address.Address) (ManagedAddress, error) {

	// ScriptAddress will only return a script hash if we're accessing an
	// address that is either PKH or SH. In the event we're passed a PK
	// address, convert the PK to PKH address so that we can access it from
	// the addrs map and database.
	if pka, ok := addr.(*address.AddressPubKey); ok {
		addr = pka.AddressPubKeyHash()
	}

	return s.getOrLoadAddress(ns, nil, addr.ScriptAddress(), nil, false)
}

// AddrAccount returns the account to which the given address belongs.
func (s *ScopedKeyManager) AddrAccount(ns walletdb.ReadBucket,
	address address.Address) (uint32, error) {

	account, err := fetchAddrAccount(ns, &s.scope, address.ScriptAddress())
	if err != nil {
		return 0, maybeConvertDbError(err)
	}

	return account, nil
}

// getOrLoadAddress resolves a managed address from the LRU cache or loads
// and caches it from scopedBucket when non-nil or via fetchAddress on miss.
//
// When publicOnly is true, the caller only reads public data such as the
// address, its type and its derivation path. On a miss while the manager could
// derive private keys, the address is then derived from the account's public
// key, which skips the private derivation and its Validate checks. The cache
// entry is marked so that a later lookup with publicOnly false, such as
// Address, reloads it with its private key, whether or not the manager is
// locked at that time. A cached entry that already holds its private key
// serves both kinds of lookup.
func (s *ScopedKeyManager) getOrLoadAddress(ns walletdb.ReadBucket,
	scopedBucket walletdb.ReadBucket, scriptAddr, addrHash []byte,
	publicOnly bool) (ManagedAddress, error) {

	// A locked or watch-only manager derives public keys only, so both
	// kinds of load give the same address there and nothing is marked.
	canDerivePriv := !s.rootManager.IsLocked() &&
		!s.rootManager.WatchOnly()
	publicOnly = publicOnly && canDerivePriv

	// usable reports whether a cached entry serves this lookup: a full
	// lookup never takes an entry cached without its private key. While
	// locked, the reload derives the public key and queues the address
	// for derivation on unlock, so the address it returns signs once the
	// manager is unlocked.
	usable := func(entry *cachedAddr) bool {
		return publicOnly || !entry.publicOnly
	}

	// Return cached addresses under the shared read lock when present.
	s.mtx.RLock()

	entry, err := s.addrs.Get(addrKey(scriptAddr))

	s.mtx.RUnlock()

	if err == nil && usable(entry) {
		return entry.addr, nil
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Re-check under the write lock in case another reader cached it first.
	entry, err = s.addrs.Get(addrKey(scriptAddr))
	if err == nil && usable(entry) {
		return entry.addr, nil
	}

	var rowInterface any
	if scopedBucket != nil {
		rowInterface, err = fetchAddressFromScopedBucket(
			scopedBucket, addrHash,
		)
	} else {
		rowInterface, err = fetchAddress(ns, &s.scope, scriptAddr)
	}

	return s.loadAndCacheAddressRow(
		ns, scriptAddr, rowInterface, err, publicOnly,
	)
}

// accountAddrType determines the type of address that should be generated for
// an account based on whether it's an internal address or not.
func (s *ScopedKeyManager) accountAddrType(acctInfo *accountInfo,
	internal bool) AddressType {

	// If the account has a custom address schema, use it.
	addrSchema := s.addrSchema
	if acctInfo.addrSchema != nil {
		addrSchema = *acctInfo.addrSchema
	}

	if internal {
		return addrSchema.InternalAddrType
	}
	return addrSchema.ExternalAddrType
}

// TODO(yy): This method is a "God method" that does too much, leading to
// several issues. It should be refactored to improve separation of concerns,
// reduce complexity, and increase robustness.
//
// Issues:
//  1. **Excessive Responsibility:** The method handles account validation, key
//     derivation, address creation, database persistence, and in-memory state
//     management, violating the Single Responsibility Principle.
//  2. **Fragile Concurrency Model:** The use of an `onCommit` closure to sync
//     the in-memory cache with the database state is prone to race
//     conditions and deadlocks, as it requires re-acquiring a mutex outside
//     of the original database transaction's scope.
//  3. **Inefficiency and Redundancy:** The method performs a read-after-write
//     validation by loading addresses from the DB immediately after saving
//     them, which indicates a lack of confidence in the persistence logic.
//  4. **Complex API:** The method returns a slice of addresses but is almost
//     always called with a request for a single address, making the API and
//     its usage unnecessarily complex.
//
// Refactoring Tasks:
//   - **Separate DB Logic:** Encapsulate all database read/write operations
//     within this package. The method should handle its own transaction
//     instead of accepting a `walletdb.ReadWriteBucket`.
//   - **Simplify State Management:** Refactor the in-memory cache (`s.addrs`)
//     and the next address index (`acctInfo.next...Index`) to be updated
//     atomically with the database write, removing the fragile `onCommit`
//     closure.
//   - **Decompose the Method:** Break this function into smaller, private
//     helpers for each distinct responsibility: deriving keys, creating
//     managed addresses, and persisting them.
//   - **Simplify the API:** Create a new, simpler method that returns a single
//     address, as this is the most common use case. The batch generation
//     logic can be deprecated or refactored into a separate method if still
//     needed.
//
// nextAddresses returns the specified number of next chained address from the
// branch indicated by the internal flag.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) nextAddresses(ns walletdb.ReadWriteBucket,
	account uint32, numAddresses uint32, internal bool) ([]ManagedAddress,
	error) {

	// The next address can only be generated for accounts that have already
	// been created. We load the account info to retrieve the decrypted keys and
	// other cached metadata. This ensures we don't perform expensive crypto
	// operations for every address generation.
	acctInfo, err := s.loadAccountInfo(ns, account)
	if err != nil {
		return nil, err
	}

	// Choose the account key to used based on whether the address manager
	// is locked.
	acctKey := acctInfo.acctKeyPub
	watchOnly := s.rootManager.WatchOnly() ||
		len(acctInfo.acctKeyEncrypted) == 0

	if !s.rootManager.IsLocked() && !watchOnly {
		acctKey = acctInfo.acctKeyPriv
	}

	// Choose the appropriate type of address to derive since it's possible
	// for a watch-only account to have a different schema from the
	// manager's.
	addrType := s.accountAddrType(acctInfo, internal)

	// We also fetch the raw account row directly from the database to
	// ensure we have the most up-to-date address indices, bypassing any
	// potentially stale cached state. This is critical for preventing
	// race conditions during concurrent address generation.
	//
	// NOTE: We must do this *after* loadAccountInfo to ensure the account
	// exists and is cached, but we override the indices with the DB values.
	nextIndex, err := s.getNextIndex(ns, account, internal)
	if err != nil {
		return nil, err
	}

	// Choose the branch key and index depending on whether or not this is
	// an internal address.
	branchNum := ExternalBranch
	if internal {
		branchNum = InternalBranch
	}

	// Ensure the requested number of addresses doesn't exceed the maximum
	// allowed for this account.
	if numAddresses > MaxAddressesPerAccount || nextIndex+numAddresses >
		MaxAddressesPerAccount {
		str := fmt.Sprintf("%d new addresses would exceed the maximum "+
			"allowed number of addresses per account of %d",
			numAddresses, MaxAddressesPerAccount)
		return nil, managerError(ErrTooManyAddresses, str, nil)
	}

	// Derive the appropriate branch key and ensure it is zeroed when done.
	branchKey, err := acctKey.DeriveNonStandard(branchNum) // nolint:staticcheck
	if err != nil {
		str := fmt.Sprintf("failed to derive extended key branch %d",
			branchNum)
		return nil, managerError(ErrKeyChain, str, err)
	}
	defer branchKey.Zero() // Ensure branch key is zeroed when done.

	// Create the requested number of addresses and keep track of the index
	// with each one.
	addressInfo := make([]*unlockDeriveInfo, 0, numAddresses)
	for i := uint32(0); i < numAddresses; i++ {
		// There is an extremely small chance that a particular child is
		// invalid, so use a loop to derive the next valid child.
		var nextKey *hdkeychain.ExtendedKey
		for {
			// Derive the next child in the external chain branch.
			key, err := branchKey.DeriveNonStandard(nextIndex) // nolint:staticcheck
			if err != nil {
				// When this particular child is invalid, skip to the
				// next index.
				if err == hdkeychain.ErrInvalidChild {
					nextIndex++
					continue
				}

				str := fmt.Sprintf("failed to generate child %d",
					nextIndex)
				return nil, managerError(ErrKeyChain, str, err)
			}
			key.SetNet(s.rootManager.chainParams)

			nextIndex++
			nextKey = key
			break
		}

		// Now that we know this key can be used, we'll create the
		// proper derivation path so this information can be available
		// to callers.
		derivationPath := DerivationPath{
			InternalAccount:      account,
			Account:              acctKey.ChildIndex(),
			Branch:               branchNum,
			Index:                nextIndex - 1,
			MasterKeyFingerprint: acctInfo.masterKeyFingerprint,
		}

		// Create a new managed address based on the public or private
		// key depending on whether the generated key is private.
		// Also, zero the next key after creating the managed address
		// from it.
		addr, err := newManagedAddressFromExtKey(
			s, derivationPath, nextKey, addrType, acctInfo,
		)
		if err != nil {
			return nil, err
		}
		if internal {
			addr.internal = true
		}
		managedAddr := addr
		nextKey.Zero()

		info := unlockDeriveInfo{
			managedAddr: managedAddr,
			branch:      branchNum,
			index:       nextIndex - 1,
		}
		addressInfo = append(addressInfo, &info)
	}

	// Now that all addresses have been successfully generated, update the
	// database in a single transaction.
	for _, info := range addressInfo {
		ma := info.managedAddr
		addressID := ma.Address().ScriptAddress()

		switch a := ma.(type) {
		case *managedAddress:
			err := putChainedAddress(
				ns, &s.scope, addressID, account, ssFull,
				info.branch, info.index, adtChain,
			)
			if err != nil {
				return nil, maybeConvertDbError(err)
			}

		case *scriptAddress:
			encryptedHash, err := s.rootManager.cryptoKeyPub.Encrypt(
				a.AddrHash(),
			)
			if err != nil {
				str := fmt.Sprintf("failed to encrypt script hash %x",
					a.AddrHash())
				return nil, managerError(ErrCrypto, str, err)
			}

			err = putScriptAddress(
				ns, &s.scope, a.AddrHash(), ImportedAddrAccount,
				ssNone, encryptedHash, a.scriptEncrypted,
			)
			if err != nil {
				return nil, maybeConvertDbError(err)
			}

		}

		// Now that we've written the address, we'll read it back from
		// disk to ensure that it's the same address we have in memory.
		diskAddr, err := s.loadAndCacheAddress(ns, ma.Address())
		if err != nil {
			return nil, maybeConvertDbError(err)
		}

		if ma.Address().String() != diskAddr.Address().String() {
			// The address didn't match up, so we'll manually
			// delete it from the cache.
			s.addrs.Delete(
				addrKey(diskAddr.Address().ScriptAddress()),
			)

			return nil, fmt.Errorf("%w (disk read): "+
				"expected %v, got %v", ErrAddrMismatch,
				diskAddr.Address().String(),
				ma.Address().String())
		}
	}

	managedAddresses := make([]ManagedAddress, 0, len(addressInfo))
	for _, info := range addressInfo {
		ma := info.managedAddr
		managedAddresses = append(managedAddresses, ma)
	}

	// Finally, create a closure that will update the next address tracking
	// and add the addresses to the cache after the newly generated
	// addresses have been successfully committed to the db.
	onCommit := func() {
		// Since this closure will be called when the DB transaction
		// gets committed, we won't longer be holding the manager's
		// mutex at that point. We must therefore re-acquire it before
		// continuing.
		s.mtx.Lock()
		defer s.mtx.Unlock()

		for _, info := range addressInfo {
			ma := info.managedAddr
			_, _ = s.addrs.Put(
				addrKey(ma.Address().ScriptAddress()),
				&cachedAddr{addr: ma},
			)

			// Add the new managed address to the list of addresses
			// that need their private keys derived when the
			// address manager is next unlocked.
			if s.rootManager.IsLocked() && !watchOnly {
				s.deriveOnUnlock = append(s.deriveOnUnlock, info)
			}
		}

		// Set the last address and next address for tracking.
		//
		// NOTE: We only update the cache if the new index is strictly greater
		// than the current cached index. This protects against a race condition
		// where a slower transaction commits *after* a faster one, which could
		// otherwise cause the cache to regress.
		ma := addressInfo[len(addressInfo)-1].managedAddr
		if internal {
			if nextIndex > acctInfo.nextInternalIndex {
				acctInfo.nextInternalIndex = nextIndex
				acctInfo.lastInternalAddr = ma
			}
		} else {
			if nextIndex > acctInfo.nextExternalIndex {
				acctInfo.nextExternalIndex = nextIndex
				acctInfo.lastExternalAddr = ma
			}
		}
	}
	ns.Tx().OnCommit(onCommit)

	return managedAddresses, nil
}

// extendAddresses ensures that all addresses up to and including the lastIndex
// are derived for either an internal or external branch. If the child at
// lastIndex is invalid, this method will proceed until the next valid child is
// found. An error is returned if method failed to properly extend addresses
// up to the requested index.
//
// This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) extendAddresses(ns walletdb.ReadWriteBucket,
	account uint32, lastIndex uint32, internal bool) error {

	// The next address can only be generated for accounts that have
	// already been created.
	acctInfo, err := s.loadAccountInfo(ns, account)
	if err != nil {
		return err
	}

	// Choose the account key to used based on whether the address manager
	// is locked.
	acctKey := acctInfo.acctKeyPub

	// Recovery can extend an external account in either lock state. Its
	// provenance forbids selecting a private key or queuing private derivation.
	watchOnly := s.rootManager.WatchOnly() || acctInfo.acctKeyPriv != nil ||
		acctInfo.acctType == accountWatchOnly
	if !s.rootManager.IsLocked() && !watchOnly {
		acctKey = acctInfo.acctKeyPriv
	}

	// Choose the appropriate type of address to derive since it's possible
	// for a watch-only account to have a different schema from the
	// manager's.
	addrType := s.accountAddrType(acctInfo, internal)

	// We also fetch the raw account row directly from the database to
	// ensure we have the most up-to-date address indices, bypassing any
	// potentially stale cached state. This is critical for preventing
	// race conditions during concurrent address generation.
	//
	// NOTE: We must do this *after* loadAccountInfo to ensure the account
	// exists and is cached, but we override the indices with the DB values.
	nextIndex, err := s.getNextIndex(ns, account, internal)
	if err != nil {
		return err
	}

	// Choose the branch key and index depending on whether or not this is
	// an internal address.
	branchNum := ExternalBranch
	if internal {
		branchNum = InternalBranch
	}

	// If the last index requested is already lower than the next index, we
	// can return early.
	if lastIndex < nextIndex {
		return nil
	}

	// Ensure the requested number of addresses doesn't exceed the maximum
	// allowed for this account.
	if lastIndex > MaxAddressesPerAccount {
		str := fmt.Sprintf("last index %d would exceed the maximum "+
			"allowed number of addresses per account of %d",
			lastIndex, MaxAddressesPerAccount)
		return managerError(ErrTooManyAddresses, str, nil)
	}

	// Derive the appropriate branch key and ensure it is zeroed when done.
	branchKey, err := acctKey.DeriveNonStandard(branchNum) // nolint:staticcheck
	if err != nil {
		str := fmt.Sprintf("failed to derive extended key branch %d",
			branchNum)
		return managerError(ErrKeyChain, str, err)
	}
	defer branchKey.Zero() // Ensure branch key is zeroed when done.

	// Starting from this branch's nextIndex, derive all child indexes up to
	// and including the requested lastIndex. If a invalid child is
	// detected, this loop will continue deriving until it finds the next
	// subsequent index.
	addressInfo := make([]*unlockDeriveInfo, 0, lastIndex-nextIndex)
	for nextIndex <= lastIndex {
		// There is an extremely small chance that a particular child is
		// invalid, so use a loop to derive the next valid child.
		var nextKey *hdkeychain.ExtendedKey
		for {
			// Derive the next child in the external chain branch.
			key, err := branchKey.DeriveNonStandard(nextIndex) // nolint:staticcheck
			if err != nil {
				// When this particular child is invalid, skip to the
				// next index.
				if err == hdkeychain.ErrInvalidChild {
					nextIndex++
					continue
				}

				str := fmt.Sprintf("failed to generate child %d",
					nextIndex)
				return managerError(ErrKeyChain, str, err)
			}
			key.SetNet(s.rootManager.chainParams)

			nextIndex++
			nextKey = key
			break
		}

		// Now that we know this key can be used, we'll create the
		// proper derivation path so this information can be available
		// to callers.
		derivationPath := DerivationPath{
			InternalAccount: account,
			Account:         acctInfo.acctKeyPub.ChildIndex(),
			Branch:          branchNum,
			Index:           nextIndex - 1,
		}

		// Create a new managed address based on the public or private
		// key depending on whether the generated key is private.
		// Also, zero the next key after creating the managed address
		// from it.
		addr, err := newManagedAddressFromExtKey(
			s, derivationPath, nextKey, addrType, acctInfo,
		)
		if err != nil {
			return err
		}
		if internal {
			addr.internal = true
		}
		managedAddr := addr
		nextKey.Zero()

		info := unlockDeriveInfo{
			managedAddr: managedAddr,
			branch:      branchNum,
			index:       nextIndex - 1,
		}
		addressInfo = append(addressInfo, &info)
	}

	// Now that all addresses have been successfully generated, update the
	// database in a single transaction.
	for _, info := range addressInfo {
		ma := info.managedAddr
		addressID := ma.Address().ScriptAddress()

		switch a := ma.(type) {
		case *managedAddress:
			err := putChainedAddress(
				ns, &s.scope, addressID, account, ssFull,
				info.branch, info.index, adtChain,
			)
			if err != nil {
				return maybeConvertDbError(err)
			}
		case *scriptAddress:
			encryptedHash, err := s.rootManager.cryptoKeyPub.Encrypt(a.AddrHash())
			if err != nil {
				str := fmt.Sprintf("failed to encrypt script hash %x",
					a.AddrHash())
				return managerError(ErrCrypto, str, err)
			}

			err = putScriptAddress(
				ns, &s.scope, a.AddrHash(), ImportedAddrAccount,
				ssNone, encryptedHash, a.scriptEncrypted,
			)
			if err != nil {
				return maybeConvertDbError(err)
			}
		}
	}

	// Finally update the next address tracking and add the addresses to
	// the cache after the newly generated addresses have been successfully
	// added to the db.
	for _, info := range addressInfo {
		ma := info.managedAddr
		_, _ = s.addrs.Put(
			addrKey(ma.Address().ScriptAddress()),
			&cachedAddr{addr: ma},
		)

		// Add the new managed address to the list of addresses that
		// need their private keys derived when the address manager is
		// next unlocked.
		if s.rootManager.IsLocked() && !watchOnly {
			s.deriveOnUnlock = append(s.deriveOnUnlock, info)
		}
	}

	// Set the last address and next address for tracking.
	//
	// NOTE: We only update the cache if the new index is strictly greater
	// than the current cached index. This protects against a race condition
	// where a slower transaction commits *after* a faster one, which could
	// otherwise cause the cache to regress.
	ma := addressInfo[len(addressInfo)-1].managedAddr
	if internal {
		if nextIndex > acctInfo.nextInternalIndex {
			acctInfo.nextInternalIndex = nextIndex
			acctInfo.lastInternalAddr = ma
		}
	} else {
		if nextIndex > acctInfo.nextExternalIndex {
			acctInfo.nextExternalIndex = nextIndex
			acctInfo.lastExternalAddr = ma
		}
	}

	return nil
}

// ExtendAddresses ensures that all valid keys through lastIndex are
// derived and stored in the wallet for the specified branch.
func (s *ScopedKeyManager) ExtendAddresses(ns walletdb.ReadWriteBucket,
	account uint32, lastIndex uint32, branch uint32) error {

	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	return s.extendAddresses(
		ns, account, lastIndex, branch == InternalBranch,
	)
}

// NextExternalAddresses returns the specified number of next chained addresses
// that are intended for external use from the address manager.
func (s *ScopedKeyManager) NextExternalAddresses(ns walletdb.ReadWriteBucket,
	account uint32, numAddresses uint32) ([]ManagedAddress, error) {

	// Enforce maximum account number.
	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return nil, err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	return s.nextAddresses(ns, account, numAddresses, false)
}

// NextInternalAddresses returns the specified number of next chained addresses
// that are intended for internal use such as change from the address manager.
func (s *ScopedKeyManager) NextInternalAddresses(ns walletdb.ReadWriteBucket,
	account uint32, numAddresses uint32) ([]ManagedAddress, error) {

	// Enforce maximum account number.
	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return nil, err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	return s.nextAddresses(ns, account, numAddresses, true)
}

// ExtendExternalAddresses ensures that all valid external keys through
// lastIndex are derived and stored in the wallet. This is used to ensure that
// wallet's persistent state catches up to a external child that was found
// during recovery.
func (s *ScopedKeyManager) ExtendExternalAddresses(ns walletdb.ReadWriteBucket,
	account uint32, lastIndex uint32) error {

	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	return s.extendAddresses(ns, account, lastIndex, false)
}

// ExtendInternalAddresses ensures that all valid internal keys through
// lastIndex are derived and stored in the wallet. This is used to ensure that
// wallet's persistent state catches up to an internal child that was found
// during recovery.
func (s *ScopedKeyManager) ExtendInternalAddresses(ns walletdb.ReadWriteBucket,
	account uint32, lastIndex uint32) error {

	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	return s.extendAddresses(ns, account, lastIndex, true)
}

// LastExternalAddress returns the most recently requested chained external
// address from calling NextExternalAddress for the given account.  The first
// external address for the account will be returned if none have been
// previously requested.
//
// This function will return an error if the provided account number is greater
// than the MaxAccountNum constant or there is no account information for the
// passed account.  Any other errors returned are generally unexpected.
func (s *ScopedKeyManager) LastExternalAddress(ns walletdb.ReadBucket,
	account uint32) (ManagedAddress, error) {

	// Enforce maximum account number.
	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return nil, err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Load account information for the passed account.  It is typically
	// cached, but if not it will be loaded from the database.
	acctInfo, err := s.loadAccountInfo(ns, account)
	if err != nil {
		return nil, err
	}

	if acctInfo.nextExternalIndex > 0 {
		return acctInfo.lastExternalAddr, nil
	}

	return nil, managerError(ErrAddressNotFound, "no previous external address", nil)
}

// LastInternalAddress returns the most recently requested chained internal
// address from calling NextInternalAddress for the given account.  The first
// internal address for the account will be returned if none have been
// previously requested.
//
// This function will return an error if the provided account number is greater
// than the MaxAccountNum constant or there is no account information for the
// passed account.  Any other errors returned are generally unexpected.
func (s *ScopedKeyManager) LastInternalAddress(ns walletdb.ReadBucket,
	account uint32) (ManagedAddress, error) {

	// Enforce maximum account number.
	if account > MaxAccountNum {
		err := managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
		return nil, err
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Load account information for the passed account.  It is typically
	// cached, but if not it will be loaded from the database.
	acctInfo, err := s.loadAccountInfo(ns, account)
	if err != nil {
		return nil, err
	}

	if acctInfo.nextInternalIndex > 0 {
		return acctInfo.lastInternalAddr, nil
	}

	return nil, managerError(ErrAddressNotFound, "no previous internal address", nil)
}

// CanAddAccountDeprecated returns an error if a new account cannot be created.
//
// Deprecated: use NewAccount directly so validation stays coupled to the
// mutation path. This wrapper is only kept for legacy callers.
func (s *ScopedKeyManager) CanAddAccountDeprecated() error {
	if s.rootManager.WatchOnly() {
		return managerError(ErrWatchingOnly, errWatchingOnly, nil)
	}

	if s.rootManager.IsLocked() {
		return managerError(ErrLocked, errLocked, nil)
	}

	return nil
}

// NewRawAccount creates a new account for the scoped manager. This method
// differs from the NewAccount method in that this method takes the account
// number *directly*, rather than taking a string name for the account, then
// mapping that to the next highest account number.
func (s *ScopedKeyManager) NewRawAccount(
	ns walletdb.ReadWriteBucket, number uint32) error {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// As this is an ad hoc account that may not follow our normal linear
	// derivation, we'll create a new name for this account based off of
	// the account number.
	name := fmt.Sprintf("act:%v", number)
	return s.newAccount(ns, number, name)
}

// NewRawAccountWatchingOnly creates a new watching only account for the scoped
// manager. This method differs from the NewAccountWatchingOnly method in that
// this method takes the account number *directly*, rather than taking a string
// name for the account, then mapping that to the next highest account number.
//
// The master key fingerprint denotes the fingerprint of the root key
// corresponding to the account public key (also known as the key with
// derivation path m/). This may be required by some hardware wallets for proper
// identification and signing.
//
// An optional address schema may also be provided to override the
// ScopedKeyManager's address schema. This will affect all addresses derived
// from the account.
func (s *ScopedKeyManager) NewRawAccountWatchingOnly(
	ns walletdb.ReadWriteBucket, number uint32,
	pubKey *hdkeychain.ExtendedKey, masterKeyFingerprint uint32,
	addrSchema *ScopeAddrSchema) error {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// As this is an ad hoc account that may not follow our normal linear
	// derivation, we'll create a new name for this account based off of
	// the account number.
	name := fmt.Sprintf("act:%v", number)
	return s.newAccountWatchingOnly(
		ns, number, name, pubKey, masterKeyFingerprint, addrSchema,
	)
}

// NewAccount creates and returns a new account stored in the manager based on
// the given account name.  If an account with the same name already exists,
// ErrDuplicateAccount will be returned.  Since creating a new account requires
// access to the cointype keys (from which extended account keys are derived),
// it requires the manager to be unlocked.
func (s *ScopedKeyManager) NewAccount(ns walletdb.ReadWriteBucket, name string) (uint32, error) {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Fetch latest account, and create a new account in the same
	// transaction Fetch the latest account number to generate the next
	// account number
	account, err := fetchLastAccount(ns, &s.scope)
	if err != nil {
		return 0, err
	}
	account++

	// With the name validated, we'll create a new account for the new
	// contiguous account.
	if err := s.newAccount(ns, account, name); err != nil {
		return 0, err
	}

	return account, nil
}

// newAccount is a helper function that derives a new precise account number,
// and creates a mapping from the passed name to the account number in the
// database.
//
// NOTE: This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) newAccount(ns walletdb.ReadWriteBucket,
	account uint32, name string) error {
	if s.rootManager.WatchOnly() {
		return managerError(ErrWatchingOnly, errWatchingOnly, nil)
	}

	if s.rootManager.IsLocked() {
		return managerError(ErrLocked, errLocked, nil)
	}

	// Validate the account name.
	if err := ValidateAccountName(name); err != nil {
		return err
	}

	// Check that account with the same name does not exist
	_, err := s.lookupAccount(ns, name)
	if err == nil {
		str := "account with the same name already exists"
		return managerError(ErrDuplicateAccount, str, err)
	}

	// Fetch the cointype key which will be used to derive the next account
	// extended keys
	_, coinTypePrivEnc, err := fetchCoinTypeKeys(ns, &s.scope)
	if err != nil {
		return err
	}

	// Decrypt the cointype key.
	serializedKeyPriv, err := s.rootManager.cryptoKeyPriv.Decrypt(coinTypePrivEnc)
	if err != nil {
		str := "failed to decrypt cointype serialized private key"
		return managerError(ErrLocked, str, err)
	}
	coinTypeKeyPriv, err := hdkeychain.NewKeyFromString(string(serializedKeyPriv))
	zero.Bytes(serializedKeyPriv)
	if err != nil {
		str := "failed to create cointype extended private key"
		return managerError(ErrKeyChain, str, err)
	}

	// Derive the account key using the cointype key
	acctKeyPriv, err := deriveAccountKey(coinTypeKeyPriv, account)
	coinTypeKeyPriv.Zero()
	if err != nil {
		str := "failed to convert private key for account"
		return managerError(ErrKeyChain, str, err)
	}
	acctKeyPub, err := acctKeyPriv.Neuter()
	if err != nil {
		str := "failed to convert public key for account"
		return managerError(ErrKeyChain, str, err)
	}

	// Encrypt the default account keys with the associated crypto keys.
	acctPubEnc, err := s.rootManager.cryptoKeyPub.Encrypt(
		[]byte(acctKeyPub.String()),
	)
	if err != nil {
		str := "failed to  encrypt public key for account"
		return managerError(ErrCrypto, str, err)
	}
	acctPrivEnc, err := s.rootManager.cryptoKeyPriv.Encrypt(
		[]byte(acctKeyPriv.String()),
	)
	if err != nil {
		str := "failed to encrypt private key for account"
		return managerError(ErrCrypto, str, err)
	}

	// We have the encrypted account extended keys, so save them to the
	// database
	err = putDefaultAccountInfo(
		ns, &s.scope, account, acctPubEnc, acctPrivEnc, 0, 0, name,
	)
	if err != nil {
		return err
	}

	// Save last account metadata
	err = putLastAccount(ns, &s.scope, account)
	if err != nil {
		return err
	}

	// Warm the account cache explicitly so callers do not need a follow-up
	// AccountProperties read to make the new account visible in memory.
	_, err = s.loadAccountInfo(ns, account)

	return err
}

// NewAccountWatchingOnly is similar to NewAccount, but for watch-only wallets.
//
// The master key fingerprint denotes the fingerprint of the root key
// corresponding to the account public key (also known as the key with
// derivation path m/). This may be required by some hardware wallets for proper
// identification and signing.
//
// An optional address schema may also be provided to override the
// ScopedKeyManager's address schema. This will affect all addresses derived
// from the account.
func (s *ScopedKeyManager) NewAccountWatchingOnly(ns walletdb.ReadWriteBucket,
	name string, pubKey *hdkeychain.ExtendedKey, masterKeyFingerprint uint32,
	addrSchema *ScopeAddrSchema) (uint32, error) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Fetch latest account, and create a new account in the same
	// transaction Fetch the latest account number to generate the next
	// account number
	account, err := fetchLastAccount(ns, &s.scope)
	if err != nil {
		return 0, err
	}
	account++

	// A prior exact import can exhaust the sequence immediately. Refuse the
	// reserved imported-address slot before any legacy account write occurs.
	if account > MaxAccountNum {
		return 0, managerError(ErrAccountNumTooHigh, errAcctTooHigh, nil)
	}

	// With the name validated, we'll create a new account for the new
	// contiguous account.
	err = s.newAccountWatchingOnly(
		ns, account, name, pubKey, masterKeyFingerprint, addrSchema,
	)
	if err != nil {
		return 0, err
	}

	return account, nil
}

// newAccountWatchingOnly is similar to newAccount, but for watching-only wallets.
//
// The master key fingerprint denotes the fingerprint of the root key
// corresponding to the account public key (also known as the key with
// derivation path m/). This may be required by some hardware wallets for proper
// identification and signing.
//
// An optional address schema may also be provided to override the
// ScopedKeyManager's address schema. This will affect all addresses derived
// from the account.
//
// NOTE: This function MUST be called with the manager lock held for writes.
func (s *ScopedKeyManager) newAccountWatchingOnly(ns walletdb.ReadWriteBucket,
	account uint32, name string, pubKey *hdkeychain.ExtendedKey,
	masterKeyFingerprint uint32, addrSchema *ScopeAddrSchema) error {

	// Validate the account name.
	if err := ValidateAccountName(name); err != nil {
		return err
	}

	// Check that account with the same name does not exist
	_, err := s.lookupAccount(ns, name)
	if err == nil {
		str := "account with the same name already exists"
		return managerError(ErrDuplicateAccount, str, err)
	}

	// Encrypt the default account keys with the associated crypto keys.
	acctPubEnc, err := s.rootManager.cryptoKeyPub.Encrypt(
		[]byte(pubKey.String()),
	)
	if err != nil {
		str := "failed to encrypt public key for account"
		return managerError(ErrCrypto, str, err)
	}

	// We have the encrypted account extended keys, so save them to the
	// database
	err = putWatchOnlyAccountInfo(
		ns, &s.scope, account, acctPubEnc, masterKeyFingerprint, 0, 0,
		name, addrSchema,
	)
	if err != nil {
		return err
	}

	// Save last account metadata
	err = putLastAccount(ns, &s.scope, account)
	if err != nil {
		return err
	}

	// Warm the account cache explicitly so callers do not need a follow-up
	// AccountProperties read to make the new account visible in memory.
	_, err = s.loadAccountInfo(ns, account)

	return err
}

// RenameAccount renames an account stored in the manager based on the given
// account number with the given name.  If an account with the same name
// already exists, ErrDuplicateAccount will be returned.
func (s *ScopedKeyManager) RenameAccount(ns walletdb.ReadWriteBucket,
	account uint32, name string) error {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	// Ensure that a reserved account is not being renamed.
	if isReservedAccountNum(account) {
		str := "reserved account cannot be renamed"
		return managerError(ErrInvalidAccount, str, nil)
	}

	// Check that account with the new name does not exist
	_, err := s.lookupAccount(ns, name)
	if err == nil {
		str := "account with the same name already exists"
		return managerError(ErrDuplicateAccount, str, err)
	}

	rowInterface, err := fetchAccountInfo(ns, &s.scope, account)
	if err != nil {
		return err
	}

	// Remove the old name key from the account id index.
	if err = deleteAccountIDIndex(ns, &s.scope, account); err != nil {
		return err
	}

	switch row := rowInterface.(type) {
	case *dbDefaultAccountRow:
		// Remove the old name key from the account name index.
		if err = deleteAccountNameIndex(ns, &s.scope, row.name); err != nil {
			return err
		}

		err = putDefaultAccountInfo(
			ns, &s.scope, account, row.pubKeyEncrypted,
			row.privKeyEncrypted, row.nextExternalIndex,
			row.nextInternalIndex, name,
		)
		if err != nil {
			return err
		}

	case *dbWatchOnlyAccountRow:
		// Remove the old name key from the account name index.
		if err = deleteAccountNameIndex(ns, &s.scope, row.name); err != nil {
			return err
		}

		err = putWatchOnlyAccountInfo(
			ns, &s.scope, account, row.pubKeyEncrypted,
			row.masterKeyFingerprint, row.nextExternalIndex,
			row.nextInternalIndex, name, row.addrSchema,
		)
		if err != nil {
			return err
		}

	default:
		str := fmt.Sprintf("unsupported account type %T", row)
		return managerError(ErrDatabase, str, nil)
	}

	// Update in-memory account info with new name if cached and the db
	// write was successful.
	if err == nil {
		if acctInfo, ok := s.acctInfo[account]; ok {
			acctInfo.acctName = name
		}
	}

	return err
}

// currentStartBlockHeight reads the manager's in-memory start block height
// before acquiring s.mtx so import paths preserve the m.mtx -> s.mtx lock
// order.
func (s *ScopedKeyManager) currentStartBlockHeight() int32 {
	// Acquire the root manager read lock outside s.mtx so concurrent
	// root-to-scope operations never encounter an s.mtx -> m.mtx cycle.
	s.rootManager.mtx.RLock()
	height := s.rootManager.syncState.startBlock.Height
	s.rootManager.mtx.RUnlock()

	return height
}

// maybeUpdateStartBlock moves the manager's in-memory start block earlier to
// the non-nil bs under m.mtx after s.mtx has been released.
func (s *ScopedKeyManager) maybeUpdateStartBlock(bs *BlockStamp) {
	s.rootManager.mtx.Lock()

	// Re-check under the root manager write lock so concurrent imports
	// only advance startBlock strictly earlier without regressing it.
	if bs.Height < s.rootManager.syncState.startBlock.Height {
		s.rootManager.syncState.startBlock = *bs
	}

	s.rootManager.mtx.Unlock()
}

// ImportPrivateKey imports a WIF private key into the address manager.  The
// imported address is created using either a compressed or uncompressed
// serialized public key, depending on the CompressPubKey bool of the WIF.
//
// All imported addresses will be part of the account defined by the
// ImportedAddrAccount constant.
//
// NOTE: When the address manager is watching-only, the private key itself will
// not be stored or available since it is private data.  Instead, only the
// public key will be stored.  This means it is paramount the private key is
// kept elsewhere as the watching-only address manager will NOT ever have access
// to it.
//
// This function will return an error if the address manager is locked and not
// watching-only, or not for the same network as the key trying to be imported.
// It will also return an error if the address already exists.  Any other
// errors returned are generally unexpected.
func (s *ScopedKeyManager) ImportPrivateKey(ns walletdb.ReadWriteBucket,
	wif *btcutil.WIF, bs *BlockStamp) (ManagedPubKeyAddress, error) {

	// Ensure the address is intended for network the address manager is
	// associated with.
	if !wif.IsForNet(s.rootManager.chainParams) {
		str := fmt.Sprintf("private key is not for the same network the "+
			"address manager is configured for (%s)",
			s.rootManager.chainParams.Name)
		return nil, managerError(ErrWrongNet, str, nil)
	}

	// Snapshot start block height before taking s.mtx to preserve the
	// m.mtx -> s.mtx lock hierarchy.
	startHeight := s.currentStartBlockHeight()

	// Track whether defer still owns s.mtx so we can release s.mtx early
	// before updating the root manager's start block.
	s.mtx.Lock()

	unlockNeeded := true
	defer func() {
		if unlockNeeded {
			s.mtx.Unlock()
		}
	}()

	// The manager must be unlocked to encrypt the imported private key.
	if s.rootManager.IsLocked() && !s.rootManager.WatchOnly() {
		return nil, managerError(ErrLocked, errLocked, nil)
	}

	// Encrypt the private key when not a watching-only address manager.
	var encryptedPrivKey []byte
	if !s.rootManager.WatchOnly() {
		privKeyBytes := wif.PrivKey.Serialize()

		var err error

		encryptedPrivKey, err = s.rootManager.cryptoKeyPriv.Encrypt(
			privKeyBytes,
		)
		zero.Bytes(privKeyBytes)
		if err != nil {
			str := fmt.Sprintf("failed to encrypt private key "+
				"for %x",
				wif.PrivKey.PubKey().SerializeCompressed())
			return nil, managerError(ErrCrypto, str, err)
		}
	}

	updateStartBlock, err := s.importPublicKey(
		ns, wif.SerializePubKey(), encryptedPrivKey,
		s.addrSchema.ExternalAddrType, bs, startHeight,
	)
	if err != nil {
		return nil, err
	}

	// Create a new managed address based on the imported address.
	var managedAddr ManagedPubKeyAddress
	if !s.rootManager.WatchOnly() {
		managedAddr, err = s.toImportedPrivateManagedAddress(wif)
	} else {
		pubKey := wif.PrivKey.PubKey()
		managedAddr, err = s.toImportedPublicManagedAddress(
			pubKey, wif.CompressPubKey,
		)
	}

	if err != nil {
		return nil, err
	}

	// Release s.mtx before updating the root manager's start block so no
	// caller holds s.mtx while acquiring m.mtx.
	if updateStartBlock {
		s.mtx.Unlock()

		unlockNeeded = false

		s.maybeUpdateStartBlock(bs)
	}

	return managedAddr, nil
}

// ImportPublicKey imports a public key into the address manager.
//
// All imported addresses will be part of the account defined by the
// ImportedAddrAccount constant.
func (s *ScopedKeyManager) ImportPublicKey(ns walletdb.ReadWriteBucket,
	pubKey *btcec.PublicKey, bs *BlockStamp) (ManagedAddress, error) {

	// Snapshot start block height before taking s.mtx to preserve the
	// m.mtx -> s.mtx lock hierarchy.
	startHeight := s.currentStartBlockHeight()

	// Track whether defer still owns s.mtx so we can release s.mtx early
	// before updating the root manager's start block.
	s.mtx.Lock()

	unlockNeeded := true
	defer func() {
		if unlockNeeded {
			s.mtx.Unlock()
		}
	}()

	serializedPubKey := pubKey.SerializeCompressed()

	updateStartBlock, err := s.importPublicKey(
		ns, serializedPubKey, nil, s.addrSchema.ExternalAddrType, bs,
		startHeight,
	)
	if err != nil {
		return nil, err
	}

	managedAddr, err := s.toImportedPublicManagedAddress(pubKey, true)
	if err != nil {
		return nil, err
	}

	// Release s.mtx before updating the root manager's start block so no
	// caller holds s.mtx while acquiring m.mtx.
	if updateStartBlock {
		s.mtx.Unlock()

		unlockNeeded = false

		s.maybeUpdateStartBlock(bs)
	}

	return managedAddr, nil
}

// importPublicKey imports a public key into the address manager and updates the
// wallet's persisted start block if necessary, returning whether the in-memory
// root manager start block also needs updating after releasing s.mtx. An error
// is returned if the public key already exists.
func (s *ScopedKeyManager) importPublicKey(ns walletdb.ReadWriteBucket,
	serializedPubKey, encryptedPrivKey []byte, addrType AddressType,
	bs *BlockStamp, startBlockHeight int32) (bool, error) {

	address, err := addrType.AddrFromPubKeyBytes(
		serializedPubKey, s.rootManager.chainParams,
	)
	if err != nil {
		return false, fmt.Errorf("compute imported address id: %w", err)
	}

	scriptAddress := address.ScriptAddress()

	// Prevent duplicates.
	alreadyExists := s.existsAddress(ns, scriptAddress)
	if alreadyExists {
		str := fmt.Sprintf("address for public key %x already exists",
			serializedPubKey)

		return false, managerError(ErrDuplicateAddress, str, nil)
	}

	// Encrypt public key.
	encryptedPubKey, err := s.rootManager.cryptoKeyPub.Encrypt(
		serializedPubKey,
	)
	if err != nil {
		str := fmt.Sprintf("failed to encrypt public key for %x",
			serializedPubKey)

		return false, managerError(ErrCrypto, str, err)
	}

	// The start block needs to be updated when the newly imported address
	// is before the snapshot taken outside s.mtx.
	updateStartBlock := bs != nil && bs.Height < startBlockHeight

	// Save the new imported address to the db and update start block (if
	// needed) in a single transaction.
	err = putImportedAddress(
		ns, &s.scope, scriptAddress, ImportedAddrAccount, ssNone,
		encryptedPubKey, encryptedPrivKey,
	)
	if err != nil {
		return false, err
	}

	if updateStartBlock {
		err := putStartBlock(ns, bs)
		if err != nil {
			return false, err
		}
	}

	return updateStartBlock, nil
}

// DeriveAddr derives a single address and its corresponding pkScript for the
// given account, branch, and index. This method relies on the in-memory
// account state and extended public keys, avoiding database access.
func (s *ScopedKeyManager) DeriveAddr(account uint32, branch uint32,
	index uint32) (address.Address, []byte, error) {

	s.mtx.RLock()
	defer s.mtx.RUnlock()

	acctInfo, ok := s.acctInfo[account]
	if !ok {
		return nil, nil, managerError(ErrAccountNotCached,
			"account not cached", nil)
	}

	return s.deriveAddr(acctInfo, account, branch, index)
}

// DeriveAddrs derives a range of addresses and their corresponding pkScripts
// for the given account and branch. It generates `count` addresses starting
// from `startIndex`. This method relies on the in-memory account state and
// extended public keys, avoiding database access.
//
// It returns:
// - A slice of derived addresses.
// - A slice of corresponding pkScripts.
// - An error if the account is not cached or derivation fails.
func (s *ScopedKeyManager) DeriveAddrs(account uint32, branch uint32,
	startIndex uint32, count uint32) ([]address.Address, [][]byte, error) {

	// Make sure the index is sane.
	if startIndex+count < startIndex {
		str := fmt.Sprintf("child index overflow: %d + %d",
			startIndex, count)

		return nil, nil, managerError(ErrTooManyAddresses, str, nil)
	}

	s.mtx.RLock()
	defer s.mtx.RUnlock()

	// Ensure the account information is cached. If not, we cannot proceed
	// without a DB transaction, so we return an error. The caller is
	// expected to ensure the account is loaded (e.g. via AccountProperties)
	// before calling this method.
	acctInfo, ok := s.acctInfo[account]
	if !ok {
		return nil, nil, managerError(ErrAccountNotCached,
			"account not cached", nil)
	}

	addrs := make([]address.Address, 0, count)
	scripts := make([][]byte, 0, count)

	// Iterate through the requested range of child indexes (startIndex to
	// startIndex+count). For each index, we derive the corresponding
	// extended key and convert it into a payment address and script.
	//
	// TODO(yy): Optimize by deriving the branch key once outside the loop
	// instead of re-deriving it for every index via s.deriveKey.
	endIndex := startIndex + count
	for index := startIndex; index < endIndex; index++ {
		addr, script, err := s.deriveAddr(
			acctInfo, account, branch, index,
		)
		if err != nil {
			return nil, nil, err
		}

		addrs = append(addrs, addr)
		scripts = append(scripts, script)
	}

	return addrs, scripts, nil
}

// toImportedPrivateManagedAddress converts an imported private key to an
// imported managed address.
func (s *ScopedKeyManager) toImportedPrivateManagedAddress(
	wif *btcutil.WIF) (*managedAddress, error) {

	// Create a new managed address based on the imported address.
	//
	// TODO: Handle imported key being part of internal branch.
	managedAddr, err := newManagedAddress(
		s, ImportedDerivationPath, wif.PrivKey, wif.CompressPubKey,
		s.addrSchema.ExternalAddrType, nil,
	)
	if err != nil {
		return nil, err
	}
	managedAddr.imported = true

	// Add the new managed address to the cache of recent addresses and
	// return it.
	_, _ = s.addrs.Put(
		addrKey(managedAddr.Address().ScriptAddress()),
		&cachedAddr{addr: managedAddr},
	)
	return managedAddr, nil
}

// toPublicManagedAddress converts an imported public key to an imported managed
// address.
func (s *ScopedKeyManager) toImportedPublicManagedAddress(
	pubKey *btcec.PublicKey, compressed bool) (*managedAddress, error) {

	// Create a new managed address based on the imported address.
	//
	// TODO: Handle imported key being part of internal branch.
	managedAddr, err := newManagedAddressWithoutPrivKey(
		s, ImportedDerivationPath, pubKey, compressed,
		s.addrSchema.ExternalAddrType,
	)
	if err != nil {
		return nil, err
	}
	managedAddr.imported = true

	// Add the new managed address to the cache of recent addresses and
	// return it.
	_, _ = s.addrs.Put(
		addrKey(managedAddr.Address().ScriptAddress()),
		&cachedAddr{addr: managedAddr},
	)
	return managedAddr, nil
}

// ImportScript imports a user-provided script into the address manager.  The
// imported script will act as a pay-to-script-hash address.
//
// All imported script addresses will be part of the account defined by the
// ImportedAddrAccount constant.
//
// When the address manager is watching-only, the script itself will not be
// stored or available since it is considered private data.
//
// This function will return an error if the address manager is locked and not
// watching-only, or the address already exists.  Any other errors returned are
// generally unexpected.
func (s *ScopedKeyManager) ImportScript(ns walletdb.ReadWriteBucket,
	script []byte, bs *BlockStamp) (ManagedScriptAddress, error) {

	return s.importScriptAddress(
		ns, ScriptHashIdentity(script), script, bs, Script, 0, true,
	)
}

// ImportWitnessScript imports a user-provided script into the address manager.
// The imported script will act as a pay-to-witness-script-hash address.
//
// All imported script addresses will be part of the account defined by the
// ImportedAddrAccount constant.
//
// When the address manager is watching-only, the script itself will not be
// stored or available since it is considered private data.
//
// This function will return an error if the address manager is locked and not
// watching-only, or the address already exists.  Any other errors returned are
// generally unexpected.
func (s *ScopedKeyManager) ImportWitnessScript(ns walletdb.ReadWriteBucket,
	script []byte, bs *BlockStamp, witnessVersion byte,
	isSecretScript bool) (ManagedScriptAddress, error) {

	return s.importScriptAddress(
		ns, WitnessScriptHashIdentity(script), script, bs,
		WitnessScript, witnessVersion, isSecretScript,
	)
}

// ImportTaprootScript imports a user-provided taproot script into the address
// manager. The imported script will act as a pay-to-taproot address.
func (s *ScopedKeyManager) ImportTaprootScript(ns walletdb.ReadWriteBucket,
	tapscript *Tapscript, bs *BlockStamp, witnessVersion byte,
	isSecretScript bool) (ManagedTaprootScriptAddress, error) {

	// Make sure we have everything we need to calculate the script root and
	// tweak the taproot key.
	taprootKey, err := tapscript.TaprootKey()
	if err != nil {
		return nil, fmt.Errorf("error calculating script root: %w", err)
	}

	script, err := tlvEncodeTaprootScript(tapscript)
	if err != nil {
		return nil, fmt.Errorf("error encoding taproot script: %w", err)
	}

	managedAddr, err := s.importScriptAddress(
		ns, TaprootIdentity(taprootKey), script, bs,
		TaprootScript, witnessVersion, isSecretScript,
	)
	if err != nil {
		return nil, err
	}

	// We know this is a taproot address at this point.
	return managedAddr.(ManagedTaprootScriptAddress), nil
}

// importScriptAddress imports a new pay-to-script or pay-to-witness-script
// address.
func (s *ScopedKeyManager) importScriptAddress(ns walletdb.ReadWriteBucket,
	identity Identity, script []byte, bs *BlockStamp, addrType AddressType,
	witnessVersion byte, isSecretScript bool) (ManagedScriptAddress,
	error) {

	// Snapshot start block height before taking s.mtx to preserve the
	// m.mtx -> s.mtx lock hierarchy.
	startHeight := s.currentStartBlockHeight()

	s.mtx.Lock()
	unlockNeeded := true
	defer func() {
		if unlockNeeded {
			s.mtx.Unlock()
		}
	}()

	// The manager must be unlocked to encrypt the imported script.
	if isSecretScript && s.rootManager.IsLocked() {
		return nil, managerError(ErrLocked, errLocked, nil)
	}

	// A secret script can only be used with a non-watch only manager. If
	// a wallet is watch-only then the script must be encrypted with the
	// public encryption key.
	if isSecretScript && s.rootManager.WatchOnly() {
		return nil, managerError(ErrWatchingOnly, errWatchingOnly, nil)
	}

	// Prevent duplicates.
	scriptIdent := identity()
	alreadyExists := s.existsAddress(ns, scriptIdent)
	if alreadyExists {
		str := fmt.Sprintf("address for script hash/key %x already "+
			"exists", scriptIdent)
		return nil, managerError(ErrDuplicateAddress, str, nil)
	}

	// Encrypt the script hash/key using the crypto public key, so it is
	// accessible when the address manager is locked or watching-only.
	encryptedHash, err := s.rootManager.cryptoKeyPub.Encrypt(scriptIdent)
	if err != nil {
		str := fmt.Sprintf("failed to encrypt script hash/key %x",
			scriptIdent)
		return nil, managerError(ErrCrypto, str, err)
	}

	// If a key isn't considered to be "secret", we encrypt it with the
	// public key, so we can create script addresses that also work in
	// watch-only mode.
	cryptoKey := s.rootManager.cryptoKeyScript
	if !isSecretScript {
		cryptoKey = s.rootManager.cryptoKeyPub
	}

	// Encrypt the script for storage in database using the selected crypto
	// key.
	encryptedScript, err := cryptoKey.Encrypt(script)
	if err != nil {
		str := fmt.Sprintf("failed to encrypt script for %x",
			scriptIdent)
		return nil, managerError(ErrCrypto, str, err)
	}

	// The start block needs to be updated when the newly imported address
	// is before the snapshot taken outside s.mtx.
	updateStartBlock := bs != nil && bs.Height < startHeight

	// Save the new imported address to the db and update start block (if
	// needed) in a single transaction.
	switch addrType {
	case WitnessScript, TaprootScript:
		err = putWitnessScriptAddress(
			ns, &s.scope, scriptIdent, ImportedAddrAccount, ssNone,
			witnessVersion, isSecretScript, encryptedHash,
			encryptedScript,
		)

	default:
		err = putScriptAddress(
			ns, &s.scope, scriptIdent, ImportedAddrAccount, ssNone,
			encryptedHash, encryptedScript,
		)
	}
	if err != nil {
		return nil, maybeConvertDbError(err)
	}

	// Create a new managed address based on the imported script.  Also,
	// when not a watching-only address manager, make a copy of the script
	// since it will be cleared on lock and the script the caller passed
	// should not be cleared out from under the caller.
	var managedAddr ManagedScriptAddress
	switch addrType {
	case WitnessScript, TaprootScript:
		managedAddr, err = newWitnessScriptAddress(
			s, ImportedAddrAccount, scriptIdent, encryptedScript,
			witnessVersion, isSecretScript,
		)

	default:
		managedAddr, err = newScriptAddress(
			s, ImportedAddrAccount, scriptIdent, encryptedScript,
		)
	}
	if err != nil {
		return nil, err
	}

	if updateStartBlock {
		err := putStartBlock(ns, bs)
		if err != nil {
			return nil, maybeConvertDbError(err)
		}
	}

	// Even if the script is secret, we are currently unlocked, so we keep a
	// clear text copy of the script around to avoid decrypting it on each
	// access.
	if cts, ok := managedAddr.(clearTextScriptSetter); ok {
		cts.setClearTextScript(script)
	}

	// Add the new managed address to the cache of recent addresses and
	// return it.
	_, _ = s.addrs.Put(
		addrKey(managedAddr.Address().ScriptAddress()),
		&cachedAddr{addr: managedAddr},
	)

	if updateStartBlock {
		// Now that the database has been updated, update the start block
		// in memory too if needed after releasing s.mtx.
		s.mtx.Unlock()

		unlockNeeded = false

		s.maybeUpdateStartBlock(bs)
	}

	return managedAddr, nil
}

// lookupAccount loads account number stored in the manager for the given
// account name
//
// This function MUST be called with the manager lock held for reads.
func (s *ScopedKeyManager) lookupAccount(ns walletdb.ReadBucket, name string) (uint32, error) {
	return fetchAccountByName(ns, &s.scope, name)
}

// LookupAccount loads account number stored in the manager for the given
// account name
func (s *ScopedKeyManager) LookupAccount(ns walletdb.ReadBucket, name string) (uint32, error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()

	return s.lookupAccount(ns, name)
}

// fetchUsed returns true if the provided address id was flagged used.
func (s *ScopedKeyManager) fetchUsed(ns walletdb.ReadBucket,
	addressID []byte) bool {

	return fetchAddressUsed(ns, &s.scope, addressID)
}

// MarkUsed updates the used flag for the provided address.
func (s *ScopedKeyManager) MarkUsed(ns walletdb.ReadWriteBucket,
	address address.Address) error {

	addressID := address.ScriptAddress()
	err := markAddressUsed(ns, &s.scope, addressID)
	if err != nil {
		return maybeConvertDbError(err)
	}

	// Clear caches which might have stale entries for used addresses
	s.mtx.Lock()
	s.addrs.Delete(addrKey(addressID))
	s.mtx.Unlock()
	return nil
}

// ChainParams returns the chain parameters for this address manager.
func (s *ScopedKeyManager) ChainParams() *chaincfg.Params {
	// NOTE: No need for mutex here since the net field does not change
	// after the manager instance is created.

	return s.rootManager.chainParams
}

// AccountName returns the account name for the given account number stored in
// the manager.
func (s *ScopedKeyManager) AccountName(ns walletdb.ReadBucket, account uint32) (string, error) {
	return fetchAccountName(ns, &s.scope, account)
}

// ForEachAccount calls the given function with each account stored in the
// manager, breaking early on error.
func (s *ScopedKeyManager) ForEachAccount(ns walletdb.ReadBucket,
	fn func(account uint32) error) error {

	return forEachAccount(ns, &s.scope, fn)
}

// LastAccount returns the last account stored in the manager.
// If no accounts, returns twos-complement representation of -1
func (s *ScopedKeyManager) LastAccount(ns walletdb.ReadBucket) (uint32, error) {
	return fetchLastAccount(ns, &s.scope)
}

// ForEachAccountAddress calls the given function with each address of the
// given account stored in the manager, breaking early on error.
func (s *ScopedKeyManager) ForEachAccountAddress(ns walletdb.ReadBucket,
	account uint32, fn func(maddr ManagedAddress) error) error {

	addrFn := func(rowInterface interface{}) error {
		// Protect the cache and derivations during conversion. The
		// callback can acquire other scope locks.
		s.mtx.Lock()
		managedAddr, err := s.rowInterfaceToManaged(ns, rowInterface)
		s.mtx.Unlock()
		if err != nil {
			return err
		}
		return fn(managedAddr)
	}
	err := forEachAccountAddress(ns, &s.scope, account, addrFn)
	if err != nil {
		return maybeConvertDbError(err)
	}

	return nil
}

// ForEachActiveAccountAddress calls the given function with each active
// address of the given account stored in the manager, breaking early on error.
//
// TODO(tuxcanfly): actually return only active addresses
func (s *ScopedKeyManager) ForEachActiveAccountAddress(ns walletdb.ReadBucket, account uint32,
	fn func(maddr ManagedAddress) error) error {

	return s.ForEachAccountAddress(ns, account, fn)
}

// ForEachActiveAddress calls the given function with each active address
// stored in the manager, breaking early on error.
//
// Chained addresses are loaded from the account public key. Callers only
// receive address.Address, so this path does not derive or validate a
// private key per address. The write lock stays: loadAccountInfo mutates
// the account cache, so a read lock is not sufficient.
func (s *ScopedKeyManager) ForEachActiveAddress(ns walletdb.ReadBucket,
	fn func(addr address.Address) error) error {

	addrFn := func(rowInterface interface{}) error {
		// Protect the cache and derivations during conversion. The
		// callback can acquire other scope locks.
		s.mtx.Lock()
		managedAddr, err := s.publicOnlyRowToManaged(ns, rowInterface)
		s.mtx.Unlock()
		if err != nil {
			return err
		}
		return fn(managedAddr.Address())
	}

	err := forEachActiveAddress(ns, &s.scope, addrFn)
	if err != nil {
		return maybeConvertDbError(err)
	}

	return nil
}

// ForEachInternalActiveAddress invokes the given closure on each _internal_
// active address belonging to the scoped key manager, breaking early on
// error. Chained rows use the same public-only conversion as
// ForEachActiveAddress.
func (s *ScopedKeyManager) ForEachInternalActiveAddress(ns walletdb.ReadBucket,
	fn func(addr address.Address) error) error {

	addrFn := func(rowInterface interface{}) error {
		// Protect the cache and derivations during conversion. The
		// callback can acquire other scope locks.
		s.mtx.Lock()
		managedAddr, err := s.publicOnlyRowToManaged(ns, rowInterface)
		s.mtx.Unlock()
		if err != nil {
			return err
		}

		// Skip any non-internal branch addresses.
		if !managedAddr.Internal() {
			return nil
		}

		return fn(managedAddr.Address())
	}

	if err := forEachActiveAddress(ns, &s.scope, addrFn); err != nil {
		return maybeConvertDbError(err)
	}

	return nil
}

// IsWatchOnlyAccount determines if the given account belonging to this scoped
// manager is set up as watch-only.
func (s *ScopedKeyManager) IsWatchOnlyAccount(ns walletdb.ReadBucket,
	account uint32) (bool, error) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	acctInfo, err := s.loadAccountInfo(ns, account)
	if err != nil {
		return false, err
	}

	return acctInfo.acctKeyPriv == nil, nil
}

// isAccountCachedImported reports whether account is already in the live
// cache and whether that cached entry is watch-only.
func (s *ScopedKeyManager) isAccountCachedImported(
	account uint32) (bool, bool) {

	s.mtx.RLock()
	defer s.mtx.RUnlock()

	acctInfo, ok := s.acctInfo[account]
	if !ok {
		return false, false
	}

	return acctInfo.acctType == accountWatchOnly, true
}

// IsImportedAccount reports whether the persisted account row is a
// watch-only (imported) row, independent of wallet lock state. Unlike
// IsWatchOnlyAccount, the result is derived from the on-disk account
// type, so derived accounts in a locked wallet are not misclassified.
func (s *ScopedKeyManager) IsImportedAccount(ns walletdb.ReadBucket,
	account uint32) (bool, error) {

	if account == ImportedAddrAccount {
		return true, nil
	}

	if isImported, cached := s.isAccountCachedImported(account); cached {
		return isImported, nil
	}

	rowInterface, err := fetchAccountInfo(ns, &s.scope, account)
	if err != nil {
		return false, maybeConvertDbError(err)
	}

	_, isImported := rowInterface.(*dbWatchOnlyAccountRow)

	return isImported, nil
}

// ScopeHDVersion returns the canonical SLIP-0132 HD extended public key
// version for a derived non-watch-only account in scope on the network
// described by params.
func ScopeHDVersion(scope KeyScope,
	params *chaincfg.Params) (HDVersion, error) {

	if params == nil {
		return 0, errors.New("chain params are required")
	}

	var bip44, bip49, bip84 HDVersion
	switch params.Net {
	case wire.MainNet:
		bip44 = HDVersionMainNetBIP0044
		bip49 = HDVersionMainNetBIP0049
		bip84 = HDVersionMainNetBIP0084

	case wire.TestNet, wire.TestNet3, wire.TestNet4, wire.SigNet,
		netparams.SigNetWire(params):

		bip44 = HDVersionTestNetBIP0044
		bip49 = HDVersionTestNetBIP0049
		bip84 = HDVersionTestNetBIP0084

	case wire.SimNet:
		// Simnet reuses the mainnet SLIP-0132 versions for BIP-0049
		// and BIP-0084 because simnet has no dedicated versions for
		// them.
		bip44 = HDVersionSimNetBIP0044
		bip49 = HDVersionMainNetBIP0049
		bip84 = HDVersionMainNetBIP0084

	default:
		return 0, fmt.Errorf("unsupported net %v", params.Net)
	}

	switch scope {
	case KeyScopeBIP0044, KeyScopeBIP0086:
		return bip44, nil

	case KeyScopeBIP0049Plus:
		return bip49, nil

	case KeyScopeBIP0084:
		return bip84, nil

	default:
		return 0, fmt.Errorf("unsupported scope %v", scope)
	}
}

// cloneKeyWithVersion clones an extended key to use the version corresponding
// to the manager's key scope. This should only be used for non-watch-only
// accounts as they are stored within the database using the legacy BIP-0044
// version by default.
func (s *ScopedKeyManager) cloneKeyWithVersion(key *hdkeychain.ExtendedKey) (
	*hdkeychain.ExtendedKey, error) {

	version, err := ScopeHDVersion(s.scope, s.rootManager.ChainParams())
	if err != nil {
		return nil, err
	}

	var versionBytes [4]byte
	binary.BigEndian.PutUint32(versionBytes[:], uint32(version))

	return key.CloneWithVersion(versionBytes[:])
}

// InvalidateAccountCache invalidates the cache for the given account, forcing a
// database read to retrieve the account information.
func (s *ScopedKeyManager) InvalidateAccountCache(account uint32) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	delete(s.acctInfo, account)
}

// EvictDerivedAddresses removes the in-memory traces of the addresses derived
// for the given account branch over the half-open index range [fromIndex,
// toIndex) from the live manager. It drops those addresses from the
// recent-address cache, discards any matching pending deriveOnUnlock entries,
// and invalidates the cached account info so the bumped next-index and
// last-address fields are reloaded from the committed state.
//
// extendAddresses mutates this in-memory state synchronously, before the
// surrounding walletdb transaction commits, so a horizon extension that is
// later rolled back would otherwise leave scan-derived addresses observable
// through Address, queued for derivation on the next unlock, and reflected in
// the account's next-index and last-address fields even though they were never
// persisted. This lets the caller undo exactly those in-memory mutations for a
// rolled-back batch without disturbing the persisted state.
func (s *ScopedKeyManager) EvictDerivedAddresses(account, branch, fromIndex,
	toIndex uint32) {

	s.mtx.Lock()
	defer s.mtx.Unlock()

	s.evictDerivedAddressCache(account, branch, fromIndex, toIndex)
	s.evictDeriveOnUnlock(account, branch, fromIndex, toIndex)

	// extendAddresses also advanced this account's cached next-index and
	// last-address fields. Those were not persisted by the rolled-back
	// transaction, so drop the cached account entry as well; loadAccountInfo
	// reloads the committed state from the database on the next read instead
	// of exposing the uncommitted horizon through AccountProperties or the
	// last-address getters. The lock is already held, so the delete is inlined
	// rather than routed through InvalidateAccountCache.
	delete(s.acctInfo, account)
}

// NewAddress returns a new address for the given account. The `change`
// parameter dictates whether a change address (internal) or a receiving
// address (external) should be generated. The caller is responsible for
// providing a database transaction. The method first looks up the account
// number from the provided account name. It then uses the appropriate
// method (`NextInternalAddresses` or `NextExternalAddresses`) to derive the
// next chained address for that account.
func (s *ScopedKeyManager) NewAddress(addrmgrNs walletdb.ReadWriteBucket,
	account string, change bool) (address.Address, error) {

	accountNum, err := s.LookupAccount(addrmgrNs, account)
	if err != nil {
		return nil, err
	}

	// TODO(yy): get rid of the list, we should always return one address
	// here.
	var addrs []ManagedAddress

	if change {
		// Get next chained change address from wallet for account.
		addrs, err = s.NextInternalAddresses(addrmgrNs, accountNum, 1)
		if err != nil {
			return nil, err
		}
	} else {
		// Get next address from wallet.
		addrs, err = s.NextExternalAddresses(addrmgrNs, accountNum, 1)
		if err != nil {
			return nil, err
		}
	}

	if len(addrs) == 0 {
		return nil, managerError(
			ErrAddressNotFound, "no addresses were generated", nil,
		)
	}

	addr := addrs[0].Address()

	return addr, nil
}

// evictDerivedAddressCache removes rolled-back derived addresses from the
// recent-address cache by scanning the bounded in-memory cache entries.
func (s *ScopedKeyManager) evictDerivedAddressCache(account, branch, fromIndex,
	toIndex uint32) {

	var keys []addrKey
	s.addrs.Range(func(key addrKey, cachedAddr *cachedAddr) bool {
		if cachedAddr == nil {
			return true
		}

		match := derivedAddressMatches(
			cachedAddr.addr, account, branch, fromIndex, toIndex,
		)
		if match {
			keys = append(keys, key)
		}

		return true
	})

	for _, key := range keys {
		s.addrs.Delete(key)
	}
}

// evictDeriveOnUnlock removes rolled-back pending private-key derivations for
// one account branch and index range.
func (s *ScopedKeyManager) evictDeriveOnUnlock(account, branch, fromIndex,
	toIndex uint32) {

	// Drop the pending unlock-derivation entries the rolled-back extension
	// queued for this account, branch, and range, filtering in place so entries
	// from other accounts, branches, or unrelated extensions survive.
	filtered := s.deriveOnUnlock[:0]
	for _, info := range s.deriveOnUnlock {
		if pendingDeriveMatches(info, account, branch, fromIndex, toIndex) {
			continue
		}

		filtered = append(filtered, info)
	}

	// Clear the tail the in-place filter left behind so the dropped entries'
	// managed addresses can be garbage collected.
	for i := len(filtered); i < len(s.deriveOnUnlock); i++ {
		s.deriveOnUnlock[i] = nil
	}

	s.deriveOnUnlock = filtered
}

// pendingDeriveMatches reports whether one unlock-time derivation request is in
// the rolled-back account branch and index range.
func pendingDeriveMatches(info *unlockDeriveInfo, account, branch, fromIndex,
	toIndex uint32) bool {

	if info == nil || info.managedAddr == nil {
		return false
	}

	return info.managedAddr.InternalAccount() == account &&
		info.branch == branch &&
		info.index >= fromIndex && info.index < toIndex
}

// derivedAddressMatches reports whether one cached address belongs to the
// rolled-back account branch and index range.
func derivedAddressMatches(addr ManagedAddress, account, branch, fromIndex,
	toIndex uint32) bool {

	addrWithPath, ok := addr.(ManagedPubKeyAddress)
	if !ok {
		return false
	}

	_, path, ok := addrWithPath.DerivationInfo()
	if !ok {
		return false
	}

	return path.InternalAccount == account && path.Branch == branch &&
		path.Index >= fromIndex && path.Index < toIndex
}

// getNextIndex fetches the current next address index for the specified branch
// (internal/external) of an account directly from the database. This bypasses
// the in-memory cache to ensure the most up-to-date state is used, avoiding
// potential race conditions.
func (s *ScopedKeyManager) getNextIndex(ns walletdb.ReadBucket,
	account uint32, internal bool) (uint32, error) {

	rowInterface, err := fetchAccountInfo(ns, &s.scope, account)
	if err != nil {
		return 0, maybeConvertDbError(err)
	}

	var nextInternal, nextExternal uint32
	switch row := rowInterface.(type) {
	case *dbDefaultAccountRow:
		nextInternal = row.nextInternalIndex
		nextExternal = row.nextExternalIndex

	case *dbWatchOnlyAccountRow:
		nextInternal = row.nextInternalIndex
		nextExternal = row.nextExternalIndex

	default:
		str := fmt.Sprintf("unsupported account type %T", row)
		return 0, managerError(ErrDatabase, str, nil)
	}

	if internal {
		return nextInternal, nil
	}

	return nextExternal, nil
}

// deriveAddr performs the actual derivation logic for a single address using
// the provided account info. It assumes the manager lock is held.
func (s *ScopedKeyManager) deriveAddr(acctInfo *accountInfo, account, branch,
	index uint32) (address.Address, []byte, error) {

	// Determine the address type (schema) for this account and branch.
	// This tells us whether to generate P2PKH (BIP44), P2WPKH (BIP84),
	// Nested P2WPKH (BIP49), or Taproot (BIP86) addresses.
	// Internal branch usually implies change addresses.
	internal := branch == InternalBranch
	addrType := s.accountAddrType(acctInfo, internal)

	// Derive the extended key for this index.
	// We pass 'false' for the private flag because we only need the
	// public key to derive the address. This allows operation even
	// if the wallet is locked (encrypted private keys unavailable).
	key, err := s.deriveKey(acctInfo, branch, index, false)
	if err != nil {
		return nil, nil, err
	}

	pubKey, err := key.ECPubKey()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse public key: %w",
			err)
	}

	// Construct the derivation path metadata. This is required by
	// newManagedAddressWithoutPrivKey to properly tag the address.
	derivationPath := DerivationPath{
		InternalAccount:      account,
		Account:              acctInfo.acctKeyPub.ChildIndex(),
		Branch:               branch,
		Index:                index,
		MasterKeyFingerprint: acctInfo.masterKeyFingerprint,
	}

	// Create a temporary managed address. We use this helper because
	// it encapsulates the complex logic for converting a public key
	// into the correct address format (e.g. P2SH wrapping for nested
	// SegWit) based on the addrType.
	ma, err := newManagedAddressWithoutPrivKey(
		s, derivationPath, pubKey, true, addrType,
	)
	if err != nil {
		return nil, nil, err
	}

	addr := ma.Address()

	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create script: %w", err)
	}

	return addr, script, nil
}
