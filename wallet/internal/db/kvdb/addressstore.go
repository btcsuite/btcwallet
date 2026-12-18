package kvdb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"sort"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/walletdb"
)

// A compile-time assertion to ensure Store implements the address store.
var _ db.AddressStore = (*Store)(nil)

var (
	// errUnexpectedAddressCount is returned when legacy address derivation
	// returns a number of addresses different from the requested count.
	errUnexpectedAddressCount = errors.New("unexpected derived address count")

	// errImportedAddressMismatch is returned when a legacy imported address
	// does not match the store request's type or script.
	errImportedAddressMismatch = errors.New("imported address mismatch")

	// errMissingAddrmgrNamespace is returned when the waddrmgr namespace
	// bucket is absent from the database.
	errMissingAddrmgrNamespace = errors.New(
		"kvdb: missing waddrmgr namespace",
	)
)

// NewDerivedAddresses creates count derived addresses atomically through the
// legacy address-manager path, selecting an account by number when supplied or
// by name. Consistent with NewDerivedAddress, kvdb preserves legacy waddrmgr
// derivation semantics and trusts the caller invariant that count is >= 1.
func (s *Store) NewDerivedAddresses(ctx context.Context,
	params db.NewDerivedAddressParams, count uint32) ([]db.AddressInfo,
	error) {

	// Check cancellation before opening a walletdb write transaction,
	// because walletdb.Update does not accept a context.
	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	// Reject selectors that provide neither an account name nor a number
	// before accessing storage or key managers.
	if params.AccountName == "" && params.AccountNumber == nil {
		return nil, db.ErrMissingAccountName
	}

	addrMgr := s.addrStore

	// Fetch the legacy scoped manager for the requested BIP key scope
	// before starting the write transaction.
	manager, err := addrMgr.FetchScopedKeyManager(
		waddrmgr.KeyScope(params.Scope),
	)
	if err != nil {
		return nil, fmt.Errorf("NewDerivedAddresses: fetch scoped manager: "+
			"%w", err)
	}

	var infos []db.AddressInfo

	// Run account resolution, batch key derivation, and store metadata
	// conversion inside one atomic walletdb write transaction.
	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		infos, err = s.derivedAddressInfos(
			ns, manager, addrMgr.WatchOnly(), params, count,
		)

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("NewDerivedAddresses: %w", err)
	}

	return infos, nil
}

// NewDerivedAddress creates one derived address through the legacy address-
// manager path, selecting an account by number when supplied or by name.
func (s *Store) NewDerivedAddress(ctx context.Context,
	params db.NewDerivedAddressParams) (*db.AddressInfo, error) {

	// Delegate to the batch allocator with count 1 so single and bulk
	// allocation share one transaction and account-validation path.
	addresses, err := s.NewDerivedAddresses(ctx, params, 1)
	if err != nil {
		return nil, err
	}

	return &addresses[0], nil
}

// derivedAddressInfos creates count derived address infos using the legacy
// scoped manager. Only list results need synthetic IDs for pagination.
func (s *Store) derivedAddressInfos(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore,
	walletIsWatchOnly bool,
	params db.NewDerivedAddressParams, count uint32) ([]db.AddressInfo,
	error) {

	// Numeric selectors keep account identity independent of names; ordinary
	// receiving callers continue to use the legacy name lookup.
	var (
		account uint32
		err     error
	)
	if params.AccountNumber != nil {
		account, err = sanitizeAccountNumber(*params.AccountNumber)
	} else {
		account, err = manager.LookupAccount(ns, params.AccountName)
	}

	if err != nil {
		return nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	// Use the existing account reader's known-number contract before consuming
	// children, so an imported internal ID cannot imply an unknown path.
	accountInfo, err := loadAccountInfo(ns, manager, account, walletIsWatchOnly)
	if err != nil {
		return nil, err
	}

	if params.AccountNumber != nil && accountInfo.IsImported {
		return nil, db.ErrAccountNotFound
	}

	managedAddrs, err := nextAddresses(
		ns, manager, account, params.Change, count,
	)
	if err != nil {
		return nil, err
	}

	// Convert every derived managed address to Store AddressInfo metadata
	// inside the same write transaction before returning the batch.
	infos := make([]db.AddressInfo, 0, len(managedAddrs))
	for _, managedAddr := range managedAddrs {
		info, err := s.managedAddressInfo(
			ns, manager, walletIsWatchOnly, accountInfo.IsImported,
			managedAddr,
		)
		if err != nil {
			return nil, err
		}

		infos = append(infos, *info)
	}

	return infos, nil
}

// NewImportedAddress imports one address through the legacy address-manager
// path, reusing canonical metadata after a definite duplicate rejection.
func (s *Store) NewImportedAddress(ctx context.Context,
	params db.NewImportedAddressParams) (*db.AddressInfo, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	err = params.ValidateBasic()
	if err != nil {
		return nil, fmt.Errorf("validate params: %w", err)
	}

	if params.HasPrivateKey() {
		return nil, fmt.Errorf("NewImportedAddress: private key: %w",
			errNotImplemented)
	}

	addrMgr := s.addrStore

	legacyScope, err := legacyImportScope(params.AddressType)
	if err != nil {
		return nil, err
	}

	manager, err := addrMgr.FetchScopedKeyManager(legacyScope)
	if err != nil {
		return nil, fmt.Errorf("NewImportedAddress: fetch scoped manager: "+
			"%w", err)
	}

	var info *db.AddressInfo

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		// Capture the result for publication only after Update confirms
		// commit, propagating the import error without another branch.
		info, err = s.importAddressTx(ns, manager, addrMgr, params)

		return err
	})
	if err != nil {
		// The scoped manager rejects duplicates before writing. Reuse
		// the stored address so a repeated import can retry its watch
		// without replacing the original metadata or script material.
		var managerErr waddrmgr.ManagerError
		if errors.As(err, &managerErr) &&
			managerErr.ErrorCode == waddrmgr.ErrDuplicateAddress {

			return s.GetAddress(ctx, db.GetAddressQuery{
				WalletID:     params.WalletID,
				ScriptPubKey: params.ScriptPubKey,
			})
		}

		return nil, fmt.Errorf("NewImportedAddress: %w", err)
	}

	return info, nil
}

// importAddressTx performs the imported-address write within an existing
// write transaction and returns the resulting address info.
func (s *Store) importAddressTx(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore, addrMgr waddrmgr.AddrStore,
	params db.NewImportedAddressParams) (*db.AddressInfo, error) {

	managedAddr, err := s.importAddress(ns, manager, params)
	if err != nil {
		return nil, err
	}

	accountImported, err := accountIsImported(
		ns, manager, managedAddr.InternalAccount(),
	)
	if err != nil {
		return nil, err
	}

	info, err := s.managedAddressInfo(
		ns, manager, addrMgr.WatchOnly(), accountImported, managedAddr,
	)
	if err != nil {
		return nil, err
	}

	err = validateImportedAddress(params, info)
	if err != nil {
		return nil, err
	}

	return info, nil
}

// validateImportedAddress checks that the legacy import result matches the
// store request before the write transaction commits.
func validateImportedAddress(params db.NewImportedAddressParams,
	info *db.AddressInfo) error {

	if params.AddressType != info.AddrType {
		return fmt.Errorf("validate imported type: got %d want %d: %w",
			info.AddrType, params.AddressType, errImportedAddressMismatch)
	}

	if !bytes.Equal(params.ScriptPubKey, info.ScriptPubKey) {
		return fmt.Errorf("validate imported script pubkey: %w",
			errImportedAddressMismatch)
	}

	return nil
}

// GetAddress retrieves one address through the legacy address-manager path.
// When requested, it calculates balance in the same read transaction.
func (s *Store) GetAddress(ctx context.Context,
	query db.GetAddressQuery) (*db.AddressInfo, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	if len(query.ScriptPubKey) == 0 {
		return nil, db.ErrInvalidAddressQuery
	}

	addrMgr := s.addrStore

	addr := addressFromScript(
		query.ScriptPubKey, addrMgr.ChainParams(),
	)
	if addr == nil {
		return nil, db.ErrAddressNotFound
	}

	var info *db.AddressInfo

	err = walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		info, err = s.resolvedOwnedAddressInfo(ns, addrMgr, addr)
		if err != nil || !query.IncludeBalance {
			return err
		}

		// The legacy store lacks an address-credit index, so reuse its
		// existing balance reduction over this snapshot's listed UTXOs.
		var utxos []db.UtxoInfo

		err = s.listUTXOsInView(tx, db.ListUtxosQuery{
			WalletID: query.WalletID,
		}, &utxos)
		if err != nil {
			return err
		}

		balances := db.SumScriptBalances(utxos)
		info.Balance = balances[string(query.ScriptPubKey)]

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("GetAddress: %w", err)
	}

	return info, nil
}

// ResolveOwnedAddresses resolves a batch of script pubkeys to the subset owned
// by the wallet using a single read-only walletdb transaction. It restores the
// single-transaction pattern for output ownership filtering, replacing a
// per-script GetAddress loop.
func (s *Store) ResolveOwnedAddresses(ctx context.Context,
	query db.ResolveOwnedAddressesQuery) (map[string]*db.AddressInfo, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	owned := make(map[string]*db.AddressInfo)

	// An empty request resolves to an empty result without opening a
	// transaction, matching the SQL backends.
	if len(query.ScriptPubKeys) == 0 {
		return owned, nil
	}

	addrMgr := s.addrStore

	err = s.db.View(func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		return s.resolveOwnedScripts(
			ns, addrMgr, query.ScriptPubKeys, owned,
		)
	}, func() {
		// Resolve every script against the winning snapshot.
		clear(owned)
	})
	if err != nil {
		return nil, fmt.Errorf("ResolveOwnedAddresses: %w", err)
	}

	return owned, nil
}

// resolveOwnedScripts resolves each script pubkey to its wallet-owned address
// inside an open read transaction, recording hits in owned keyed by
// string(script). Scripts that resolve to no standard address or to no wallet
// row are simply skipped, since a miss means the script is not owned.
func (s *Store) resolveOwnedScripts(ns walletdb.ReadBucket,
	addrMgr waddrmgr.AddrStore, scripts [][]byte,
	owned map[string]*db.AddressInfo) error {

	chainParams := addrMgr.ChainParams()

	for _, script := range scripts {
		if len(script) == 0 {
			continue
		}

		// Skip scripts that already resolved on a prior iteration so
		// duplicate inputs cost a single lookup.
		key := string(script)
		if _, ok := owned[key]; ok {
			continue
		}

		// A script with no standard address can never match a wallet
		// row, so it is simply not owned.
		addr := addressFromScript(script, chainParams)
		if addr == nil {
			continue
		}

		info, err := s.resolvedOwnedAddressInfo(ns, addrMgr, addr)

		// A missing address means the script is not owned by the
		// wallet, which is the common case, so we keep resolving the
		// remaining scripts.
		switch {
		case errors.Is(err, db.ErrAddressNotFound):
			continue

		case err != nil:
			return err
		}

		owned[key] = info
	}

	return nil
}

// resolvedOwner holds the winning persisted owner for an address along with
// its account origin and local signing custody captured under
// ForEachAddressOwner's read lock.
type resolvedOwner struct {
	acctStore       waddrmgr.AccountStore
	managed         waddrmgr.ManagedAddress
	acctNum         uint32
	accountImported bool
	spendable       bool
}

// ownedAddressBeats reports whether a candidate address owner ranks ahead of
// the current selection across waddrmgr's unordered scoped-manager map. It
// establishes a deterministic total order: exact script format first, then
// local signing custody, then lowest (Purpose, Coin) scope.
func ownedAddressBeats(candExact, candSpendable bool,
	candScope waddrmgr.KeyScope, curExact, curSpendable bool,
	curScope waddrmgr.KeyScope) bool {

	// Prefer an exact script-format match over a hash-only alias so each
	// script carries its own row metadata and matches SQL's unique
	// script_pub_key lookup.
	if candExact != curExact {
		return candExact
	}

	// Among equally exact owners, prefer local signing custody so a
	// watch-only import in another scope cannot downgrade a spendable key.
	if candSpendable != curSpendable {
		return candSpendable
	}

	// Break remaining ties by lowest (Purpose, Coin) scope so selection is
	// independent of Go's randomized map iteration order.
	if candScope.Purpose != curScope.Purpose {
		return candScope.Purpose < curScope.Purpose
	}

	return candScope.Coin < curScope.Coin
}

// segwitAddressParts extracts HRP, witness version, and witness program for
// concrete SegWit address types so comparisons avoid bech32 encoding.
func segwitAddressParts(addr address.Address) (string, byte, []byte, bool) {
	switch a := addr.(type) {
	case *address.AddressSegWit:
		return a.Hrp(), a.WitnessVersion(), a.WitnessProgram(), true
	case *address.AddressWitnessPubKeyHash:
		return a.Hrp(), a.WitnessVersion(), a.WitnessProgram(), true
	case *address.AddressWitnessScriptHash:
		return a.Hrp(), a.WitnessVersion(), a.WitnessProgram(), true
	case *address.AddressTaproot:
		return a.Hrp(), a.WitnessVersion(), a.WitnessProgram(), true
	default:
		return "", 0, nil, false
	}
}

// sameEncodedAddress reports whether two addresses serialize identically while
// skipping bech32 encoding allocations for SegWit addresses.
func sameEncodedAddress(a, b address.Address) bool {
	hrpA, verA, progA, okA := segwitAddressParts(a)
	hrpB, verB, progB, okB := segwitAddressParts(b)

	if okA && okB {
		return hrpA == hrpB && verA == verB &&
			bytes.Equal(progA, progB)
	}

	// Fall back to EncodeAddress whenever either side is not one of the
	// SegWit types handled above, preserving exact equality across Base58,
	// P2PK, P2A, mixed SegWit/P2A representations, and custom types.
	return a.EncodeAddress() == b.EncodeAddress()
}

// resolveOwnedAddress selects the persisted owner for addr under
// ForEachAddressOwner's read lock, optionally memoizing account origin lookups
// in accounts.
func resolveOwnedAddress(ns walletdb.ReadBucket, resolver waddrmgr.AddrStore,
	addr address.Address,
	accounts *committedAccountCache) (resolvedOwner, error) {

	var (
		owner      resolvedOwner
		ownerExact bool
	)

	err := resolver.ForEachAddressOwner(ns, addr, func(
		manager waddrmgr.AccountStore, account uint32,
		managed waddrmgr.ManagedAddress) error {

		accountImported, err := accounts.imported(
			ns, manager, account,
		)
		if err != nil {
			return err
		}

		// Read the lock-free WatchOnly atomic and per-address
		// privKeyEncrypted together inside ForEachAddressOwner's read
		// lock so both observe the same side of ConvertToWatchingOnly.
		spendable, err := ownerIsSpendable(
			resolver.WatchOnly(), accountImported, account, managed,
		)
		if err != nil {
			return err
		}

		// Compare the candidate against the current winner using the
		// deterministic exactness, custody, and scope ranking.
		exact := sameEncodedAddress(managed.Address(), addr)
		if owner.acctStore == nil || ownedAddressBeats(
			exact, spendable, manager.Scope(),
			ownerExact, owner.spendable, owner.acctStore.Scope(),
		) {

			owner = resolvedOwner{
				acctStore:       manager,
				managed:         managed,
				acctNum:         account,
				accountImported: accountImported,
				spendable:       spendable,
			}
			ownerExact = exact
		}

		return nil
	})
	if err != nil {
		return resolvedOwner{}, fmt.Errorf(
			"lookup scoped owners: %w", err,
		)
	}

	if owner.acctStore == nil {
		return resolvedOwner{}, db.ErrAddressNotFound
	}

	return owner, nil
}

// resolvedOwnedAddressInfo resolves the exact-script owner for addr while
// reusing the account origin and custody captured under ForEachAddressOwner's
// read lock.
func (s *Store) resolvedOwnedAddressInfo(ns walletdb.ReadBucket,
	resolver waddrmgr.AddrStore,
	addr address.Address) (*db.AddressInfo, error) {

	owner, err := resolveOwnedAddress(ns, resolver, addr, nil)
	if err != nil {
		return nil, err
	}

	return s.managedAddressInfoWithWatchOnly(
		ns, owner.acctStore, owner.accountImported, !owner.spendable,
		owner.managed,
	)
}

// ListAddresses returns one page of addresses from the legacy address-manager
// path.
func (s *Store) ListAddresses(ctx context.Context,
	query db.ListAddressesQuery) (page.Result[db.AddressInfo, uint32], error) {

	items, err := s.readAddressItems(ctx, query)
	if err != nil {
		return page.Result[db.AddressInfo, uint32]{}, err
	}

	return addressPage(items, query), nil
}

// IterAddresses yields legacy addresses in cursor order from one read per
// traversal.
func (s *Store) IterAddresses(ctx context.Context,
	query db.ListAddressesQuery) iter.Seq2[db.AddressInfo, error] {

	return func(yield func(db.AddressInfo, error) bool) {
		// Close the read view before invoking the consumer, and reuse
		// the sorted rows so each page avoids another account scan.
		items, err := s.readAddressItems(ctx, query)
		if err != nil {
			yield(db.AddressInfo{}, err)

			return
		}

		// Keep cursor advancement and cancellation in the shared
		// iterator while serving pages from the captured rows.
		fetch := func(_ context.Context, q db.ListAddressesQuery) (
			page.Result[db.AddressInfo, uint32], error) {

			return addressPage(items, q), nil
		}

		page.Iter(ctx, query, fetch, db.NextListAddressesQuery)(yield)
	}
}

// OldestUnusedOrNewAddress is unsupported because legacy kvdb wallets always
// allocate the next child instead of reusing unused ones.
func (s *Store) OldestUnusedOrNewAddress(context.Context,
	db.NewDerivedAddressParams) (*db.AddressInfo, error) {

	return nil, db.ErrAccountOperationUnsupported
}

// addressSecretReader is the narrow slice of *waddrmgr.ScopedKeyManager that
// GetAddressSecret needs. ManagedAddressSecret lives on the concrete type
// rather than the AccountStore interface, so kvdb asserts to this local
// interface (mirroring accountSecretReader) instead of widening AccountStore.
type addressSecretReader interface {
	// ManagedAddressSecret returns the encrypted private key and encrypted
	// script for an address, both nil when the address exists but carries
	// no secret material, plus whether the script ciphertext is encrypted
	// under the script crypto key (CKTScript) rather than the public crypto
	// key (CKTPublic).
	ManagedAddressSecret(ns walletdb.ReadBucket,
		addr address.Address) (encPriv, encScript []byte,
		scriptSecret bool, err error)
}

// GetAddressSecret retrieves the encrypted secret material for an address.
// kvdb is queried by script pubkey: it converts the script to a standard
// address, resolves the owning scoped key manager across the active scopes,
// and reads the persisted ciphertext without decrypting it. An address that
// resolves but has no secret, and one that does not resolve at all, both map
// to ErrSecretNotFound.
func (s *Store) GetAddressSecret(ctx context.Context,
	query db.GetAddressSecretQuery) (*db.AddressSecret, error) {

	// A missing selector is a malformed query, not a missing secret, and
	// must read the same on every backend.
	err := query.Validate()
	if err != nil {
		return nil, err
	}

	// The deprecated kvdb address IDs are synthetic per-account ordinals,
	// not stable wallet-wide identities. Only its script selector is safe.
	if query.AddressID != nil {
		return nil, db.ErrInvalidAddressQuery
	}

	// Honor cancellation before entering walletdb so a canceled signing
	// request never reads secret material.
	err = checkContext(ctx)
	if err != nil {
		return nil, err
	}

	addr := addressFromScript(query.ScriptPubKey, s.addrStore.ChainParams())
	if addr == nil {
		return nil, db.ErrSecretNotFound
	}

	var secret *db.AddressSecret

	err = walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		var err error

		secret, err = s.buildAddressSecret(ns, addr)

		return err
	})
	if err != nil {
		return nil, err
	}

	// Re-check after the read: the context may have been canceled while the
	// lookup ran, and a canceled request must not receive secret material.
	err = checkContext(ctx)
	if err != nil {
		return nil, err
	}

	return secret, nil
}

// buildAddressSecret resolves the owning scoped key manager for addr within
// the given namespace and returns its encrypted secret material. It is the
// read body of GetAddressSecret, factored out so the exported method stays
// thin. An address that resolves but carries no secret maps to
// ErrSecretNotFound.
func (s *Store) buildAddressSecret(ns walletdb.ReadBucket,
	addr address.Address) (*db.AddressSecret, error) {

	// Resolve the managed address first and look the account up by the
	// address waddrmgr actually persisted. ScopedKeyManager.Address
	// normalizes a P2PK address to its P2PKH form before reading the row,
	// but AddrAccount does not, so handing it the caller's original address
	// would miss every wallet-owned P2PK address — its serialized-pubkey
	// lookup cannot match a pubkey-hash row.
	managedAddr, err := s.addrStore.Address(ns, addr)
	if err != nil {
		if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
			return nil, db.ErrSecretNotFound
		}

		return nil, fmt.Errorf("lookup address: %w", err)
	}

	resolvedAddr := managedAddr.Address()

	// AddrAccount iterates the active scoped managers and returns the one
	// that owns the address, so the caller need not know its scope in
	// advance.
	scopedMgr, _, err := s.addrStore.AddrAccount(ns, resolvedAddr)
	if err != nil {
		if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
			return nil, db.ErrSecretNotFound
		}

		return nil, fmt.Errorf("lookup address account: %w", err)
	}

	reader, ok := scopedMgr.(addressSecretReader)
	if !ok {
		return nil, errScopedAddressSecretUnsupported
	}

	// The third result is waddrmgr's per-address secrecy flag, which the
	// store contract reports so the caller decrypts under the key the row
	// was actually written with. waddrmgr already applies the right rule
	// per address type: P2SH scripts are always secret, while witness and
	// taproot rows carry a persisted flag.
	encPriv, encScript, scriptIsSecret, err := reader.ManagedAddressSecret(
		ns, resolvedAddr,
	)
	if err != nil {
		if waddrmgr.IsError(err, waddrmgr.ErrAddressNotFound) {
			return nil, db.ErrSecretNotFound
		}

		return nil, fmt.Errorf("read address secret: %w", err)
	}

	// A resolved address with neither ciphertext has no secret to return,
	// which the contract represents as ErrSecretNotFound.
	if encPriv == nil && encScript == nil {
		return nil, db.ErrSecretNotFound
	}

	return &db.AddressSecret{
		// kvdb has no synthetic address row identity.
		AddressID:        0,
		EncryptedPrivKey: encPriv,
		EncryptedScript:  encScript,

		// Report the crypto key waddrmgr encrypted the script under so
		// the caller decrypts it with the matching key: script imports
		// with isSecretScript=false persist under the public crypto key
		// (CKTPublic), while secret imports use the script crypto key.
		ScriptIsSecret: scriptIsSecret,
	}, nil
}

// errScopedAddressSecretUnsupported is returned when a mocked or alternate
// scoped manager does not expose kvdb's encrypted-address-secret reader.
var errScopedAddressSecretUnsupported = errors.New(
	"kvdb: scoped address secret export unsupported",
)

// compile-time guard: the concrete waddrmgr scoped manager satisfies the
// narrow reader interface GetAddressSecret asserts to.
var _ addressSecretReader = (*waddrmgr.ScopedKeyManager)(nil)

// ListAddressTypes returns the static set of address types supported by the
// store contract.
func (s *Store) ListAddressTypes(ctx context.Context) ([]db.AddressTypeInfo,
	error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	infos := make([]db.AddressTypeInfo, len(addressTypes))
	copy(infos, addressTypes)

	return infos, nil
}

// GetAddressType returns the static address type metadata for the given type.
func (s *Store) GetAddressType(ctx context.Context,
	id db.AddressType) (db.AddressTypeInfo, error) {

	err := ctx.Err()
	if err != nil {
		return db.AddressTypeInfo{}, err
	}

	for _, info := range addressTypes {
		if info.Type == id {
			return info, nil
		}
	}

	return db.AddressTypeInfo{}, db.ErrAddressTypeNotFound
}

var addressTypes = []db.AddressTypeInfo{
	{Type: db.RawPubKey, Description: "P2PK"},
	{Type: db.PubKeyHash, Description: "P2PKH"},
	{Type: db.ScriptHash, Description: "P2SH"},
	{Type: db.NestedWitnessPubKey, Description: "P2SH-P2WPKH"},
	{Type: db.WitnessPubKey, Description: "P2WPKH"},
	{Type: db.WitnessScript, Description: "P2WSH"},
	{Type: db.TaprootPubKey, Description: "P2TR"},
	{Type: db.Anchor, Description: "P2A"},
}

// nextAddresses allocates count external or internal addresses for an account.
func nextAddresses(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore, account uint32,
	change bool, count uint32) ([]waddrmgr.ManagedAddress, error) {

	var (
		addrs []waddrmgr.ManagedAddress
		err   error
	)

	// Route to the matching waddrmgr branch allocator while keeping both
	// branches inside the caller's open write transaction.
	if change {
		addrs, err = manager.NextInternalAddresses(ns, account, count)
	} else {
		addrs, err = manager.NextExternalAddresses(ns, account, count)
	}

	if err != nil {
		if waddrmgr.IsError(err, waddrmgr.ErrTooManyAddresses) {
			return nil, fmt.Errorf("derive address: %w: %w",
				db.ErrMaxAddressIndexReached, err)
		}

		return nil, fmt.Errorf("derive address: %w", err)
	}

	// Guard against partial legacy derivation results before converting
	// metadata for the caller.
	if uint32(len(addrs)) != count {
		return nil, fmt.Errorf("derive address: expected %d, got %d: %w",
			count, len(addrs), errUnexpectedAddressCount)
	}

	return addrs, nil
}

// importAddress imports a public key or encrypted script through the legacy
// scoped manager.
func (s *Store) importAddress(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore,
	params db.NewImportedAddressParams) (waddrmgr.ManagedAddress, error) {

	if params.HasScript() {
		return s.importScriptAddress(ns, manager, params)
	}

	if len(params.PubKey) == 0 {
		return nil, fmt.Errorf("kvdb imported raw script pubkey: %w",
			errNotImplemented)
	}

	pubKey, err := btcec.ParsePubKey(params.PubKey)
	if err != nil {
		return nil, fmt.Errorf("parse imported pubkey: %w", err)
	}

	err = validateImportedPubKeyRequest(
		manager, pubKey, params, s.addrStore.ChainParams(),
	)
	if err != nil {
		return nil, err
	}

	managedAddr, err := manager.ImportPublicKey(ns, pubKey, nil)
	if err != nil {
		return nil, fmt.Errorf("import public key: %w", err)
	}

	return managedAddr, nil
}

// legacyImportScope picks the scoped manager that can represent a raw import's
// script family in the legacy waddrmgr backend.
func legacyImportScope(addrType db.AddressType) (waddrmgr.KeyScope, error) {
	switch addrType {
	case db.RawPubKey, db.PubKeyHash, db.ScriptHash:
		return waddrmgr.KeyScopeBIP0044, nil

	case db.NestedWitnessPubKey:
		return waddrmgr.KeyScopeBIP0049Plus, nil

	case db.WitnessPubKey, db.WitnessScript:
		return waddrmgr.KeyScopeBIP0084, nil

	case db.TaprootPubKey:
		return waddrmgr.KeyScopeBIP0086, nil

	case db.Anchor:
		return waddrmgr.KeyScope{}, fmt.Errorf(
			"legacy import scope for type %d: %w", addrType,
			db.ErrAddressTypeNotFound,
		)

	default:
		return waddrmgr.KeyScope{}, fmt.Errorf(
			"legacy import scope for type %d: %w", addrType,
			db.ErrAddressTypeNotFound,
		)
	}
}

// validateImportedPubKeyRequest checks that a public-key import request matches
// the address type and script that legacy waddrmgr will create.
func validateImportedPubKeyRequest(manager waddrmgr.AccountStore,
	pubKey *btcec.PublicKey, params db.NewImportedAddressParams,
	chainParams *chaincfg.Params) error {

	legacyAddrType, err := waddrmgr.AddressTypeForScope(manager.Scope())
	if err != nil {
		return fmt.Errorf("legacy import address type: %w", err)
	}

	storeAddrType, err := addresstype.FromWallet(legacyAddrType)
	if err != nil {
		return fmt.Errorf("legacy import store address type: %w", err)
	}

	if params.AddressType != storeAddrType.Type {
		return fmt.Errorf("validate imported type: got %d want %d: %w",
			storeAddrType.Type, params.AddressType,
			errImportedAddressMismatch)
	}

	addr, err := legacyAddrType.AddrFromPubKeyBytes(
		pubKey.SerializeCompressed(), chainParams,
	)
	if err != nil {
		return fmt.Errorf("derive imported pubkey address: %w", err)
	}

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return fmt.Errorf("pay to imported pubkey address: %w", err)
	}

	if !bytes.Equal(params.ScriptPubKey, scriptPubKey) {
		return fmt.Errorf("validate imported script pubkey: %w",
			errImportedAddressMismatch)
	}

	return nil
}

// importScriptAddress decrypts and imports script material through the
// legacy scoped manager.
func (s *Store) importScriptAddress(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore,
	params db.NewImportedAddressParams) (waddrmgr.ManagedAddress, error) {

	// Decrypt the transport blob under the crypto key the wallet sealed it
	// with. The wallet always asks its vault for the public crypto key
	// (CKTPublic) — see encryptTaprootScript — because the scripts it
	// imports are public spending data, not secret key material, and
	// CKTPublic is the one class a locked or watch-only manager can still
	// serve. Watch-only mode does not enter into it: it is a property of
	// the wallet, not of the blob.
	script, err := s.addrStore.Decrypt(
		waddrmgr.CKTPublic, params.EncryptedScript,
	)
	if err != nil {
		return nil, fmt.Errorf("decrypt imported script: %w", err)
	}

	// The manager re-encrypts the plaintext under the crypto key implied by
	// isSecretScript, so it must record the same secrecy the transport class
	// declared: public in, public out. Persisting these rows secret would
	// both contradict the CKTPublic blob they were built from and make them
	// unreadable while the wallet is locked, which is exactly when a
	// retained script is needed to recognize an incoming spend.
	blockStamp := s.addrStore.SyncedTo()
	switch params.AddressType {
	// A legacy P2SH import is always secret in waddrmgr, so a watch-only
	// manager rejects it with ErrWatchingOnly. That is the legacy contract:
	// the manager holds no key it may store a P2SH redeem script under.
	case db.ScriptHash:
		return importScriptHashAddress(
			ns, manager, script, &blockStamp,
		)

	case db.WitnessScript:
		return importWitnessScriptAddress(
			ns, manager, script, &blockStamp,
		)

	case db.TaprootPubKey:
		return importTaprootScriptAddress(
			ns, manager, script, &blockStamp,
		)

	case db.RawPubKey, db.PubKeyHash, db.NestedWitnessPubKey,
		db.WitnessPubKey, db.Anchor:

		return nil, fmt.Errorf("import script address type %d: %w",
			params.AddressType, errNotImplemented)

	default:
		return nil, fmt.Errorf("import script address type %d: %w",
			params.AddressType, errNotImplemented)
	}
}

// importScriptHashAddress imports legacy P2SH script material.
func importScriptHashAddress(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore, script []byte,
	blockStamp *waddrmgr.BlockStamp) (waddrmgr.ManagedAddress, error) {

	managedAddr, err := manager.ImportScript(ns, script, blockStamp)
	if err != nil {
		return nil, fmt.Errorf("import script: %w", err)
	}

	return managedAddr, nil
}

// importWitnessScriptAddress imports legacy P2WSH script material as a
// non-secret script, matching the CKTPublic blob it was built from.
func importWitnessScriptAddress(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore, script []byte,
	blockStamp *waddrmgr.BlockStamp) (waddrmgr.ManagedAddress, error) {

	managedAddr, err := manager.ImportWitnessScript(
		ns, script, blockStamp, 0, false,
	)
	if err != nil {
		return nil, fmt.Errorf("import witness script: %w", err)
	}

	return managedAddr, nil
}

// importTaprootScriptAddress imports legacy taproot script material as a
// non-secret script, as in importWitnessScriptAddress.
func importTaprootScriptAddress(ns walletdb.ReadWriteBucket,
	manager waddrmgr.AccountStore, script []byte,
	blockStamp *waddrmgr.BlockStamp) (waddrmgr.ManagedAddress, error) {

	tapscript, err := waddrmgr.DecodeTaprootScript(script)
	if err != nil {
		return nil, fmt.Errorf("decode tapscript: %w", err)
	}

	managedAddr, err := manager.ImportTaprootScript(
		ns, tapscript, blockStamp, 1, false,
	)
	if err != nil {
		return nil, fmt.Errorf("import tapscript: %w", err)
	}

	return managedAddr, nil
}

// readAddressItems validates the page request before reading and sorting the
// selected addresses. Both listing entry points use the same read errors.
func (s *Store) readAddressItems(ctx context.Context,
	query db.ListAddressesQuery) ([]db.AddressInfo, error) {

	// A walletdb view cannot take a context, so check before starting it.
	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	if query.Page.Limit() == 0 {
		return nil, db.ErrInvalidPageLimit
	}

	items, err := s.listAddressItems(query)
	if err != nil {
		return nil, fmt.Errorf("ListAddresses: %w", err)
	}

	return items, nil
}

// listAddressItems loads all matching legacy addresses in cursor order.
func (s *Store) listAddressItems(
	query db.ListAddressesQuery) ([]db.AddressInfo, error) {

	if query.Scope == nil && query.AccountName == nil {
		return s.listRawImportedAddressItems()
	}

	if query.Scope == nil || query.AccountName == nil {
		return nil, db.ErrInvalidListAddressesQuery
	}

	manager, err := s.addrStore.FetchScopedKeyManager(
		waddrmgr.KeyScope(*query.Scope),
	)
	if err != nil {
		return nil, fmt.Errorf("fetch scoped manager: %w", err)
	}

	return s.listAccountAddressItems(
		manager, s.addrStore.WatchOnly(), *query.AccountName,
	)
}

// listAccountAddressItems loads all addresses for one legacy account.
func (s *Store) listAccountAddressItems(manager waddrmgr.AccountStore,
	walletIsWatchOnly bool, accountName string) ([]db.AddressInfo, error) {

	var items []db.AddressInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		account, err := manager.LookupAccount(ns, accountName)
		if err != nil {
			if waddrmgr.IsError(err, waddrmgr.ErrAccountNotFound) {
				return db.ErrAccountNotFound
			}

			return fmt.Errorf("lookup account: %w", err)
		}

		items, err = s.accountAddressInfos(
			ns, manager, account, walletIsWatchOnly,
		)

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list address items: %w", err)
	}

	return items, nil
}

// listRawImportedAddressItems loads raw imported addresses from every active
// legacy scoped manager's imported account in global cursor order.
func (s *Store) listRawImportedAddressItems() ([]db.AddressInfo, error) {
	var items []db.AddressInfo

	err := s.db.View(func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		// Each attempt sees scopes published before its scan.
		for _, manager := range s.addrStore.ActiveScopedKeyManagers() {
			account, err := manager.LookupAccount(
				ns, db.DefaultImportedAccountName,
			)
			// A scope published after this view opened has no rows
			// in the snapshot, even if its manager is already live.
			if waddrmgr.IsError(err, waddrmgr.ErrScopeNotFound) {
				continue
			}

			if err != nil {
				if waddrmgr.IsError(err, waddrmgr.ErrAccountNotFound) {
					continue
				}

				return fmt.Errorf("lookup imported account: %w", err)
			}

			accountItems, err := s.accountAddressInfos(
				ns, manager, account, s.addrStore.WatchOnly(),
			)
			if err != nil {
				return err
			}

			items = append(items, accountItems...)
		}

		return nil
	}, func() {
		// Drop imported rows collected by the discarded attempt.
		items = items[:0]
	})
	if err != nil {
		return nil, fmt.Errorf("list raw imported address items: %w", err)
	}

	err = sortAddressInfos(items)
	if err != nil {
		return nil, err
	}

	return items, nil
}

// accountAddressInfos loads all addresses for a legacy account and assigns
// collision-free synthetic IDs for the current sorted account view.
func (s *Store) accountAddressInfos(ns walletdb.ReadBucket,
	manager waddrmgr.AccountStore, account uint32,
	walletIsWatchOnly bool) ([]db.AddressInfo, error) {

	var items []db.AddressInfo

	accountImported, err := accountIsImported(ns, manager, account)
	if err != nil {
		return nil, err
	}

	err = manager.ForEachAccountAddress(
		ns, account, func(managedAddr waddrmgr.ManagedAddress) error {
			info, err := s.managedAddressInfo(
				ns, manager, walletIsWatchOnly, accountImported,
				managedAddr,
			)
			if err != nil {
				return err
			}

			items = append(items, *info)

			return nil
		},
	)
	if err != nil {
		return nil, fmt.Errorf("iterate account addresses: %w", err)
	}

	// NOTE: waddrmgr does not expose SQL-style cursor queries, so the
	// transitional kvdb adapter materializes the full legacy account before
	// slicing a page.
	err = sortAddressInfos(items)
	if err != nil {
		return nil, err
	}

	return items, nil
}

// sortAddressInfos sorts address infos and assigns one-based ordinal IDs.
func sortAddressInfos(items []db.AddressInfo) error {
	sort.Slice(items, func(i, j int) bool {
		return addressLess(items[i], items[j])
	})

	for i := range items {
		id, err := db.Int64ToUint32(int64(i + 1))
		if err != nil {
			return fmt.Errorf("address ordinal: %w", err)
		}

		items[i].ID = id
	}

	return nil
}

// addressLess reports whether a sorts before b in the synthetic address view.
func addressLess(a, b db.AddressInfo) bool {
	if a.IsImported != b.IsImported {
		return !a.IsImported
	}

	if a.Branch != b.Branch {
		return a.Branch < b.Branch
	}

	if a.Index != b.Index {
		return a.Index < b.Index
	}

	return bytes.Compare(a.ScriptPubKey, b.ScriptPubKey) < 0
}

// addressPage slices a sorted address view and builds its next cursor.
func addressPage(items []db.AddressInfo,
	query db.ListAddressesQuery) page.Result[db.AddressInfo, uint32] {

	start := 0
	if query.Page.After != nil {
		for start < len(items) && items[start].ID <= *query.Page.After {
			start++
		}
	}

	limit := start + int(query.Page.Limit()) + 1
	if limit > len(items) {
		limit = len(items)
	}

	return page.BuildResult(
		query.Page, items[start:limit],
		func(item db.AddressInfo) uint32 {
			return item.ID
		},
	)
}

// managedAddressInfo adapts one legacy managed address into the db address view
// used by store callers.
func (s *Store) managedAddressInfo(
	ns walletdb.ReadBucket, manager waddrmgr.AccountStore,
	walletIsWatchOnly bool, accountImported bool,
	managedAddr waddrmgr.ManagedAddress) (*db.AddressInfo, error) {

	// Reuse the single KVDB custody predicate so list/creation paths apply
	// the same watch-only classification as owner resolution.
	spendable, err := ownerIsSpendable(
		walletIsWatchOnly, accountImported,
		managedAddr.InternalAccount(), managedAddr,
	)
	if err != nil {
		return nil, err
	}

	return s.managedAddressInfoWithWatchOnly(
		ns, manager, accountImported, !spendable, managedAddr,
	)
}

// managedAddressInfoWithWatchOnly adapts one legacy managed address using a
// pre-captured watch-only flag so read-locked owner resolution does not
// re-read privKeyEncrypted after releasing ForEachAddressOwner's lock.
func (s *Store) managedAddressInfoWithWatchOnly(
	ns walletdb.ReadBucket, manager waddrmgr.AccountStore,
	accountImported bool, isWatchOnly bool,
	managedAddr waddrmgr.ManagedAddress) (*db.AddressInfo, error) {

	scriptPubKey, err := txscript.PayToAddrScript(managedAddr.Address())
	if err != nil {
		return nil, fmt.Errorf("pay to address script: %w", err)
	}

	addrType, err := addresstype.FromWallet(managedAddr.AddrType())
	if err != nil {
		return nil, fmt.Errorf("legacy address type: %w", err)
	}

	var (
		accountName   string
		accountNumber = managedAddr.InternalAccount()
		keyScope      = db.KeyScope(manager.Scope())
	)

	isImported := accountImported
	if managedAddr.Imported() {
		// Raw imports report imported status independently of account custody.
		isImported = true
		accountNumber = 0
		accountName = db.DefaultImportedAccountName
	} else {
		accountName, err = manager.AccountName(ns, accountNumber)
		if err != nil {
			return nil, fmt.Errorf("account name: %w", err)
		}
	}

	derivation, err := s.managedAddressDerivation(
		ns, manager, managedAddr, keyScope, accountNumber,
		accountImported,
	)
	if err != nil {
		return nil, err
	}

	var (
		accountNumberPtr  *uint32
		masterFingerprint *uint32
	)
	if derivation.hasPath {
		// Native derived rows and caller-fingerprinted accounts expose a
		// fingerprint; omitted-fingerprint imports keep nil.
		masterFingerprint = derivation.fingerprint
		accountNumberPtr = derivation.accountNumber
	}

	return &db.AddressInfo{
		AccountNumber:        accountNumberPtr,
		AccountName:          accountName,
		KeyScope:             derivation.keyScope,
		MasterKeyFingerprint: masterFingerprint,
		AddrType:             addrType.Type,
		IsImported:           isImported,
		HasDerivationPath:    derivation.hasPath,
		Branch:               derivation.branch,
		Index:                derivation.index,
		ScriptPubKey:         scriptPubKey,
		PubKey:               derivation.pubKey,
		HasScript:            addrType.HasScript,
		IsWatchOnly:          isWatchOnly,
		IsUsed:               managedAddr.Used(ns),
	}, nil
}

// managedAddrDerivation holds the optional HD derivation fields from a managed
// address.
type managedAddrDerivation struct {
	accountNumber *uint32
	branch        uint32
	index         uint32
	fingerprint   *uint32
	keyScope      db.KeyScope
	pubKey        []byte
	hasPath       bool
}

// managedAddressDerivation extracts optional HD derivation fields from a
// managed address, using persisted root metadata when native rows lack it.
func (s *Store) managedAddressDerivation(
	ns walletdb.ReadBucket, manager waddrmgr.AccountStore,
	managedAddr waddrmgr.ManagedAddress, defaultScope db.KeyScope,
	defaultAccount uint32, accountImported bool) (managedAddrDerivation,
	error) {

	result := managedAddrDerivation{
		accountNumber: &defaultAccount,
		keyScope:      defaultScope,
	}

	pubKeyAddr, ok := managedAddr.(waddrmgr.ManagedPubKeyAddress)
	if !ok {
		return result, nil
	}

	result.pubKey = managedAddressPubKey(pubKeyAddr)

	// DerivationInfo reports ok only for HD-derived addresses (both normal
	// derived accounts and imported-xpub watch-only children); raw single
	// imports return false because their key has no known chain position.
	scope, path, ok := pubKeyAddr.DerivationInfo()
	if !ok {
		return result, nil
	}

	result.accountNumber = &path.InternalAccount
	result.branch = path.Branch
	result.index = path.Index
	result.keyScope = db.KeyScope(scope)
	result.hasPath = true

	// Imported XPub children preserve declared numbers when present and
	// otherwise recover the depth-3 hardened BIP44 index from the stored XPub.
	if accountImported {
		number, err := readImportedAddressAccountNumber(
			ns, manager, scope, defaultAccount,
		)
		if err != nil {
			return result, err
		}

		result.accountNumber = number
	}

	fingerprint, known, err := s.resolveChildMasterFingerprint(
		ns, scope, defaultAccount, accountImported,
		path.MasterKeyFingerprint,
	)
	if err != nil {
		return result, err
	}

	if known {
		result.fingerprint = &fingerprint
	}

	return result, nil
}

// resolveChildMasterFingerprint resolves a managed child's optional master
// fingerprint, delegating imported accounts to the shared imported resolver so
// account and child reads interpret omitted versus explicit zero identically.
// For derived accounts without a side-bucket entry (such as legacy or default
// accounts), it falls back to the wallet's master HD public key fingerprint so
// kvdb children match SQL stores and account-level metadata.
func (s *Store) resolveChildMasterFingerprint(ns walletdb.ReadBucket,
	scope waddrmgr.KeyScope, internalAccount uint32,
	accountImported bool, nativeFingerprint uint32) (uint32, bool, error) {

	if accountImported {
		return resolveImportedMasterFingerprint(
			ns, scope, internalAccount, nativeFingerprint,
		)
	}

	fingerprint, known, err := getAccountMasterFingerprint(
		ns, scope, internalAccount,
	)
	if err != nil {
		return 0, false, fmt.Errorf("read child fingerprint: %w", err)
	}

	if known {
		return fingerprint, true, nil
	}

	walletFP, hasWalletFP, err := s.walletMasterFingerprint(ns)
	if err != nil {
		return 0, false, fmt.Errorf("read wallet fingerprint: %w", err)
	}

	if hasWalletFP {
		return walletFP, true, nil
	}

	return nativeFingerprint, true, nil
}

// readImportedAddressAccountNumber reads the BIP44 account number for an
// imported XPub child, falling back to the persisted depth-3 XPub child index
// when side metadata does not hold a declared number.
func readImportedAddressAccountNumber(ns walletdb.ReadBucket,
	manager waddrmgr.AccountStore, scope waddrmgr.KeyScope,
	internalAccount uint32) (*uint32, error) {

	_, number, err := readAccountCreatedAt(ns, scope, internalAccount)
	if err != nil {
		return nil, fmt.Errorf("read account number: %w", err)
	}

	if number != nil {
		return number, nil
	}

	props, err := manager.AccountProperties(ns, internalAccount)
	if err != nil {
		return nil, fmt.Errorf("read imported account properties: %w",
			err)
	}

	return importedAccountOriginNumber(props.AccountPubKey), nil
}

// managedAddressPubKey returns a managed address's public key using its
// actual legacy encoding.
func managedAddressPubKey(
	managedAddr waddrmgr.ManagedPubKeyAddress) []byte {

	if managedAddr.Compressed() {
		return managedAddr.PubKey().SerializeCompressed()
	}

	return managedAddr.PubKey().SerializeUncompressed()
}

// ownerIsSpendable reports whether an address owner holds local signing
// custody under KVDB's unified spendability rules: neither wallet/address-level
// watch-only nor an account-level imported xpub.
func ownerIsSpendable(walletWatchOnly, accountImported bool, acctNum uint32,
	managedAddr waddrmgr.ManagedAddress) (bool, error) {

	addrWatchOnly, err := managedAddressIsWatchOnly(
		walletWatchOnly, managedAddr,
	)
	if err != nil {
		return false, err
	}

	// The raw-imported pseudo-account can hold imported private-key rows,
	// so address-level key material decides spendability there. Ordinary
	// imported xpub accounts are account-level watch-only and remain
	// non-spendable independent of wallet lock state.
	accountWatchOnly := accountImported &&
		acctNum != waddrmgr.ImportedAddrAccount

	return !addrWatchOnly && !accountWatchOnly, nil
}

// managedAddressIsWatchOnly reports whether a managed address is unable to
// spend due to wallet-level watch-only mode or missing private key material.
func managedAddressIsWatchOnly(walletIsWatchOnly bool,
	managedAddr waddrmgr.ManagedAddress) (bool, error) {

	if walletIsWatchOnly {
		return true, nil
	}

	if !managedAddr.Imported() {
		return false, nil
	}

	pubKeyAddr, ok := managedAddr.(waddrmgr.ManagedPubKeyAddress)
	if !ok {
		return true, nil
	}

	hasPrivateKey, err := waddrmgr.ManagedPubKeyAddressHasPrivateKey(
		pubKeyAddr,
	)
	if err != nil {
		return false, fmt.Errorf("managed pubkey private key state: %w", err)
	}

	return !hasPrivateKey, nil
}

// addressFromScript extracts the unique standard address for a script.
func addressFromScript(pkScript []byte,
	chainParams *chaincfg.Params) address.Address {

	_, addrs, _, err := txscript.ExtractPkScriptAddrs(
		pkScript, chainParams,
	)
	if err != nil || len(addrs) == 0 {
		return nil
	}

	encoded, err := txscript.PayToAddrScript(addrs[0])
	if err != nil || !bytes.Equal(encoded, pkScript) {
		return nil
	}

	return addrs[0]
}
