package kvdb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
)

// CreateImportedAccount persists an imported account into waddrmgr as a
// watch-only row. kvdb does not persist an encrypted account private key
// for imported accounts; spendable wallets that supply one get an error.
func (s *Store) CreateImportedAccount(_ context.Context,
	params db.CreateImportedAccountParams) (*db.AccountInfo, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	mgr := s.addrStore
	walletIsWatchOnly := mgr.WatchOnly()

	pubKey, addrSchema, err := validateImportedAccountParams(
		params, walletIsWatchOnly,
	)
	if err != nil {
		return nil, err
	}

	scope := waddrmgr.KeyScope{
		Purpose: params.Scope.Purpose,
		Coin:    params.Scope.Coin,
	}

	// bbolt releases its writer before OnCommit registers new scopes.
	// Serialize admission through those callbacks with other Store writes.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var info *db.AccountInfo

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return db.ErrAccountNotFound
		}

		built, err := s.putImportedAccount(
			ns, scope, params, pubKey, addrSchema, walletIsWatchOnly,
		)
		if err != nil {
			return err
		}

		info = built

		if params.DryRun {
			return walletdb.ErrDryRunRollBack
		}

		return nil
	})
	if err != nil {
		// Keep Store capacity errors independent of the native writer.
		if waddrmgr.IsError(err, waddrmgr.ErrAccountNumTooHigh) {
			return nil, fmt.Errorf("%w: %w",
				db.ErrMaxAccountNumberReached, err)
		}

		if params.DryRun && errors.Is(err, walletdb.ErrDryRunRollBack) {
			return info, nil
		}

		return nil, err
	}

	return info, nil
}

// preparedKVDBImport holds pre-validated imported-account parameters before
// acquiring s.writeMu or opening a walletdb write tx.
type preparedKVDBImport struct {
	params     db.CreateImportedAccountParams
	pubKey     *hdkeychain.ExtendedKey
	addrSchema *waddrmgr.ScopeAddrSchema
}

// batchOnCommitTx chains multiple OnCommit callbacks into a single underlying
// tx.OnCommit registration so KVDB backends that overwrite tx.onCommit on each
// call preserve every scope registration created during one batch tx.
type batchOnCommitTx struct {
	walletdb.ReadWriteTx

	callbacks []func()
}

// OnCommit appends f to the transaction-local callback list and registers one
// combined callback on the underlying transaction upon first registration.
func (t *batchOnCommitTx) OnCommit(f func()) {
	if len(t.callbacks) == 0 {
		t.ReadWriteTx.OnCommit(func() {
			for _, cb := range t.callbacks {
				cb()
			}
		})
	}

	t.callbacks = append(t.callbacks, f)
}

// batchOnCommitBucket wraps a namespace bucket so calls to ns.Tx() return the
// callback-chaining batchOnCommitTx.
type batchOnCommitBucket struct {
	walletdb.ReadWriteBucket

	tx *batchOnCommitTx
}

// Tx returns the callback-chaining batch transaction.
func (b *batchOnCommitBucket) Tx() walletdb.ReadWriteTx {
	return b.tx
}

// writtenKVDBAccount records a written account and its owning scoped manager
// so a rolled-back batch tx clears any populated waddrmgr cache entries.
type writtenKVDBAccount struct {
	scopedMgr     waddrmgr.AccountStore
	accountNumber uint32
}

// CreateImportedAccounts atomically validates and inserts all imported
// accounts in a single KVDB write tx, using one upfront account scan and an
// in-memory identity index to keep batch imports O(N).
//
// This KVDB implementation is intended for wallet initialization before the
// wallet is exposed to concurrent readers. Rows in already-registered scopes
// become visible as soon as the write tx commits, whereas newly created scopes
// become visible to ListAccounts only after OnCommit callbacks register them,
// so a live concurrent reader can briefly observe part of a committed batch.
func (s *Store) CreateImportedAccounts(ctx context.Context,
	params []db.CreateImportedAccountParams) ([]db.AccountInfo, error) {

	if len(params) == 0 {
		return nil, nil
	}

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	err = db.ValidateImportedAccountsBatch(params)
	if err != nil {
		return nil, err
	}

	walletIsWatchOnly := s.addrStore.WatchOnly()

	prepared, err := prepareKVDBImportBatch(params, walletIsWatchOnly)
	if err != nil {
		return nil, err
	}

	// bbolt releases its writer before OnCommit registers new scopes.
	// Serialize admission through those callbacks with other Store writes.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var results []db.AccountInfo

	written := make([]writtenKVDBAccount, 0, len(prepared))

	// invalidateWritten clears in-memory waddrmgr account caches populated
	// inside an uncommitted transaction so both transaction retries (via
	// s.db.Update's reset callback) and rolled-back or commit-failed
	// updates leave zero stale cache entries.
	invalidateWritten := func() {
		for _, entry := range written {
			entry.scopedMgr.InvalidateAccountCache(
				entry.accountNumber,
			)
		}

		written = written[:0]
		results = nil
	}

	err = s.db.Update(func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return db.ErrAccountNotFound
		}

		// Wrap the namespace bucket so multiple NewScopedKeyManager
		// calls chain OnCommit callbacks into one underlying
		// tx.OnCommit registration.
		batchNS := &batchOnCommitBucket{
			ReadWriteBucket: ns,
			tx: &batchOnCommitTx{
				ReadWriteTx: tx,
			},
		}

		identityIndex, err := newKVDBAccountIdentityIndex(
			batchNS, s.addrStore,
		)
		if err != nil {
			return err
		}

		results, err = s.putImportedAccountsBatch(
			batchNS, prepared, walletIsWatchOnly, identityIndex,
			&written,
		)

		return err
	}, invalidateWritten)
	if err != nil {
		invalidateWritten()

		// Keep Store capacity errors independent of the native writer.
		if waddrmgr.IsError(err, waddrmgr.ErrAccountNumTooHigh) {
			return nil, fmt.Errorf("%w: %w",
				db.ErrMaxAccountNumberReached, err)
		}

		return nil, err
	}

	return results, nil
}

// prepareKVDBImportBatch pre-validates all batch entries and parses their keys
// and address schemas before acquiring s.writeMu.
func prepareKVDBImportBatch(params []db.CreateImportedAccountParams,
	walletIsWatchOnly bool) ([]preparedKVDBImport, error) {

	prepared := make([]preparedKVDBImport, 0, len(params))
	for _, item := range params {
		pubKey, addrSchema, err := validateImportedAccountParams(
			item, walletIsWatchOnly,
		)
		if err != nil {
			return nil, err
		}

		prepared = append(prepared, preparedKVDBImport{
			params:     item,
			pubKey:     pubKey,
			addrSchema: addrSchema,
		})
	}

	return prepared, nil
}

// putImportedAccountsBatch writes all pre-validated imported accounts inside
// an active KVDB write tx, reusing newly created transaction-local scoped
// managers before OnCommit publishes them globally.
func (s *Store) putImportedAccountsBatch(ns walletdb.ReadWriteBucket,
	prepared []preparedKVDBImport, walletIsWatchOnly bool,
	identityIndex *kvdbAccountIdentityIndex,
	written *[]writtenKVDBAccount) ([]db.AccountInfo, error) {

	pendingScopes := make(map[waddrmgr.KeyScope]waddrmgr.AccountStore)
	results := make([]db.AccountInfo, 0, len(prepared))
	createdAt := time.Now().UTC()

	for _, item := range prepared {
		scope := waddrmgr.KeyScope(item.params.Scope)

		scopedMgr, scopeSchema, err := s.resolveBatchImportScope(
			pendingScopes, scope, item, walletIsWatchOnly,
		)
		if err != nil {
			return nil, err
		}

		schema, err := effectiveAddrSchema(scopeSchema, item.addrSchema)
		if err != nil {
			return nil, err
		}

		candidate := db.AccountInfo{
			KeyScope:      item.params.Scope,
			AccountName:   item.params.Name,
			AccountNumber: item.params.AccountNumber,
			PublicKey:     item.params.PublicKey,
			AddrSchema:    schema,
		}

		err = identityIndex.check(candidate)
		if err != nil {
			return nil, err
		}

		if scopedMgr == nil {
			scopedMgr, err = s.createBatchImportScope(
				ns, scope, scopeSchema, candidate,
				walletIsWatchOnly, identityIndex,
			)
			if err != nil {
				return nil, err
			}

			pendingScopes[scope] = scopedMgr
		}

		accountNumber, err := writeWatchOnlyImportedAccount(
			ns, scopedMgr, scope, item.params, item.pubKey,
			item.addrSchema,
		)
		if err != nil {
			return nil, err
		}

		// Record the written slot immediately so any later metadata,
		// conflict, commit, or retry failure evicts scopedMgr's cache.
		*written = append(*written, writtenKVDBAccount{
			scopedMgr:     scopedMgr,
			accountNumber: accountNumber,
		})

		err = putAccountCreatedAt(
			ns, scope, accountNumber, createdAt,
			item.params.AccountNumber,
		)
		if err != nil {
			return nil, fmt.Errorf("persist account metadata: %w", err)
		}

		info, err := loadAccountInfoUncached(
			ns, scopedMgr, accountNumber, walletIsWatchOnly,
		)
		if err != nil {
			return nil, err
		}

		identityIndex.add(*info, accountNumber)
		results = append(results, *info)
	}

	return results, nil
}

// resolveBatchImportScope returns the transaction-local or committed scoped
// manager and effective scope schema for one batch item.
func (s *Store) resolveBatchImportScope(
	pendingScopes map[waddrmgr.KeyScope]waddrmgr.AccountStore,
	scope waddrmgr.KeyScope, item preparedKVDBImport,
	walletIsWatchOnly bool) (waddrmgr.AccountStore,
	waddrmgr.ScopeAddrSchema, error) {

	if scopedMgr, ok := pendingScopes[scope]; ok {
		return scopedMgr, scopedMgr.AddrSchema(), nil
	}

	return s.resolveImportedAccountScope(
		scope, item.addrSchema, item.params, walletIsWatchOnly,
	)
}

// createBatchImportScope initializes a missing key scope inside the current
// batch tx and indexes any seed-derived default account created by spendable
// wallets before subsequent batch entries inspect the scope.
func (s *Store) createBatchImportScope(ns walletdb.ReadWriteBucket,
	scope waddrmgr.KeyScope, scopeSchema waddrmgr.ScopeAddrSchema,
	candidate db.AccountInfo, walletIsWatchOnly bool,
	identityIndex *kvdbAccountIdentityIndex) (waddrmgr.AccountStore, error) {

	scopedMgr, err := s.addrStore.NewScopedKeyManager(
		ns, scope, scopeSchema,
	)
	if err != nil {
		return nil, fmt.Errorf("new scoped key manager: %w", err)
	}

	if walletIsWatchOnly {
		return scopedMgr, nil
	}

	defAcct, err := loadAccountInfoUncached(
		ns, scopedMgr, waddrmgr.DefaultAccountNum, false,
	)
	if err != nil {
		return nil, fmt.Errorf("read default account: %w", err)
	}

	err = db.CheckAccountIdentity(*defAcct, []db.AccountInfo{candidate})
	if err != nil {
		return nil, err
	}

	err = identityIndex.check(*defAcct)
	if err != nil {
		return nil, err
	}

	// Exact-slot imports leave slot 0 intact, so index the full derived
	// default account. Numberless imports overwrite slot 0 via
	// NewAccountWatchingOnly while waddrmgr keeps the "default" name
	// index entry, so reserve only the name without retaining the
	// displaced XPub.
	if candidate.AccountNumber != nil {
		identityIndex.add(*defAcct, waddrmgr.DefaultAccountNum)
	} else {
		identityIndex.names[kvdbAccountNameKey{
			scope: defAcct.KeyScope,
			name:  defAcct.AccountName,
		}] = struct{}{}
	}

	return scopedMgr, nil
}

// validateImportedAccountParams performs kvdb-specific import validation and
// returns the parsed key and native schema before opening a write transaction.
func validateImportedAccountParams(params db.CreateImportedAccountParams,
	walletIsWatchOnly bool) (*hdkeychain.ExtendedKey,
	*waddrmgr.ScopeAddrSchema, error) {

	// Deprecated KVDB reserves MaxAccountNumber+1 for ImportedAddrAccount.
	if params.AccountNumber != nil &&
		*params.AccountNumber > db.MaxAccountNumber {

		return nil, nil, fmt.Errorf("exact account number: %w",
			db.ErrMaxAccountNumberReached)
	}

	err := params.ValidateWatchOnly(walletIsWatchOnly)
	if err != nil {
		return nil, nil, err
	}

	if len(params.EncryptedPrivateKey) > 0 && !walletIsWatchOnly {
		return nil, nil, errImportedAccountWithPriv
	}

	pubKey, err := parseImportedAccountKey(params.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	// Schema conversion belongs to validation, so persistence can reuse the
	// native value without another conversion helper.
	var addrSchema *waddrmgr.ScopeAddrSchema
	if params.AddrSchema != nil {
		converted, err := db.ScopeAddrSchemaToWaddrmgr(
			*params.AddrSchema,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("address schema: %w", err)
		}

		addrSchema = &converted
	}

	return pubKey, addrSchema, nil
}

// parseImportedAccountKey decodes the account public key and rejects extended
// private key payloads on imported account creation.
func parseImportedAccountKey(rawKey []byte) (*hdkeychain.ExtendedKey, error) {
	pubKey, err := hdkeychain.NewKeyFromString(string(rawKey))
	if err != nil {
		return nil, fmt.Errorf("parse account public key: %w", err)
	}

	if pubKey.IsPrivate() {
		return nil, errImportedAccountWithPriv
	}

	return pubKey, nil
}

// putImportedAccount writes a validated imported account using waddrmgr's
// legacy watch-only account creation path.
func (s *Store) putImportedAccount(ns walletdb.ReadWriteBucket,
	scope waddrmgr.KeyScope, params db.CreateImportedAccountParams,
	pubKey *hdkeychain.ExtendedKey, addrSchema *waddrmgr.ScopeAddrSchema,
	walletIsWatchOnly bool) (*db.AccountInfo, error) {

	// Resolve once so admission and registration use the same scope schema.
	scopedMgr, scopeSchema, err := s.resolveImportedAccountScope(
		scope, addrSchema, params, walletIsWatchOnly,
	)
	if err != nil {
		return nil, err
	}

	schema, err := effectiveAddrSchema(scopeSchema, addrSchema)
	if err != nil {
		return nil, err
	}

	// Keep the admitted request for comparison with a missing scope's default.
	candidate := db.AccountInfo{
		KeyScope:      params.Scope,
		AccountName:   params.Name,
		AccountNumber: params.AccountNumber,
		PublicKey:     params.PublicKey,
		AddrSchema:    schema,
	}

	err = checkAccountIdentity(ns, s.addrStore, candidate)
	if err != nil {
		return nil, err
	}

	// Register after admission so a collision cannot publish a scope.
	scopedMgr, err = s.scopedManagerOrCreate(
		ns, scope, scopedMgr, scopeSchema, candidate,
	)
	if err != nil {
		return nil, err
	}

	accountNumber, err := writeWatchOnlyImportedAccount(
		ns, scopedMgr, scope, params, pubKey, addrSchema,
	)
	if err != nil {
		return nil, err
	}

	if params.DryRun {
		return dryRunImportedAccount(
			ns, scopedMgr, accountNumber, params.AccountNumber,
			walletIsWatchOnly,
		)
	}

	// Retain a declared number with the timestamp in the same transaction;
	// numberless imports continue writing the original timestamp-only value.
	err = putAccountCreatedAt(
		ns, scope, accountNumber, time.Now().UTC(), params.AccountNumber,
	)
	if err != nil {
		return nil, fmt.Errorf("persist account metadata: %w", err)
	}

	return loadAccountInfo(
		ns, scopedMgr, accountNumber, walletIsWatchOnly,
	)
}

// writeWatchOnlyImportedAccount persists the native watch-only account row and
// stores caller-supplied fingerprints in the side bucket so explicit zero
// stays distinct from an omitted fingerprint on read.
func writeWatchOnlyImportedAccount(ns walletdb.ReadWriteBucket,
	scopedMgr waddrmgr.AccountStore, scope waddrmgr.KeyScope,
	params db.CreateImportedAccountParams, pubKey *hdkeychain.ExtendedKey,
	addrSchema *waddrmgr.ScopeAddrSchema) (uint32, error) {

	var masterFingerprint uint32
	if params.MasterFingerprint != nil {
		masterFingerprint = *params.MasterFingerprint
	}

	// Known paths reuse the native exact-slot writer. Inferred imports keep
	// the legacy sequential assignment, including its allocation limit.
	var (
		accountNumber uint32
		err           error
	)
	if params.AccountNumber != nil {
		accountNumber = *params.AccountNumber
		err = scopedMgr.PutWatchOnlyAccountWithKeys(
			ns, accountNumber, params.Name, pubKey,
			masterFingerprint, addrSchema,
		)
	} else {
		accountNumber, err = scopedMgr.NewAccountWatchingOnly(
			ns, params.Name, pubKey, masterFingerprint, addrSchema,
		)
	}

	if err != nil {
		return 0, err
	}

	if params.MasterFingerprint == nil {
		err = putAccountFingerprintOmitted(ns, scope, accountNumber)
	} else {
		err = putAccountMasterFingerprint(
			ns, scope, accountNumber, *params.MasterFingerprint,
		)
	}

	if err != nil {
		scopedMgr.InvalidateAccountCache(accountNumber)

		return 0, fmt.Errorf("persist account fingerprint: %w", err)
	}

	return accountNumber, nil
}

// scopedManagerOrCreate admits the actual native default before commit can
// publish a new scope, using its returned transaction-local manager.
func (s *Store) scopedManagerOrCreate(ns walletdb.ReadWriteBucket,
	scope waddrmgr.KeyScope, scopedMgr waddrmgr.AccountStore,
	schema waddrmgr.ScopeAddrSchema, candidate db.AccountInfo) (
	waddrmgr.AccountStore, error) {

	if scopedMgr != nil {
		return scopedMgr, nil
	}

	// Native creation supplies the default key without publishing the scope.
	// Reuse that account for admission instead of deriving a second copy.
	scopedMgr, err := s.addrStore.NewScopedKeyManager(ns, scope, schema)
	if err != nil {
		return nil, fmt.Errorf("new scoped key manager: %w", err)
	}

	err = s.checkDefaultAccountIdentity(ns, scopedMgr, candidate)
	if err != nil {
		return nil, err
	}

	return scopedMgr, nil
}

// checkDefaultAccountIdentity reads the new scope's seed-derived default before
// commit, then checks its keys against the request and existing owners.
func (s *Store) checkDefaultAccountIdentity(ns walletdb.ReadBucket,
	scopedMgr waddrmgr.AccountStore, candidate db.AccountInfo) error {

	// Watch-only scopes create no seed-derived default, so only the supplied
	// account needs the existing import admission check.
	if s.addrStore.WatchOnly() {
		return nil
	}

	// Admission must not leave a cached default for the legacy numberless
	// allocator, which can reuse this scope's first account slot.
	defer scopedMgr.InvalidateAccountCache(waddrmgr.DefaultAccountNum)

	account, err := loadAccountInfo(
		ns, scopedMgr, waddrmgr.DefaultAccountNum, false,
	)
	if err != nil {
		return fmt.Errorf("read default account: %w", err)
	}

	// Neither new account is globally visible yet. Compare the native default
	// with the request explicitly before checking the committed owners.
	err = db.CheckAccountIdentity(*account, []db.AccountInfo{candidate})
	if err != nil {
		return err
	}

	return checkAccountIdentity(ns, s.addrStore, *account)
}

// dryRunImportedAccount validates an imported account by deriving one external
// and one internal address, then returns the refreshed account snapshot. The
// caller rolls back the surrounding transaction.
func dryRunImportedAccount(ns walletdb.ReadWriteBucket,
	scopedMgr waddrmgr.AccountStore, accountNumber uint32, knownNumber *uint32,
	walletIsWatchOnly bool) (*db.AccountInfo, error) {

	defer scopedMgr.InvalidateAccountCache(accountNumber)

	// A numbered preview needs declaration metadata for its returned account
	// path. Rollback removes the record; ordinary previews stay unchanged.
	if knownNumber != nil {
		err := putAccountCreatedAt(
			ns, scopedMgr.Scope(), accountNumber, time.Now().UTC(),
			knownNumber,
		)
		if err != nil {
			return nil, fmt.Errorf("preview account metadata: %w", err)
		}
	}

	_, err := scopedMgr.NextExternalAddresses(ns, accountNumber, 1)
	if err != nil {
		return nil, fmt.Errorf("derive external address: %w", err)
	}

	_, err = scopedMgr.NextInternalAddresses(ns, accountNumber, 1)
	if err != nil {
		return nil, fmt.Errorf("derive internal address: %w", err)
	}

	return loadAccountInfo(
		ns, scopedMgr, accountNumber, walletIsWatchOnly,
	)
}

// resolveImportedAccountScope returns the existing manager or the schema for
// a missing scope, letting admission finish before registration mutates it.
func (s *Store) resolveImportedAccountScope(scope waddrmgr.KeyScope,
	override *waddrmgr.ScopeAddrSchema, params db.CreateImportedAccountParams,
	walletIsWatchOnly bool) (
	waddrmgr.AccountStore, waddrmgr.ScopeAddrSchema, error) {

	existing, err := s.addrStore.FetchScopedKeyManager(scope)
	if err == nil {
		return existing, existing.AddrSchema(), nil
	}

	var empty waddrmgr.ScopeAddrSchema

	if !waddrmgr.IsError(err, waddrmgr.ErrScopeNotFound) {
		return nil, empty, translateAccountErr(err, db.ErrAccountNotFound)
	}

	var schema waddrmgr.ScopeAddrSchema
	if override != nil {
		schema = *override
	} else {
		var ok bool

		schema, ok = waddrmgr.ScopeAddrMap[scope]
		if !ok {
			return nil, empty, fmt.Errorf("%w %s", errNoDefaultSchema, scope)
		}
	}

	// A new spendable scope seeds account zero named default. Refuse either
	// collision before registration: a duplicate name would roll back the
	// database but leave a live scope, while an exact zero would replace it.
	if !walletIsWatchOnly {
		if params.Name == waddrmgr.DefaultAccountName {
			return nil, empty, db.ErrAccountNameConflict
		}

		if params.AccountNumber != nil &&
			*params.AccountNumber == waddrmgr.DefaultAccountNum {

			return nil, empty, db.ErrAccountNumberConflict
		}
	}

	return nil, schema, nil
}
