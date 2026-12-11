package kvdb

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
)

// GetAccount returns the account identified by the given query within the
// requested scope.
func (s *Store) GetAccount(ctx context.Context,
	query db.GetAccountQuery) (*db.AccountInfo, error) {

	scope := waddrmgr.KeyScope{
		Purpose: query.Scope.Purpose,
		Coin:    query.Scope.Coin,
	}

	var info *db.AccountInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ops := accountGetOps{
			store: s,
			tx:    tx,
			scope: scope,
		}

		built, err := db.GetAccountWithOps(ctx, query, &ops)
		if err != nil {
			return err
		}

		info = built

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get account: %w", err)
	}

	return info, nil
}

// accountGetOps adapts waddrmgr-backed kvdb reads to the shared GetAccount
// workflow. The same walletdb read tx covers account loading and optional
// balance attachment.
type accountGetOps struct {
	store *Store
	tx    walletdb.ReadTx
	scope waddrmgr.KeyScope

	ns walletdb.ReadBucket

	// internalAccountNumber caches the resolved waddrmgr account number from
	// loadAccountByNumber so AttachAccountBalance can use it for balance
	// lookups. Numberless imports expose no public AccountNumber, but kvdb
	// balance rows still key by the original waddrmgr number.
	internalAccountNumber uint32
}

// Verify accountGetOps implements GetAccountOps.
var _ db.GetAccountOps = (*accountGetOps)(nil)

// GetAccountByNumber implements db.GetAccountOps.
func (o *accountGetOps) GetAccountByNumber(_ context.Context,
	query db.GetAccountQuery) (*db.AccountInfo, error) {

	acctNum, err := sanitizeAccountNumber(*query.AccountNumber)
	if err != nil {
		return nil, err
	}

	info, err := o.loadAccountByNumber(acctNum)
	if err != nil {
		return nil, err
	}

	if info.IsImported {
		return nil, db.ErrAccountNotFound
	}

	return info, nil
}

// GetAccountByName implements db.GetAccountOps.
func (o *accountGetOps) GetAccountByName(_ context.Context,
	query db.GetAccountQuery) (*db.AccountInfo, error) {

	ns, scopedMgr, err := o.resolveAccountNamespaceAndManager()
	if err != nil {
		return nil, err
	}

	acctNum, err := scopedMgr.LookupAccount(ns, *query.Name)
	if err != nil {
		return nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	return o.loadAccountByNumber(acctNum)
}

// AttachAccountBalance implements db.GetAccountOps.
func (o *accountGetOps) AttachAccountBalance(_ context.Context,
	_ db.GetAccountQuery, _ int64, built *db.AccountInfo) (*db.AccountInfo,
	error) {

	if o.ns == nil {
		return nil, db.ErrAccountNotFound
	}

	txmgrNs := o.tx.ReadBucket(wtxmgrNamespaceKey)

	balances, err := o.store.fetchAccountBalances(o.ns, txmgrNs, &o.scope)
	if err != nil {
		return nil, err
	}

	key := accountBalanceKey{
		scope:   o.scope,
		account: o.internalAccountNumber,
	}
	if pair, ok := balances[key]; ok {
		built.ConfirmedBalance = pair.confirmed
		built.UnconfirmedBalance = pair.unconfirmed
	}

	return built, nil
}

// loadAccountByNumber retrieves an account by already-resolved internal
// waddrmgr account number.
func (o *accountGetOps) loadAccountByNumber(
	accountNumber uint32) (*db.AccountInfo, error) {

	ns, scopedMgr, err := o.resolveAccountNamespaceAndManager()
	if err != nil {
		return nil, err
	}

	info, err := loadAccountInfo(
		ns, scopedMgr, accountNumber, o.store.addrStore.WatchOnly(),
	)
	if err != nil {
		return nil, err
	}

	o.ns = ns
	o.internalAccountNumber = accountNumber

	return info, nil
}

// resolveAccountNamespaceAndManager loads the account namespace bucket and
// scoped key manager for account reads.
func (o *accountGetOps) resolveAccountNamespaceAndManager() (
	walletdb.ReadBucket, waddrmgr.AccountStore, error) {

	ns := o.tx.ReadBucket(waddrmgr.NamespaceKey)
	if ns == nil {
		return nil, nil, db.ErrAccountNotFound
	}

	scopedMgr, err := o.store.addrStore.FetchScopedKeyManager(o.scope)
	if err != nil {
		return nil, nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	return ns, scopedMgr, nil
}

// sanitizeAccountNumber rejects legacy pseudo-account slots for number-based
// lookups. The legacy imported-address pseudo-account is still queryable by
// name, but it has no public account number.
func sanitizeAccountNumber(acctNum uint32) (uint32, error) {
	if acctNum == waddrmgr.ImportedAddrAccount {
		return 0, db.ErrAccountNotFound
	}

	return acctNum, nil
}

// effectiveAddrSchema resolves the per-account schema from the legacy
// waddrmgr override when present, otherwise falls back to the
// scope-level persisted schema the scoped manager reports. The
// persisted schema covers custom (non-default) scopes that
// db.ScopeAddrMap does not enumerate, so derived accounts under a
// custom scope still get the correct address types instead of
// failing with ErrUnknownKeyScope or silently picking the default
// BIP49-plus shape.
func effectiveAddrSchema(scopeSchema waddrmgr.ScopeAddrSchema,
	override *waddrmgr.ScopeAddrSchema) (db.ScopeAddrSchema, error) {

	source := scopeSchema
	if override != nil {
		source = *override
	}

	schema, err := db.ScopeAddrSchemaFromWaddrmgr(source)
	if err != nil {
		return db.ScopeAddrSchema{}, fmt.Errorf("convert "+
			"scope schema: %w", err)
	}

	return schema, nil
}

// resolveMasterFingerprintForAccount returns the master-key fingerprint for
// the account at props.AccountNumber. Derived accounts read side-bucket
// metadata and leave unannotated legacy rows nil for the wallet-layer override,
// while imported XPub accounts delegate to resolveImportedMasterFingerprint so
// explicit zero stays present, legacy native rows (zero included) stay
// known, and an omitted fingerprint stays nil.
func resolveMasterFingerprintForAccount(ns walletdb.ReadBucket,
	scope waddrmgr.KeyScope,
	props *waddrmgr.AccountProperties,
	accountIsImported bool) (*uint32, error) {

	var (
		fp  uint32
		ok  bool
		err error
	)
	if !accountIsImported {
		fp, ok, err = getAccountMasterFingerprint(
			ns, scope, props.AccountNumber,
		)
		if err != nil {
			return nil, fmt.Errorf("read master fingerprint: %w", err)
		}
	} else if props.AccountPubKey != nil {
		fp, ok, err = resolveImportedMasterFingerprint(
			ns, scope, props.AccountNumber,
			props.MasterKeyFingerprint,
		)
		if err != nil {
			return nil, err
		}
	}

	if ok {
		return &fp, nil
	}

	return nil, nil //nolint:nilnil // Absence triggers the wallet fallback.
}

// committedAccountProperties reads an account's waddrmgr properties with
// the name its snapshot holds. waddrmgr updates its cached account name inside
// the rename transaction, before that transaction commits, so the cache can
// hold a name this read's snapshot does not. Reading the name from the
// snapshot keeps a later lookup by that name on the same account.
func committedAccountProperties(ns walletdb.ReadBucket,
	scopedMgr waddrmgr.AccountStore,
	accountNumber uint32) (*waddrmgr.AccountProperties, error) {

	props, err := scopedMgr.AccountProperties(ns, accountNumber)
	if err != nil {
		return nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	if accountNumber == waddrmgr.ImportedAddrAccount {
		return props, nil
	}

	props.AccountName, err = scopedMgr.AccountName(ns, accountNumber)
	if err != nil {
		return nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	return props, nil
}

// resolveKVDBAccountNumber resolves the exported BIP44 account number for a
// kvdb account, recovering depth-3 hardened XPub origins when side metadata is
// absent.
func resolveKVDBAccountNumber(accountIsImported bool, knownNumber *uint32,
	props *waddrmgr.AccountProperties) *uint32 {

	if !accountIsImported {
		return &props.AccountNumber
	}

	if knownNumber != nil {
		return knownNumber
	}

	return importedAccountOriginNumber(props.AccountPubKey)
}

// importedAccountOriginNumber extracts the BIP44 hardened account index from a
// depth-3 imported extended public key.
func importedAccountOriginNumber(key *hdkeychain.ExtendedKey) *uint32 {
	if key == nil || key.Depth() != 3 ||
		key.ChildIndex() < hdkeychain.HardenedKeyStart {

		return nil
	}

	num := key.ChildIndex() - hdkeychain.HardenedKeyStart

	return &num
}

// loadAccountInfo materializes a db.AccountInfo from waddrmgr's
// AccountProperties + IsImportedAccount classifier.
func loadAccountInfo(ns walletdb.ReadBucket,
	scopedMgr waddrmgr.AccountStore, accountNumber uint32,
	walletWatchOnly bool) (*db.AccountInfo, error) {

	props, err := committedAccountProperties(ns, scopedMgr, accountNumber)
	if err != nil {
		return nil, err
	}

	return buildAccountInfo(
		ns, scopedMgr, accountNumber, props, walletWatchOnly,
	)
}

// loadAccountInfoUncached materializes a db.AccountInfo directly from ns
// without reading or populating waddrmgr's live account cache.
func loadAccountInfoUncached(ns walletdb.ReadBucket,
	scopedMgr waddrmgr.AccountStore, accountNumber uint32,
	walletWatchOnly bool) (*db.AccountInfo, error) {

	props, err := scopedMgr.AccountPropertiesUncached(ns, accountNumber)
	if err != nil {
		return nil, translateAccountErr(err, db.ErrAccountNotFound)
	}

	return buildAccountInfo(
		ns, scopedMgr, accountNumber, props, walletWatchOnly,
	)
}

// buildAccountInfo populates a db.AccountInfo from preloaded account
// properties and ns metadata.
func buildAccountInfo(ns walletdb.ReadBucket,
	scopedMgr waddrmgr.AccountStore, accountNumber uint32,
	props *waddrmgr.AccountProperties,
	walletWatchOnly bool) (*db.AccountInfo, error) {

	accountIsImported, err := scopedMgr.IsImportedAccount(
		ns, accountNumber,
	)
	if err != nil {
		return nil, fmt.Errorf("is imported account: %w", err)
	}

	scope := scopedMgr.Scope()

	var pubKey []byte
	if props.AccountPubKey != nil {
		pubKey = []byte(props.AccountPubKey.String())
	}

	// waddrmgr's account row layout does not carry a creation
	// timestamp, so kvdb keeps one in a side bucket. A missing
	// entry (for rows written before the side bucket existed)
	// returns time.Time{} as "unknown".
	createdAt, knownNumber, err := readAccountCreatedAt(
		ns, scope, accountNumber,
	)
	if err != nil {
		return nil, fmt.Errorf("read created-at: %w", err)
	}

	fingerprint, err := resolveMasterFingerprintForAccount(
		ns, scope, props, accountIsImported,
	)
	if err != nil {
		return nil, err
	}

	accountNumberForContract := resolveKVDBAccountNumber(
		accountIsImported, knownNumber, props,
	)

	addrSchema, err := effectiveAddrSchema(
		scopedMgr.AddrSchema(), props.AddrSchema,
	)
	if err != nil {
		return nil, err
	}

	// AccountID is the durable per-account store identity, distinct from
	// the maskable BIP44 AccountNumber. waddrmgr keys every account row by
	// its internal, scope-unique account number, so that number is kvdb's
	// stable row identity and is populated for both derived and imported
	// accounts. It never collides across accounts in a scope, so recovery
	// state can key its per-account maps on it without conflating an
	// imported account with a derived account that happens to share a BIP44
	// number.
	accountID := accountNumber

	return &db.AccountInfo{
		AccountID:        &accountID,
		AccountNumber:    accountNumberForContract,
		AccountName:      props.AccountName,
		IsImported:       accountIsImported,
		ExternalKeyCount: props.ExternalKeyCount,
		InternalKeyCount: props.InternalKeyCount,
		ImportedKeyCount: props.ImportedKeyCount,
		IsWatchOnly:      walletWatchOnly || accountIsImported,

		// The legacy account encoding has no per-account synchronization
		// policy, so every kvdb account truthfully reports the historical
		// chain-synchronized behavior.
		NoChainSync: false,
		KeyScope: db.KeyScope{
			Purpose: scope.Purpose,
			Coin:    scope.Coin,
		},
		AddrSchema:           addrSchema,
		PublicKey:            pubKey,
		MasterKeyFingerprint: fingerprint,
		CreatedAt:            createdAt,
	}, nil
}

// translateAccountErr maps waddrmgr account/scope not-found errors to their
// public db.* equivalents.
func translateAccountErr(err error, notFound error) error {
	if err == nil {
		return nil
	}

	switch {
	case waddrmgr.IsError(err, waddrmgr.ErrAccountNotFound),
		waddrmgr.IsError(err, waddrmgr.ErrScopeNotFound):

		return notFound
	}

	return fmt.Errorf("waddrmgr: %w", err)
}

// GetKeyScopeSchema reads the legacy scoped manager's authoritative schema;
// the single-wallet adapter does not use the SQL wallet identifier.
func (s *Store) GetKeyScopeSchema(ctx context.Context, _ uint32,
	scope db.KeyScope) (db.ScopeAddrSchema, error) {

	err := ctx.Err()
	if err != nil {
		return db.ScopeAddrSchema{}, err
	}

	mgr, err := s.addrStore.FetchScopedKeyManager(waddrmgr.KeyScope(scope))
	if err != nil {
		return db.ScopeAddrSchema{}, translateAccountErr(
			err, db.ErrKeyScopeNotFound,
		)
	}

	return db.ScopeAddrSchemaFromWaddrmgr(mgr.AddrSchema())
}
