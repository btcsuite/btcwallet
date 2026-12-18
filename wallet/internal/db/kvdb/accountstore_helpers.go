package kvdb

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
)

var (
	// errScopedMgrUninitialized is returned by the
	// CreateDerivedAccount ops adapter when an EnsureScope step has
	// not yet cached the scoped manager.
	errScopedMgrUninitialized = errors.New(
		"kvdb: scoped manager not initialized",
	)

	// errImportedAccountWithPriv is returned by CreateImportedAccount
	// when a spendable wallet tries to import an account with private
	// key material; waddrmgr's accountWatchOnly row has no priv-key
	// column.
	errImportedAccountWithPriv = errors.New(
		"kvdb: imported accounts with private key material are not " +
			"supported on waddrmgr-backed wallets",
	)
	// errNoDefaultSchema is returned when a scope import targets a
	// KeyScope without a registered default address schema.
	errNoDefaultSchema = errors.New(
		"kvdb: no default schema for scope",
	)

	// errScopedAccountDeriverUnsupported is returned when a mocked or
	// alternate scoped manager does not provide kvdb's native derivation
	// fallback.
	errScopedAccountDeriverUnsupported = errors.New(
		"kvdb: scoped account derivation unsupported",
	)
)

// accountBalanceKey identifies one (scope, account) bucket within the
// computed-balances map returned by fetchAccountBalances.
type accountBalanceKey struct {
	scope   waddrmgr.KeyScope
	account uint32
}

// accountBalancePair holds the confirmed/unconfirmed total for one
// account computed from the unspent-outputs walk.
type accountBalancePair struct {
	confirmed   btcutil.Amount
	unconfirmed btcutil.Amount
}

// fetchAccountBalances walks the wallet's unspent outputs once and
// returns confirmed/unconfirmed totals keyed by (scope, account).
// When scopeFilter is non-nil only outputs owned by that scope are
// accumulated.
func (s *Store) fetchAccountBalances(addrmgrNs,
	txmgrNs walletdb.ReadBucket,
	scopeFilter *waddrmgr.KeyScope) (
	map[accountBalanceKey]accountBalancePair, error) {

	balances := make(map[accountBalanceKey]accountBalancePair)

	err := s.walkAccountUTXOs(
		addrmgrNs, txmgrNs,
		func(key accountBalanceKey, amount btcutil.Amount,
			isConfirmed bool) {

			if scopeFilter != nil && *scopeFilter != key.scope {
				return
			}

			pair := balances[key]
			if isConfirmed {
				pair.confirmed += amount
			} else {
				pair.unconfirmed += amount
			}

			balances[key] = pair
		},
	)
	if err != nil {
		return nil, err
	}

	return balances, nil
}

// walkAccountUTXOs iterates the wallet's unspent outputs, resolves
// each to its owning (scope, account), and invokes fn for every
// output that maps to a wallet-managed address. Outputs whose script
// does not extract to a recognized address, or that the address
// manager cannot map to an account, are skipped.
func (s *Store) walkAccountUTXOs(addrmgrNs,
	txmgrNs walletdb.ReadBucket,
	fn func(key accountBalanceKey, amount btcutil.Amount,
		isConfirmed bool)) error {

	if s.txStore == nil || txmgrNs == nil {
		return nil
	}

	syncBlock := s.addrStore.SyncedTo()
	chainParams := s.addrStore.ChainParams()

	unspent, err := s.txStore.UnspentOutputsIncludingLocked(txmgrNs)
	if err != nil {
		return fmt.Errorf("unspent outputs: %w", err)
	}

	// Account totals share the wallet's safe-sum rule; incompatible branches
	// remain discoverable but cannot contribute independent change balances.
	conflicted, err := s.unminedConflictSet(txmgrNs, unspent)
	if err != nil {
		return err
	}

	for i := range unspent {
		output := &unspent[i]
		if _, excluded := conflicted[output.Hash]; excluded {
			continue
		}

		owner, err := s.resolveAccountForCredit(
			addrmgrNs, output, chainParams,
		)
		if err != nil {
			continue
		}

		key := accountBalanceKey{
			scope:   owner.acctStore.Scope(),
			account: owner.acctNum,
		}

		isConfirmed := output.Height > 0 &&
			output.Height <= syncBlock.Height

		fn(key, output.Amount, isConfirmed)
	}

	return nil
}

// attachAccountBalances merges per-account confirmed/unconfirmed
// totals back into the AccountInfo slice. Accounts that produced no
// unspent outputs retain their zero balance.
func attachAccountBalances(accounts []db.AccountInfo,
	internalNumbers []uint32,
	balances map[accountBalanceKey]accountBalancePair) {

	for i := range accounts {
		info := &accounts[i]
		// Key by the waddrmgr internal account number, NOT
		// info.AccountNumber. Imported AccountInfo values expose a nil
		// AccountNumber, while kvdb balance rows remain keyed by the original
		// waddrmgr number. collectScopedAccounts preserves that internal
		// number in a parallel slice for this merge step.
		key := accountBalanceKey{
			scope: waddrmgr.KeyScope{
				Purpose: info.KeyScope.Purpose,
				Coin:    info.KeyScope.Coin,
			},
			account: internalNumbers[i],
		}

		pair := balances[key]
		info.ConfirmedBalance = pair.confirmed
		info.UnconfirmedBalance = pair.unconfirmed
	}
}

// collectAllAccounts walks every active scoped key manager inside ns and
// returns committed accounts paired with their internal waddrmgr slot numbers.
func collectAllAccounts(ns walletdb.ReadBucket,
	mgr waddrmgr.AddrStore) ([]db.AccountInfo, []uint32, error) {

	var (
		accounts []db.AccountInfo
		numbers  []uint32
	)
	for _, scopedMgr := range mgr.ActiveScopedKeyManagers() {
		err := collectScopedAccounts(
			ns, scopedMgr, db.ListAccountsQuery{}, mgr.WatchOnly(),
			&accounts, &numbers,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("list account identities: %w",
				err)
		}
	}

	return accounts, numbers, nil
}

// checkAccountIdentity reads effective account schemas inside the walletdb
// write before cache publication, delegating to kvdbAccountIdentityIndex as
// the single canonical owner of KVDB name, slot, and XPub admission rules.
func checkAccountIdentity(ns walletdb.ReadBucket, mgr waddrmgr.AddrStore,
	candidate db.AccountInfo) error {

	idx, err := newKVDBAccountIdentityIndex(ns, mgr)
	if err != nil {
		return err
	}

	return idx.check(candidate)
}

// kvdbAccountNameKey indexes an account name within one key scope.
type kvdbAccountNameKey struct {
	scope db.KeyScope
	name  string
}

// kvdbAccountSlotKey indexes an internal waddrmgr slot within one key scope.
type kvdbAccountSlotKey struct {
	scope  db.KeyScope
	number uint32
}

// kvdbAccountIdentityIndex indexes committed and pending KVDB accounts in
// memory so batch account creation checks name, slot, and XPub identity
// uniqueness in O(1) per entry instead of rescanning every account per item.
type kvdbAccountIdentityIndex struct {
	names map[kvdbAccountNameKey]struct{}
	slots map[kvdbAccountSlotKey]struct{}
	xpubs map[string][]db.ScopeAddrSchema
}

// newKVDBAccountIdentityIndex collects all existing KVDB accounts once and
// builds an in-memory uniqueness index.
func newKVDBAccountIdentityIndex(ns walletdb.ReadBucket,
	mgr waddrmgr.AddrStore) (*kvdbAccountIdentityIndex, error) {

	accounts, numbers, err := collectAllAccounts(ns, mgr)
	if err != nil {
		return nil, err
	}

	idx := &kvdbAccountIdentityIndex{
		names: make(map[kvdbAccountNameKey]struct{}, len(accounts)),
		slots: make(map[kvdbAccountSlotKey]struct{}, len(accounts)),
		xpubs: make(map[string][]db.ScopeAddrSchema, len(accounts)),
	}
	for i, acct := range accounts {
		idx.add(acct, numbers[i])
	}

	return idx, nil
}

// check verifies candidate against all indexed accounts using the same
// precedence as checkAccountIdentity: name, exact KVDB slot, then XPub
// identity overlap.
func (idx *kvdbAccountIdentityIndex) check(candidate db.AccountInfo) error {
	nameKey := kvdbAccountNameKey{
		scope: candidate.KeyScope,
		name:  candidate.AccountName,
	}
	if _, exists := idx.names[nameKey]; exists {
		return db.ErrAccountNameConflict
	}

	if candidate.AccountNumber != nil {
		slotKey := kvdbAccountSlotKey{
			scope:  candidate.KeyScope,
			number: *candidate.AccountNumber,
		}
		if _, exists := idx.slots[slotKey]; exists {
			return db.ErrAccountNumberConflict
		}
	}

	// Opaque or non-XPub serialized keys produce an empty payload and
	// must stay excluded from identity matching so unrelated accounts
	// cannot collide under one empty map key.
	payload := string(db.AccountXPubPayload(candidate.PublicKey))
	if payload == "" {
		return nil
	}

	for _, existingSchema := range idx.xpubs[payload] {
		if db.AccountSchemasOverlap(
			candidate.AddrSchema, existingSchema,
		) {

			return db.ErrAccountIdentityCollision
		}
	}

	return nil
}

// add registers a validated or inserted account and its internal waddrmgr
// slot number into the index for subsequent batch entries.
func (idx *kvdbAccountIdentityIndex) add(acct db.AccountInfo,
	internalNumber uint32) {

	idx.names[kvdbAccountNameKey{
		scope: acct.KeyScope,
		name:  acct.AccountName,
	}] = struct{}{}
	idx.slots[kvdbAccountSlotKey{
		scope:  acct.KeyScope,
		number: internalNumber,
	}] = struct{}{}

	if payload := string(db.AccountXPubPayload(acct.PublicKey)); payload != "" {
		idx.xpubs[payload] = append(idx.xpubs[payload], acct.AddrSchema)
	}
}
