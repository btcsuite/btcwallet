package db

import (
	"bytes"
	"context"
	"fmt"
)

// AccountCounter is the next child index of one account branch after a
// write advanced it.
type AccountCounter struct {
	// AccountID is the account's row ID.
	AccountID int64

	// Internal selects the internal (change) branch instead of the
	// external one.
	Internal bool

	// Next is the branch's next child index.
	Next uint32
}

// AccountCounters collects the branch counters one transaction advances.
type AccountCounters []AccountCounter

// Record notes that the transaction moved the branch's next child index to
// next. Child indexes fit in uint32, so a larger value fails the write.
func (c *AccountCounters) Record(accountID int64, internal bool,
	next int64) error {

	value, err := Int64ToUint32(next)
	if err != nil {
		return fmt.Errorf("account %d counter: %w", accountID, err)
	}

	*c = append(*c, AccountCounter{
		AccountID: accountID,
		Internal:  internal,
		Next:      value,
	})

	return nil
}

// accountView holds one wallet's accounts, without balances, in the Store's
// list order. Readers copy accounts out under the cache read lock; writers
// change it only under the cache write lock.
type accountView struct {
	infos []AccountInfo

	// byName, byNumber and byRow index infos. byNumber holds only
	// derived accounts: an imported account's number is non-unique
	// origin metadata that can repeat a derived slot, so, as in SQL, a
	// lookup by number never reaches an imported account.
	byName   map[accountNameKey]int
	byNumber map[accountNumberKey]int
	byRow    map[int64]int
}

// accountNameKey identifies an account by its unique name in a key scope.
type accountNameKey struct {
	scope KeyScope
	name  string
}

// accountNumberKey identifies an account by its number in a key scope.
type accountNumberKey struct {
	scope  KeyScope
	number uint32
}

// newAccountView indexes infos, which the caller no longer uses.
func newAccountView(infos []AccountInfo) *accountView {
	view := &accountView{
		infos:    infos,
		byName:   make(map[accountNameKey]int, len(infos)),
		byNumber: make(map[accountNumberKey]int, len(infos)),
		byRow:    make(map[int64]int, len(infos)),
	}

	for i := range infos {
		info := &infos[i]
		view.byName[accountNameKey{
			scope: info.KeyScope,
			name:  info.AccountName,
		}] = i
		view.byRow[info.rowID] = i

		if !info.IsImported && info.AccountNumber != nil {
			view.byNumber[accountNumberKey{
				scope:  info.KeyScope,
				number: *info.AccountNumber,
			}] = i
		}
	}

	return view
}

// find returns the index of the account query selects.
func (v *accountView) find(query GetAccountQuery) (int, bool) {
	if query.AccountNumber != nil {
		i, ok := v.byNumber[accountNumberKey{
			scope:  query.Scope,
			number: *query.AccountNumber,
		}]

		return i, ok
	}

	i, ok := v.byName[accountNameKey{scope: query.Scope, name: *query.Name}]

	return i, ok
}

// filter returns the indexes of the accounts query lists, in list order.
func (v *accountView) filter(query ListAccountsQuery) []int {
	matched := make([]int, 0, len(v.infos))
	for i := range v.infos {
		if query.matches(&v.infos[i]) {
			matched = append(matched, i)
		}
	}

	return matched
}

// matches reports whether info passes the optional list filters.
func (query ListAccountsQuery) matches(info *AccountInfo) bool {
	if query.Scope != nil && info.KeyScope != *query.Scope {
		return false
	}

	if query.Name != nil && info.AccountName != *query.Name {
		return false
	}

	return !query.ChainSyncOnly || !info.NoChainSync
}

// advance raises one branch counter. Counters only grow, so a counter that
// is already higher was published by a write that committed later.
func (v *accountView) advance(counter AccountCounter) {
	i, ok := v.byRow[counter.AccountID]
	if !ok {
		return
	}

	info := &v.infos[i]
	if counter.Internal {
		info.InternalKeyCount = max(info.InternalKeyCount, counter.Next)
	} else {
		info.ExternalKeyCount = max(info.ExternalKeyCount, counter.Next)
	}
}

// keepCounters raises the counters of v to those of previous. A counter
// write does not wait for account writes, so it can commit after the
// replacing transaction read the accounts and before it committed.
func (v *accountView) keepCounters(previous *accountView) {
	for i := range v.infos {
		info := &v.infos[i]

		j, ok := previous.byRow[info.rowID]
		if !ok {
			continue
		}

		old := &previous.infos[j]
		info.ExternalKeyCount = max(
			info.ExternalKeyCount, old.ExternalKeyCount,
		)
		info.InternalKeyCount = max(
			info.InternalKeyCount, old.InternalKeyCount,
		)
	}
}

// applyAccounts publishes the update's account facts. Stale accounts stay
// stale: the write that made them stale may or may not have committed.
func (v *walletView) applyAccounts(update CacheUpdate) {
	if v.accountsStale {
		return
	}

	if update.accounts != nil {
		if v.accounts != nil {
			update.accounts.keepCounters(v.accounts)
		}

		v.accounts = update.accounts
	}

	if v.accounts == nil {
		return
	}

	for _, counter := range update.Counters {
		v.accounts.advance(counter)
	}
}

// GetAccount returns the account query selects, with its balance from the
// UTXO view unless the query skips it, or the not-found error of the account
// read contract. Fields and balance come from one committed state, except
// for stale accounts, which readAccounts loads from SQL. The result belongs
// to the caller.
func (c *Cache) GetAccount(ctx context.Context,
	query GetAccountQuery) (*AccountInfo, error) {

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	pick := func(view *accountView) []int {
		i, ok := view.find(query)
		if !ok {
			return nil
		}

		return []int{i}
	}

	infos, err := c.readAccounts(
		ctx, query.WalletID, !query.SkipBalance, pick,
	)
	if err != nil {
		return nil, fmt.Errorf("get account: %w", err)
	}

	if len(infos) == 0 {
		return nil, formatGetAccountNotFound(query)
	}

	return &infos[0], nil
}

// ListAccounts returns the accounts query selects in list order, with
// balances from the UTXO view unless the query skips them. Fields and
// balances come from one committed state, except for stale accounts, which
// readAccounts loads from SQL. The result belongs to the caller and is never
// nil.
func (c *Cache) ListAccounts(ctx context.Context,
	query ListAccountsQuery) ([]AccountInfo, error) {

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	infos, err := c.readAccounts(
		ctx, query.WalletID, !query.SkipBalance,
		func(view *accountView) []int { return view.filter(query) },
	)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}

	return infos, nil
}

// readAccounts returns copies of the wallet accounts pick selects, with
// balances when requested. Stale accounts are read from SQL and not cached;
// their balances are then attached from the current UTXO view under a
// separate read lock, so a write committing between the two reads can make
// the fields older or newer than the balance.
func (c *Cache) readAccounts(ctx context.Context, walletID uint32,
	withBalance bool, pick func(*accountView) []int) ([]AccountInfo,
	error) {

	infos, stale, err := c.readCachedAccounts(
		ctx, walletID, withBalance, pick,
	)
	if err != nil || !stale {
		return infos, err
	}

	loaded, err := c.loadAccounts(ctx, walletID)
	if err != nil {
		return nil, err
	}

	infos = copyAccounts(newAccountView(loaded), pick)
	if !withBalance {
		return infos, nil
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	view, err := c.readView(ctx, walletID)
	if err != nil {
		return nil, err
	}

	view.attachAccountBalances(infos)

	return infos, nil
}

// readCachedAccounts serves readAccounts from the view under one read lock.
// It reports stale accounts instead of reading them.
func (c *Cache) readCachedAccounts(ctx context.Context, walletID uint32,
	withBalance bool, pick func(*accountView) []int) ([]AccountInfo, bool,
	error) {

	c.mu.RLock()
	defer c.mu.RUnlock()

	err := c.readable(ctx)
	if err != nil {
		return nil, false, err
	}

	// An unavailable UTXO view fails a balance read even when no account
	// matches, so an empty result cannot hide a lost commit.
	if withBalance && c.utxoUnavailable.Load() {
		return nil, false, ErrUtxoCacheUnavailable
	}

	view := c.wallets[walletID]
	if c.accountsStale || (view != nil && view.accountsStale) {
		return nil, true, nil
	}

	// A wallet without a view has no accounts.
	if view == nil || view.accounts == nil {
		return []AccountInfo{}, false, nil
	}

	infos := copyAccounts(view.accounts, pick)
	if withBalance {
		view.attachAccountBalances(infos)
	}

	return infos, false, nil
}

// copyAccounts returns caller-owned copies of the accounts pick selects.
func copyAccounts(view *accountView,
	pick func(*accountView) []int) []AccountInfo {

	picked := pick(view)

	infos := make([]AccountInfo, len(picked))
	for i, j := range picked {
		infos[i] = view.infos[j].clone()
	}

	return infos
}

// clone returns a copy that shares no pointer or slice with a.
func (a *AccountInfo) clone() AccountInfo {
	info := *a
	info.AccountID = clonePointer(a.AccountID)
	info.AccountNumber = clonePointer(a.AccountNumber)
	info.MasterKeyFingerprint = clonePointer(a.MasterKeyFingerprint)
	info.PublicKey = bytes.Clone(a.PublicKey)

	return info
}

// clonePointer returns a new pointer to a copy of *p, or nil.
func clonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}

	v := *p

	return &v
}
