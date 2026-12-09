package db

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"golang.org/x/sync/semaphore"
)

// ErrUtxoCacheUnavailable requires reopening the Store after a lost commit.
var ErrUtxoCacheUnavailable = errors.New("utxo cache unavailable: reopen store")

// Cache stores the complete committed UTXO view for a native SQL Store.
type Cache struct {
	mu      sync.RWMutex
	wallets map[uint32]*walletView
	err     error
}

// walletView keeps the same writer gate across view replacements.
type walletView struct {
	writer   *semaphore.Weighted
	rows     []UtxoCacheRow
	points   map[wire.OutPoint]int
	tip      sql.NullInt64
	balances accountBalances
}

// UtxoCacheRow retains the SQL facts used by point and list reads.
type UtxoCacheRow struct {
	Info      UtxoInfo      // Result fields before tip and lock enrichment.
	Published bool          // Allows this credit to appear in listings.
	Confirmed bool          // The creator has a persisted block height.
	HasScope  bool          // Info.KeyScope can be used to match a filter.
	Account   sql.NullInt64 // Account number for the number filter, if set.
	HasLease  bool          // A lease row exists for this credit.
	ExpiresAt sql.NullTime  // Deadline for a lease that can expire.

	// BalanceAccount is the account row whose balance counts this credit.
	// It is unset for raw imports, which account balances exclude.
	BalanceAccount sql.NullInt64
}

// SetAddress resolves the joined scope and custody fields shared by the two
// SQL row decoders. Invalid persisted ownership aborts preparation.
func (r *UtxoCacheRow) SetAddress(shape UtxoAddressShape, typeID int64,
	purpose, coinType sql.NullInt64, rawWatchOnly bool) error {

	err := ValidateUtxoAddressShape(shape)
	if err != nil {
		return err
	}

	// Validation guarantees that only an HD child has an account, and that
	// its account has the path SQL required, so raw imports stay unset.
	r.BalanceAccount = shape.AccountID

	r.Info.AddrType, err = IDToAddressType(typeID)
	if err != nil {
		return fmt.Errorf("addr type: %w", err)
	}

	r.Info.KeyScope, r.HasScope, err = KeyScopeFromNullIDs(purpose, coinType)
	if err != nil {
		return fmt.Errorf("key scope: %w", err)
	}

	if shape.IsDerived && !r.HasScope {
		return fmt.Errorf("key scope: %w", ErrInvalidListAddressesQuery)
	}

	// Imported XPub children share the HD derived address shape, so numeric
	// filtering must check both address shape and owning account provenance
	// to avoid mapping external origins onto local derived slots.
	if shape.IsDerived && shape.AccountIsDerived.Bool {
		r.Account = shape.AccountNumber
	}

	r.Info.Spendable = shape.SpendabilityOverride()
	if rawWatchOnly {
		spendable := false
		r.Info.Spendable = &spendable
	}

	return nil
}

// Load hydrates the cache before the Store can admit reads and writes.
func (c *Cache) Load(ctx context.Context,
	wallets func(context.Context,
		ListWalletsQuery) iter.Seq2[WalletInfo, error],
	load func(context.Context, uint32) (CacheUpdate, error)) error {

	// Iterate in bounded pages, keeping the existing Store's wallet ordering.
	const walletPageSize = 100

	req, err := page.NewRequest[uint32](walletPageSize)
	if err != nil {
		return err
	}

	c.wallets = make(map[uint32]*walletView)
	for info, err := range wallets(ctx, ListWalletsQuery{Page: req}) {
		if err != nil {
			return err
		}

		update, err := load(ctx, info.ID)
		if err != nil {
			return fmt.Errorf("load utxos for wallet %d: %w", info.ID, err)
		}

		update.prepareRows()
		c.wallets[info.ID] = &walletView{
			writer:   semaphore.NewWeighted(1),
			rows:     update.Rows,
			points:   update.points,
			tip:      update.Tip,
			balances: update.balances,
		}
	}

	return nil
}

// GetUtxo returns a copy of one output, including credits from pending
// transactions.
func (c *Cache) GetUtxo(ctx context.Context, query GetUtxoQuery,
	now time.Time) (*UtxoInfo, error) {

	c.mu.RLock()
	defer c.mu.RUnlock()

	view, err := c.readView(ctx, query.WalletID)
	if err != nil {
		return nil, fmt.Errorf("get utxo: %w", err)
	}

	if view != nil {
		i, ok := view.points[query.OutPoint]
		if ok {
			info := new(UtxoInfo)
			view.rows[i].copyUtxoInfo(info, view.tip, now)
			info.setOutputScript(slices.Clone(info.PkScript))

			return info, nil
		}
	}

	return nil, fmt.Errorf("utxo %s: %w", query.OutPoint, ErrUtxoNotFound)
}

// attachAccountBalances sets each account's balance from the view's totals.
// A wallet without a view and an account without counted credits both get
// zero.
func (v *walletView) attachAccountBalances(infos []AccountInfo) {
	for i := range infos {
		var balance accountBalance
		if v != nil {
			balance = v.balances.byAccount[infos[i].rowID]
		}

		infos[i].ConfirmedBalance = balance.confirmed
		infos[i].UnconfirmedBalance = balance.unconfirmed
	}
}

// accountBalance holds one account's totals.
type accountBalance struct {
	confirmed   btcutil.Amount
	unconfirmed btcutil.Amount
}

// accountBalances holds each account's totals for one set of rows and tip.
type accountBalances struct {
	byAccount map[int64]accountBalance

	// highest is the greatest block height among the counted confirmed
	// credits. A tip change at or above it cannot move a credit between
	// the confirmed and unconfirmed totals.
	highest sql.NullInt64
}

// totalAccountBalances totals each account's credits under the rules of the
// former SQL aggregate. The view already holds only eligible, unclaimed
// credits; unmined credits in a conflicting branch are excluded, and a
// credit is confirmed only at or below the wallet tip.
func totalAccountBalances(rows []UtxoCacheRow,
	tip sql.NullInt64) accountBalances {

	totals := accountBalances{byAccount: make(map[int64]accountBalance)}
	for i := range rows {
		row := &rows[i]
		if !row.BalanceAccount.Valid {
			continue
		}

		if !row.Confirmed && row.Info.HasConflictingTx {
			continue
		}

		id := row.BalanceAccount.Int64
		balance := totals.byAccount[id]
		height := int64(row.Info.Height)

		if row.Confirmed {
			totals.highest = sql.NullInt64{
				Int64: max(totals.highest.Int64, height),
				Valid: true,
			}
		}

		if row.Confirmed && tip.Valid && height <= tip.Int64 {
			balance.confirmed += row.Info.Amount
		} else {
			balance.unconfirmed += row.Info.Amount
		}

		totals.byAccount[id] = balance
	}

	return totals
}

// ListUTXOs returns published outputs matching the validated Store query.
func (c *Cache) ListUTXOs(ctx context.Context, query ListUtxosQuery,
	now time.Time) ([]UtxoInfo, error) {

	c.mu.RLock()
	defer c.mu.RUnlock()

	view, err := c.readView(ctx, query.WalletID)
	if err != nil {
		return nil, fmt.Errorf("list utxos: %w", err)
	}

	if view == nil {
		return []UtxoInfo{}, nil
	}

	// Fill each matching slot in order to avoid copying a completed row
	// again. The read lock keeps its tip and lease fields consistent.
	var scripts []byte

	utxos := make([]UtxoInfo, len(view.rows))
	matched := 0

	for i := range view.rows {
		row := &view.rows[i]
		if !row.matches(query, view.tip) {
			continue
		}

		info := &utxos[matched]
		row.copyUtxoInfo(info, view.tip, now)

		size := len(info.PkScript)
		if size > len(scripts) {
			// Share at most 4 KiB across results so retaining one
			// script cannot pin a wallet-sized allocation. A larger
			// script gets its own buffer.
			const blockSize = 4096

			count := min(len(view.rows)-i, max(1, blockSize/size))
			scripts = make([]byte, size*count)
		}

		// Limit capacity so appending cannot overwrite a neighboring
		// result. Clone empty scripts to preserve their nilness.
		if size > 0 {
			copy(scripts, info.PkScript)
			info.setOutputScript(scripts[:size:size])
			scripts = scripts[size:]
		} else {
			info.setOutputScript(slices.Clone(info.PkScript))
		}

		matched++
	}

	return utxos[:matched], nil
}

// readView checks cancellation after the read lock, which may wait for a
// native commit to finish. The caller holds the cache lock.
func (c *Cache) readView(ctx context.Context, walletID uint32) (
	*walletView, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	return c.wallets[walletID], c.err
}

// matches selects published credits under the caller's scope and filters.
func (r *UtxoCacheRow) matches(q ListUtxosQuery, tip sql.NullInt64) bool {
	if !r.Published {
		return false
	}

	if q.Scope != nil && (!r.HasScope || r.Info.KeyScope != *q.Scope) {
		return false
	}

	if q.Account != nil &&
		(!r.Account.Valid || r.Account.Int64 != int64(*q.Account)) {

		return false
	}

	if q.AccountName != nil &&
		r.Info.AccountName != *q.AccountName {

		return false
	}

	return r.matchesConfirmations(q, tip)
}

// matchesConfirmations mirrors SQL's NULL, unmined and bounded-tip cases.
func (r *UtxoCacheRow) matchesConfirmations(q ListUtxosQuery,
	tip sql.NullInt64) bool {

	var minimum int64
	if q.MinConfs != nil {
		minimum = int64(*q.MinConfs)
	}

	if minimum == 0 && q.MaxConfs == nil {
		return true
	}

	// Unmined credits have zero confirmations even before a wallet has
	// a tip. Confirmed credits preserve SQL's NULL comparison behavior.
	var confirmations int64
	if r.Confirmed {
		height := int64(r.Info.Height)
		if !tip.Valid || height > tip.Int64 {
			return false
		}

		confirmations = tip.Int64 - height + 1
	}

	if confirmations < minimum {
		return false
	}

	return q.MaxConfs == nil || confirmations <= int64(*q.MaxConfs)
}

// copyUtxoInfo fills the result with current lease, tip and custody facts.
// Each reader copies the script into its own result storage.
func (r *UtxoCacheRow) copyUtxoInfo(info *UtxoInfo, tip sql.NullInt64,
	now time.Time) {

	*info = r.Info
	info.SyncedHeight = DecodeSyncedHeight(tip.Valid, tip.Int64)
	info.IsLocked = r.HasLease && !r.leaseExpired(now)

	if info.Spendable != nil {
		spendable := *info.Spendable
		info.Spendable = &spendable
	}
}

// leaseExpired uses the deadline comparison shared by reads and lease cleanup.
func (r *UtxoCacheRow) leaseExpired(now time.Time) bool {
	return r.ExpiresAt.Valid && !r.ExpiresAt.Time.After(now)
}

// CacheUpdate carries facts observed inside the native SQL transaction. A
// non-nil Rows slice replaces the view, including its possibly absent tip.
type CacheUpdate struct {
	// NewWalletID identifies a newly committed wallet and its empty view.
	NewWalletID uint32
	Rows        []UtxoCacheRow        // Non-nil replaces the cached rows.
	points      map[wire.OutPoint]int // Outpoint index prepared from Rows.
	Tip         sql.NullInt64         // Null deltas keep the current tip.
	Leases      []LeasedOutput        // Leases acquired or renewed here.
	Released    *wire.OutPoint        // Outpoint whose lease was removed.
	ExpiredBy   time.Time             // Cutoff for dropping expired leases.

	// balances holds account totals prepared from Rows at Tip.
	balances accountBalances
}

// prepareRows establishes Store order and indexes the same rows for point
// reads. The caller still owns this replacement exclusively.
func (u *CacheUpdate) prepareRows() {
	// Metadata-only writes and empty replacements need no point index.
	if len(u.Rows) == 0 {
		return
	}

	slices.SortFunc(u.Rows, func(a, b UtxoCacheRow) int {
		if order := cmp.Compare(a.Info.Amount, b.Info.Amount); order != 0 {
			return order
		}

		return compareOutPoints(a.Info.OutPoint, b.Info.OutPoint)
	})

	u.points = make(map[wire.OutPoint]int, len(u.Rows))
	for i := range u.Rows {
		info := &u.Rows[i].Info
		info.prepareAddress()
		u.points[info.OutPoint] = i
	}

	// Total the replacement rows before taking the shared commit lock.
	u.balances = totalAccountBalances(u.Rows, u.Tip)
}

// prepareAddress extracts the first script destination while the replacement
// row is private. Only raw destination bytes survive, so the parser's network
// is immaterial. Leave scripts without a destination on the read-time path.
func (u *UtxoInfo) prepareAddress() {
	class, addrs, _, err := txscript.ExtractPkScriptAddrs(
		u.PkScript, &chaincfg.MainNetParams,
	)
	if err == nil && len(addrs) > 0 {
		u.addressClass = class
		u.addressPayload = addrs[0].ScriptAddress()
	}
}

// setOutputScript attaches the result's owned script. The three witness
// constructors retain the trailing program, so point them into that same copy.
func (u *UtxoInfo) setOutputScript(script []byte) {
	u.PkScript = script
	if u.addressClass == txscript.WitnessV0PubKeyHashTy ||
		u.addressClass == txscript.WitnessV0ScriptHashTy ||
		u.addressClass == txscript.WitnessV1TaprootTy {

		u.addressPayload = script[len(script)-len(u.addressPayload):]
	}
}

// OutputAddress returns the first output destination for the caller's network,
// or nil if the script has none. The returned address belongs to the caller.
func (u *UtxoInfo) OutputAddress(net *chaincfg.Params) (address.Address,
	error) {

	var (
		addr address.Address
		err  error
	)

	// Hash constructors copy their input. Witness programs already belong
	// to this result and can be passed to their constructors directly.
	switch u.addressClass {
	case txscript.PubKeyHashTy:
		addr, err = address.NewAddressPubKeyHash(u.addressPayload, net)
	case txscript.ScriptHashTy:
		addr, err = address.NewAddressScriptHashFromHash(u.addressPayload, net)
	case txscript.WitnessV0PubKeyHashTy:
		addr, err = address.NewAddressWitnessPubKeyHash(u.addressPayload, net)
	case txscript.WitnessV0ScriptHashTy:
		addr, err = address.NewAddressWitnessScriptHash(u.addressPayload, net)
	case txscript.WitnessV1TaprootTy:
		addr, err = address.NewAddressTaproot(u.addressPayload, net)
	case txscript.PayToAnchorTy:
		addr, err = address.NewAddressPayToAnchor(net)
	case txscript.PubKeyTy, txscript.MultiSigTy:
		addr, err = address.NewAddressPubKey(u.addressPayload, net)
	case txscript.NonStandardTy, txscript.NullDataTy,
		txscript.WitnessUnknownTy:

		// KVDB supplies only the original script. Keep its first
		// destination selection for rows without a cached address.
		var addrs []address.Address

		_, addrs, _, err = txscript.ExtractPkScriptAddrs(u.PkScript, net)
		if len(addrs) > 0 {
			addr = addrs[0]
		}
	}

	return addr, err
}

// WriteWithCache orders same-wallet writes before they begin and publishes
// the prepared update under the native commit lock. A nil walletID is used by
// CreateWallet, whose ID comes from the transaction.
func WriteWithCache[Tx, Q any](ctx context.Context, cache *Cache,
	walletID *uint32, hooks dbruntime.WriteHooks,
	ops dbruntime.WriteTxOps[Tx, Q],
	prepare func(Q) (CacheUpdate, error)) error {

	cache.mu.RLock()

	var wallet *walletView
	if walletID != nil {
		wallet = cache.wallets[*walletID]
	}

	err := cache.err
	cache.mu.RUnlock()

	if err != nil {
		return err
	}

	// Enter before Begin so a waiting PostgreSQL writer cannot take an
	// older snapshot, then keep the gate through commit or rollback.
	if wallet != nil {
		err := wallet.writer.Acquire(ctx, 1)
		if err != nil {
			return err
		}
		defer wallet.writer.Release(1)
	}

	// Reuse the native transaction runner and publish through its commit hook.
	commit := ops.Commit

	var update CacheUpdate

	ops.Commit = func(tx Tx) error {
		// Order the prepared rows before taking the shared commit lock.
		update.prepareRows()

		return cache.commit(ctx, walletID, wallet, update, func() error {
			return commit(tx)
		})
	}

	_, err = dbruntime.Write(ctx, hooks, ops, func(q Q) (struct{}, error) {
		var err error

		update, err = prepare(q)

		return struct{}{}, err
	})

	return err
}

// commit keeps readers behind both the durable commit and the corresponding
// memory change. A definite rollback leaves the previous view in place.
func (c *Cache) commit(ctx context.Context, walletID *uint32,
	wallet *walletView, update CacheUpdate, commit func() error) error {

	c.mu.Lock()
	defer c.mu.Unlock()

	// Another wallet may have disabled the cache while this write ran.
	if c.err != nil {
		return c.err
	}

	err := ctx.Err()
	if err != nil {
		return err
	}

	if walletID != nil && wallet == nil && c.wallets[*walletID] != nil {
		// A caller can supply an ID still being created. Reject a write
		// that saw the new row from a transaction without its writer gate.
		return fmt.Errorf("admit utxo write for wallet %d: %w",
			*walletID, ErrWalletNotFound)
	}

	err = commit()
	if errors.Is(err, dbruntime.ErrAmbiguousTxCommit) {
		c.err = ErrUtxoCacheUnavailable
	}

	if err == nil {
		if walletID == nil {
			c.wallets[update.NewWalletID] = &walletView{
				writer: semaphore.NewWeighted(1),
			}
		} else if wallet != nil {
			wallet.apply(update)
		}
	}

	return err
}

// apply reconciles facts already persisted by the committing transaction.
func (v *walletView) apply(update CacheUpdate) {
	if update.Rows != nil {
		v.rows = update.Rows
		v.points = update.points
		v.tip = update.Tip
		v.balances = update.balances

		return
	}

	v.advanceTip(update.Tip)

	// A physical lease may concern a credit hidden by an eligible claimant.
	// Its persisted lease will be loaded if a later graph change exposes it.
	for _, lease := range update.Leases {
		if i, ok := v.points[lease.OutPoint]; ok {
			row := &v.rows[i]
			row.HasLease = true
			row.ExpiresAt = sql.NullTime{
				Time:  lease.Expiration,
				Valid: !lease.NoExpiry,
			}
		}
	}

	if update.Released != nil {
		if i, ok := v.points[*update.Released]; ok {
			row := &v.rows[i]
			row.HasLease = false
			row.ExpiresAt = sql.NullTime{}
		}
	}

	if !update.ExpiredBy.IsZero() {
		for i := range v.rows {
			row := &v.rows[i]
			if row.leaseExpired(update.ExpiredBy) {
				row.HasLease = false
				row.ExpiresAt = sql.NullTime{}
			}
		}
	}
}

// advanceTip applies a tip-only change. Account totals are recomputed only
// when a confirmed credit lies above the lower of the two tips, since no other
// credit can change between unconfirmed and confirmed. This keeps the scan,
// which runs under the commit lock, out of tip-only writes that cannot change
// a balance.
func (v *walletView) advanceTip(tip sql.NullInt64) {
	if !tip.Valid || tip == v.tip {
		return
	}

	previous := v.tip
	v.tip = tip

	highest := v.balances.highest
	if !highest.Valid {
		return
	}

	if previous.Valid && highest.Int64 <= min(previous.Int64, tip.Int64) {
		return
	}

	v.balances = totalAccountBalances(v.rows, v.tip)
}

// Close invalidates the read view and releases its rows before SQL teardown.
func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.err = dbruntime.ErrStoreUnhealthy
	c.wallets = nil
}
