package db

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/wire/v2"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"golang.org/x/sync/semaphore"
)

// UtxoCache stores the complete committed UTXO view for a native SQL Store.
type UtxoCache struct {
	mu      sync.RWMutex
	wallets map[uint32]*walletUtxoView
	err     error
}

// walletUtxoView keeps the same writer gate across view replacements.
type walletUtxoView struct {
	writer *semaphore.Weighted
	rows   []UtxoCacheRow
	points map[wire.OutPoint]int
	tip    sql.NullInt64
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
}

// GetUtxo returns a copy of one output, including credits from pending
// transactions.
func (c *UtxoCache) GetUtxo(ctx context.Context, query GetUtxoQuery,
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
			info.PkScript = slices.Clone(info.PkScript)

			return info, nil
		}
	}

	return nil, fmt.Errorf("utxo %s: %w", query.OutPoint, ErrUtxoNotFound)
}

// readView checks cancellation after the read lock, which may wait for a
// native commit to finish. The caller holds the cache lock.
func (c *UtxoCache) readView(ctx context.Context, walletID uint32) (
	*walletUtxoView, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	return c.wallets[walletID], c.err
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

// UtxoUpdate carries facts observed inside the native SQL transaction. A
// non-nil Rows slice replaces the view, including its possibly absent tip.
type UtxoUpdate struct {
	// NewWalletID identifies a newly committed wallet and its empty view.
	NewWalletID uint32
	Rows        []UtxoCacheRow        // Non-nil replaces the cached rows.
	points      map[wire.OutPoint]int // Outpoint index prepared from Rows.
	Tip         sql.NullInt64         // Null deltas keep the current tip.
	Leases      []LeasedOutput        // Leases acquired or renewed here.
	Released    *wire.OutPoint        // Outpoint whose lease was removed.
	ExpiredBy   time.Time             // Cutoff for dropping expired leases.
}

// prepareRows establishes Store order and indexes the same rows for point
// reads. The caller still owns this replacement exclusively.
func (u *UtxoUpdate) prepareRows() {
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
		u.points[u.Rows[i].Info.OutPoint] = i
	}
}

// Close invalidates the read view and releases its rows before SQL teardown.
func (c *UtxoCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.err = dbruntime.ErrStoreUnhealthy
	c.wallets = nil
}
