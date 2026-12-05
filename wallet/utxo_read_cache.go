package wallet

import (
	"context"
	"math"
	"slices"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// maxUtxoSnapshotRows bounds the retained rows and their confirmed index.
const maxUtxoSnapshotRows = 16_384

// utxoSnapshotSource lets a Store report whether its owned rows can be reused.
type utxoSnapshotSource interface {
	// UtxoCacheVersion returns the current proof or empty if unavailable.
	UtxoCacheVersion(ctx context.Context) (string, error)

	// ListUTXOSnapshot returns reusable rows when its proof is nonempty.
	ListUTXOSnapshot(ctx context.Context,
		query db.ListUtxosQuery) ([]db.UtxoInfo, string, error)
}

// utxoSnapshot preserves Store order and indexes confirmed outputs.
type utxoSnapshot struct {
	version string
	rows    []db.UtxoInfo
	points  map[wire.OutPoint]int
}

// GetUtxo reuses a proven confirmed output. The handler translates the Store
// sentinel directly, so misses can bypass proof checks and error wrapping.
func (c *storeRuntimeCache) GetUtxo(ctx context.Context,
	query db.GetUtxoQuery) (*db.UtxoInfo, error) {

	if snapshot := c.utxos.Load(); snapshot != nil {
		i, ok := snapshot.points[query.OutPoint]
		if ok && c.currentUtxoSnapshot(ctx, snapshot) {
			info := cloneUtxoInfo(snapshot.rows[i])

			return &info, nil
		}
	}

	return c.store.GetUtxo(ctx, query)
}

// ListUTXOs reuses the standard confirmation range built by the Wallet
// handler. The normal Store path owns filtered reads and proof failures.
func (c *storeRuntimeCache) ListUTXOs(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, error) {

	if c.utxoSource == nil || *query.MinConfs != 0 ||
		*query.MaxConfs != math.MaxInt32 {

		return c.store.ListUTXOs(ctx, query)
	}

	snapshot := c.utxos.Load()
	if snapshot != nil && c.currentUtxoSnapshot(ctx, snapshot) {
		return cloneUtxoRows(snapshot.rows), nil
	}

	rows, version, err := c.utxoSource.ListUTXOSnapshot(ctx, query)
	if err != nil {
		return c.store.ListUTXOs(ctx, query)
	}

	if version == "" || len(rows) > maxUtxoSnapshotRows {
		return rows, nil
	}

	// The filling caller also needs detached rows if readers can reuse them.
	if c.utxos.CompareAndSwap(nil, newUtxoSnapshot(version, rows)) {
		rows = cloneUtxoRows(rows)
	}

	return rows, nil
}

// newUtxoSnapshot takes ownership of the ordered rows and indexes only
// confirmed outputs, since pending point and list visibility differs.
func newUtxoSnapshot(version string, rows []db.UtxoInfo) *utxoSnapshot {
	points := make(map[wire.OutPoint]int, len(rows))
	for i := range rows {
		if rows[i].Height != db.UnminedHeight {
			points[rows[i].OutPoint] = i
		}
	}

	return &utxoSnapshot{version: version, rows: rows, points: points}
}

// currentUtxoSnapshot accepts only the same proof that produced these rows.
func (c *storeRuntimeCache) currentUtxoSnapshot(ctx context.Context,
	snapshot *utxoSnapshot) bool {

	version, err := c.utxoSource.UtxoCacheVersion(ctx)
	if err == nil && version == snapshot.version {
		return true
	}

	// Another request can publish a replacement while the probe is running.
	c.utxos.CompareAndSwap(snapshot, nil)

	return false
}

// cloneUtxoRows detaches each mutable field before returning a listing.
func cloneUtxoRows(snapshot []db.UtxoInfo) []db.UtxoInfo {
	rows := make([]db.UtxoInfo, len(snapshot))
	for i := range snapshot {
		rows[i] = cloneUtxoInfo(snapshot[i])
	}

	return rows
}

// cloneUtxoInfo makes its script and spendability override caller-owned.
func cloneUtxoInfo(info db.UtxoInfo) db.UtxoInfo {
	info.PkScript = slices.Clone(info.PkScript)
	if info.Spendable != nil {
		spendable := *info.Spendable
		info.Spendable = &spendable
	}

	return info
}
