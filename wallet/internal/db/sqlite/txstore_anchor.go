package sqlite

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// settleTxGraph finishes a transaction-graph write inside its transaction: it
// deletes the foreign rows whose anchor the write ended, then loads the
// wallet's coin view for the cache. Every write that changes the graph ends
// here, so none can leave a foreign row the watch set cannot see confirm.
func (s *Store) settleTxGraph(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32) (db.CacheUpdate, error) {

	err := deleteUnanchoredForeignTxns(ctx, qtx, walletID)
	if err != nil {
		return db.CacheUpdate{}, err
	}

	return s.loadUtxoView(ctx, qtx, walletID)
}

// deleteUnanchoredForeignTxns deletes the wallet's unmined foreign rows whose
// anchor has ended. A foreign row creates no credit and spends none, so the
// watch set covers its inputs only while it is on the owned branch or shares
// an input with a row there. Every transaction-graph write calls this in its
// own transaction after its other changes. When a write ends such an anchor,
// the row is deleted with it instead of staying unmined after it confirms,
// which no backend would deliver. Deleting one such row anchors no other row
// and unanchors none, so one pass suffices. The rows have no utxos rows, and
// their tx_inputs and tx_replacements rows cascade.
func deleteUnanchoredForeignTxns(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32) error {

	hashes, err := qtx.ListUnanchoredForeignTransactions(
		ctx, int64(walletID),
	)
	if err != nil {
		return fmt.Errorf("list unanchored foreign txns: %w", err)
	}

	for _, hash := range hashes {
		_, err := qtx.DeleteUnminedTransactionByHash(
			ctx, sqlc.DeleteUnminedTransactionByHashParams{
				WalletID: int64(walletID),
				TxHash:   hash,
			},
		)
		if err != nil {
			return fmt.Errorf("delete unanchored foreign tx: %w", err)
		}
	}

	return nil
}
