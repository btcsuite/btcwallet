package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// ListUTXOs lists all current wallet-owned UTXOs matching the caller filters.
//
// Only outputs from published transactions are listed. Unpublished outputs
// can be retrieved with GetUtxo for explicit transaction chaining.
func (s *Store) ListUTXOs(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, error) {

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	err = s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.ListUTXOs(ctx, query, time.Now().UTC())
}

// loadUtxoView reads the point-visible outputs and their tip through the same
// native transaction when a writer replaces the view.
func (s *Store) loadUtxoView(ctx context.Context, q *sqlc.Queries,
	walletID uint32) (db.UtxoUpdate, error) {

	wallet, err := q.GetWalletByID(ctx, int64(walletID))
	if errors.Is(err, sql.ErrNoRows) {
		// Some Store writes are valid no-ops for a missing wallet.
		return db.UtxoUpdate{}, nil
	}

	if err != nil {
		return db.UtxoUpdate{}, fmt.Errorf("load utxo view tip: %w", err)
	}

	rows, err := q.LoadUtxoCacheRows(ctx, int64(walletID))
	if err != nil {
		return db.UtxoUpdate{}, fmt.Errorf("load utxo view rows: %w", err)
	}

	update := db.UtxoUpdate{
		Rows: make([]db.UtxoCacheRow, len(rows)),
		Tip: sql.NullInt64{
			Int64: int64(wallet.SyncedHeight.Int32),
			Valid: wallet.SyncedHeight.Valid,
		},
	}
	for i, row := range rows {
		// Decode the same custody and address fields used by native reads.
		info, err := utxoInfoFromRow(
			row.TxHash, row.OutputIndex, row.Amount, row.ScriptPubKey,
			row.ReceivedTime, row.IsCoinbase, row.BlockHeight,
		)
		if err != nil {
			return db.UtxoUpdate{}, err
		}

		shape := db.UtxoAddressShape{
			IsDerived:        row.AddressIsDerived,
			DerivedAddressID: row.DerivedAddressID,
			AccountID:        row.AccountID,
			AccountIsDerived: row.AccountIsDerived,
			AccountNumber:    row.AccountNumber,
		}
		info.AccountName = row.AccountName.String
		info.HasScript = row.HasScript
		info.HasConflictingTx = row.HasConflictingTx
		output := db.UtxoCacheRow{
			Info:      info,
			Published: row.IsPublished,
			Confirmed: row.BlockHeight.Valid,
			Account:   row.AccountNumber,
			HasLease:  row.HasLease,
			ExpiresAt: row.ExpiresAt,
		}

		err = output.SetAddress(
			shape, int64(row.TypeID), row.Purpose, row.CoinType,
			row.RawIsWatchOnly,
		)
		if err != nil {
			return db.UtxoUpdate{}, err
		}

		update.Rows[i] = output
	}

	return update, nil
}
