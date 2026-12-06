package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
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

	var utxos []db.UtxoInfo

	err = s.execRead(ctx, func(q *sqlc.Queries) error {
		purpose, coinType := db.ScopeFilter(query.Scope)

		rows, err := q.ListUtxos(ctx, sqlc.ListUtxosParams{
			NowUtc:        leaseNow(time.Now().UTC()),
			WalletID:      int64(query.WalletID),
			Purpose:       purpose,
			CoinType:      coinType,
			AccountNumber: db.NullableUint32ToSQLInt64(query.Account),
			AccountName:   db.NullableStringToSQLNullString(query.AccountName),
			MinConfirms:   db.NullableInt32ToSQLInt64(query.MinConfs),
			MaxConfirms:   db.NullableInt32ToSQLInt64(query.MaxConfs),
		})
		if err != nil {
			return fmt.Errorf("list utxos: %w", err)
		}

		utxos = make([]db.UtxoInfo, len(rows))
		for i, row := range rows {
			// Retain validated joins for the shared custody override.
			shape := db.UtxoAddressShape{
				IsDerived:        row.AddressIsDerived,
				DerivedAddressID: row.DerivedAddressID,
				AccountID:        row.AccountID,
				AccountIsDerived: row.AccountIsDerived,
				AccountNumber:    row.AccountNumber,
			}

			err = db.ValidateUtxoAddressShape(shape)
			if err != nil {
				return err
			}

			// Decode directly into the output slice element to avoid a
			// per-row heap allocation for an intermediate *db.UtxoInfo.
			utxos[i], err = utxoInfoFromRow(
				row.TxHash, row.OutputIndex, row.Amount,
				row.ScriptPubKey, row.ReceivedTime, row.IsCoinbase,
				row.BlockHeight,
			)
			if err != nil {
				return err
			}

			err = applyListRowEnrichment(&utxos[i], row)
			if err != nil {
				return err
			}

			utxos[i].Spendable = shape.SpendabilityOverride()

			// Raw imports have no account provenance; the query's key-material
			// result supplies their custody without changing the HD override.
			if row.RawIsWatchOnly {
				spendable := false
				utxos[i].Spendable = &spendable
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return utxos, nil
}

// applyListRowEnrichment derives and sets the per-row UTXO enrichment
// fields (account name, address type, has-script bit, lease status) on utxo
// from a ListUtxos result row.
func applyListRowEnrichment(utxo *db.UtxoInfo,
	row sqlc.ListUtxosRow) error {

	addrType, err := db.IDToAddressType(row.TypeID)
	if err != nil {
		return fmt.Errorf("addr type: %w", err)
	}

	keyScope, hasScope, err := db.KeyScopeFromNullIDs(
		row.Purpose, row.CoinType,
	)
	if err != nil {
		return fmt.Errorf("key scope: %w", err)
	}

	if row.AddressIsDerived && !hasScope {
		return fmt.Errorf("key scope: %w", db.ErrInvalidListAddressesQuery)
	}

	if row.AccountName.Valid {
		utxo.AccountName = row.AccountName.String
	}

	utxo.AddrType = addrType
	utxo.HasScript = row.HasScript
	utxo.IsLocked = row.IsLocked != 0

	// Conflict metadata describes branch compatibility, not custody or leasing.
	utxo.HasConflictingTx = row.HasConflictingTx

	if hasScope {
		utxo.KeyScope = keyScope
	}

	// Carry the synced tip from the same query snapshot so SQL wallet
	// reads avoid a second GetWallet lookup.
	utxo.SyncedHeight = db.DecodeSyncedHeight(
		row.SyncedHeight.Valid, row.SyncedHeight.Int64,
	)

	return nil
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
		Tip:  wallet.SyncedHeight,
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
			shape, row.TypeID, row.Purpose, row.CoinType,
			row.RawIsWatchOnly,
		)
		if err != nil {
			return db.UtxoUpdate{}, err
		}

		update.Rows[i] = output
	}

	return update, nil
}
