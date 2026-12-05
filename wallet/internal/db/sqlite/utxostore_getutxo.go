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

// GetUtxo retrieves one current wallet-owned UTXO by outpoint.
//
// The output must still be unspent and its creating transaction must still be
// in `pending` or `published` status.
func (s *Store) GetUtxo(ctx context.Context,
	query db.GetUtxoQuery) (*db.UtxoInfo, error) {

	var utxo *db.UtxoInfo

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		row, err := queryUtxoRow(
			ctx, q, sqlc.GetUtxoFastByOutpointParams{
				NowUtc:      leaseNow(time.Now().UTC()),
				WalletID:    int64(query.WalletID),
				TxHash:      query.OutPoint.Hash[:],
				OutputIndex: int64(query.OutPoint.Index),
			},
		)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("utxo %s: %w", query.OutPoint,
					db.ErrUtxoNotFound)
			}

			return fmt.Errorf("get utxo: %w", err)
		}

		utxo, err = utxoInfoFromGetRow(row)

		return err
	})
	if err != nil {
		return nil, err
	}

	return utxo, nil
}

// queryUtxoRow resolves one unspent UTXO via the view-free fast path for
// confirmed credits and misses, falling back to GetUtxoByOutpoint for
// unconfirmed creators or live unconfirmed claims.
func queryUtxoRow(ctx context.Context, q *sqlc.Queries,
	params sqlc.GetUtxoFastByOutpointParams) (sqlc.GetUtxoByOutpointRow,
	error) {

	fastRow, err := q.GetUtxoFastByOutpoint(ctx, params)
	if err != nil {
		return sqlc.GetUtxoByOutpointRow{}, err
	}

	// Confirmed creators satisfy check_confirmed_published, so they are
	// unconditionally eligible and never conflict-affected.
	if fastRow.BlockHeight.Valid {
		switch fastRow.ClaimState {
		case db.UtxoClaimConfirmed:
			return sqlc.GetUtxoByOutpointRow{}, sql.ErrNoRows

		case db.UtxoClaimNone:
			return sqlc.GetUtxoByOutpointRow(fastRow), nil
		}
	}

	return q.GetUtxoByOutpoint(ctx, sqlc.GetUtxoByOutpointParams(params))
}

// utxoInfoFromGetRow converts and enriches one GetUtxo query row.
func utxoInfoFromGetRow(row sqlc.GetUtxoByOutpointRow) (*db.UtxoInfo,
	error) {

	addrType, err := db.IDToAddressType(row.TypeID)
	if err != nil {
		return nil, fmt.Errorf("addr type: %w", err)
	}

	keyScope, hasScope, err := db.KeyScopeFromNullIDs(
		row.Purpose, row.CoinType,
	)
	if err != nil {
		return nil, fmt.Errorf("key scope: %w", err)
	}

	// Retain the validated join metadata for the shared custody decision.
	shape := db.UtxoAddressShape{
		IsDerived:        row.AddressIsDerived,
		DerivedAddressID: row.DerivedAddressID,
		AccountID:        row.AccountID,
		AccountIsDerived: row.AccountIsDerived,
		AccountNumber:    row.AccountNumber,
	}

	err = db.ValidateUtxoAddressShape(shape)
	if err != nil {
		return nil, err
	}

	utxo, err := utxoInfoFromRow(
		row.TxHash, row.OutputIndex, row.Amount, row.ScriptPubKey,
		row.ReceivedTime, row.IsCoinbase, row.BlockHeight,
	)
	if err != nil {
		return nil, err
	}

	if row.AddressIsDerived && !hasScope {
		return nil, fmt.Errorf("key scope: %w",
			db.ErrInvalidListAddressesQuery)
	}

	if row.AccountName.Valid {
		utxo.AccountName = row.AccountName.String
	}

	utxo.AddrType = addrType
	utxo.HasScript = row.HasScript
	utxo.IsLocked = row.IsLocked != 0

	// Conflict metadata describes branch compatibility, not custody or leasing.
	utxo.HasConflictingTx = row.HasConflictingTx

	utxo.Spendable = shape.SpendabilityOverride()

	// Raw imports have no account provenance; the query's key-material
	// result supplies their custody without changing the HD override.
	if row.RawIsWatchOnly {
		spendable := false
		utxo.Spendable = &spendable
	}

	if hasScope {
		utxo.KeyScope = keyScope
	}

	// Carry the synced tip from the same query snapshot so SQL wallet
	// reads avoid a second GetWallet lookup.
	utxo.SyncedHeight = db.DecodeSyncedHeight(
		row.SyncedHeight.Valid, row.SyncedHeight.Int64,
	)

	return &utxo, nil
}

// utxoInfoFromRow converts one normalized sqlite query row into the public
// UtxoInfo shape by value to avoid per-row heap allocations during slice scans.
func utxoInfoFromRow(hash []byte, outputIndex int64, amount int64,
	pkScript []byte, received time.Time, isCoinbase bool,
	blockHeight sql.NullInt64) (db.UtxoInfo, error) {

	index, err := db.Int64ToUint32(outputIndex)
	if err != nil {
		return db.UtxoInfo{}, fmt.Errorf("utxo output index: %w", err)
	}

	var height *uint32
	if blockHeight.Valid {
		heightValue, err := db.Int64ToUint32(blockHeight.Int64)
		if err != nil {
			return db.UtxoInfo{}, fmt.Errorf("utxo block height: %w", err)
		}

		height = &heightValue
	}

	return db.BuildUtxoInfo(
		hash, index, amount, pkScript, received, isCoinbase, height,
	)
}
