package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// GetAddress retrieves information about a specific address, identified by
// its script pubkey, including its balance when requested.
func (s *Store) GetAddress(ctx context.Context,
	query db.GetAddressQuery) (*db.AddressInfo, error) {

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	var info *db.AddressInfo

	err = s.execRead(ctx, func(q *sqlc.Queries) error {
		// Keep credit aggregation out of metadata reads so PostgreSQL
		// can reuse the prepared point lookup across calls.
		if !query.IncludeBalance {
			row, err := q.GetAddressByScriptPubKey(
				ctx, sqlc.GetAddressByScriptPubKeyParams{
					ScriptPubKey: query.ScriptPubKey,
					WalletID:     int64(query.WalletID),
				},
			)
			if err != nil {
				return err
			}

			info, err = addressRowToInfo(row)

			return err
		}

		// Read the metadata and requested balance in one statement so
		// they describe the same database snapshot.
		row, err := q.GetAddressByScriptPubKeyWithBalance(
			ctx, sqlc.GetAddressByScriptPubKeyWithBalanceParams{
				ScriptPubKey: query.ScriptPubKey,
				WalletID:     int64(query.WalletID),
			},
		)
		if err != nil {
			return err
		}

		info, err = addressRowToInfo(row)
		if err != nil {
			return err
		}

		info.Balance = btcutil.Amount(row.Balance)

		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrAddressNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("get address: %w", err)
	}

	return info, nil
}
