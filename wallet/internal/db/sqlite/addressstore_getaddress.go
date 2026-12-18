package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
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
		row, err := q.GetAddressByScriptPubKey(
			ctx, sqlc.GetAddressByScriptPubKeyParams{
				WalletID:       int64(query.WalletID),
				ScriptPubKey:   query.ScriptPubKey,
				IncludeBalance: query.IncludeBalance,
			},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return db.ErrAddressNotFound
		}

		if err != nil {
			return fmt.Errorf("get address: %w", err)
		}

		info, err = addressRowToInfo(row)
		if err != nil {
			return err
		}

		info.Balance = btcutil.Amount(row.Balance)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return info, nil
}
