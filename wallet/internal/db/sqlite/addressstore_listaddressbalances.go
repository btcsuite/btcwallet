package sqlite

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListAddressBalances sums the counted credits of each address in one account
// with a single aggregate query.
func (s *Store) ListAddressBalances(ctx context.Context,
	query db.ListAddressBalancesQuery) (map[string]btcutil.Amount, error) {

	var balances map[string]btcutil.Amount

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		rows, err := q.ListAddressBalancesByAccount(
			ctx, sqlc.ListAddressBalancesByAccountParams{
				WalletID:    int64(query.WalletID),
				Purpose:     int64(query.Scope.Purpose),
				CoinType:    int64(query.Scope.Coin),
				AccountName: query.AccountName,
			},
		)
		if err != nil {
			return fmt.Errorf("list address balances by account: %w", err)
		}

		// Assign inside the callback so a retried attempt starts empty.
		balances = make(map[string]btcutil.Amount, len(rows))
		for _, row := range rows {
			balances[string(row.ScriptPubKey)] = btcutil.Amount(
				row.Balance,
			)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return balances, nil
}
