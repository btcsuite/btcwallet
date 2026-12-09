package sqlite

import (
	"context"
	"database/sql"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// RenameAccount changes the name of an account. The account can be identified
// by its old name or its account number.
func (s *Store) RenameAccount(ctx context.Context,
	params db.RenameAccountParams) error {

	write := func(qtx *sqlc.Queries) error {
		renameOps := accountRenameOps{q: qtx}

		return db.RenameAccountWithOps(ctx, params, renameOps)
	}

	// Cached UTXO rows and accounts both carry the account name.
	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		err := write(qtx)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		update, err := s.loadUtxoView(ctx, qtx, params.WalletID)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		update.Accounts, err = loadAccountView(ctx, qtx, params.WalletID)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		return update, nil
	}

	return s.execUtxoWrite(ctx, &params.WalletID, prepare)
}

// accountRenameOps implements db.RenameAccountOps for SQLite.
type accountRenameOps struct {
	q *sqlc.Queries
}

// RenameByNumber renames an account identified by wallet ID, scope, and
// account number. It returns the number of rows affected.
func (s accountRenameOps) RenameByNumber(ctx context.Context,
	params db.RenameAccountParams) (int64, error) {

	return s.q.UpdateAccountNameByWalletScopeAndNumber(ctx,
		sqlc.UpdateAccountNameByWalletScopeAndNumberParams{
			NewName:  params.NewName,
			WalletID: int64(params.WalletID),
			Purpose:  int64(params.Scope.Purpose),
			CoinType: int64(params.Scope.Coin),
			AccountNumber: sql.NullInt64{
				Int64: int64(*params.AccountNumber),
				Valid: true,
			},
		},
	)
}

// RenameByName renames an account identified by wallet ID, scope, and old
// account name. It returns the number of rows affected.
func (s accountRenameOps) RenameByName(ctx context.Context,
	params db.RenameAccountParams) (int64, error) {

	return s.q.UpdateAccountNameByWalletScopeAndName(ctx,
		sqlc.UpdateAccountNameByWalletScopeAndNameParams{
			NewName:  params.NewName,
			WalletID: int64(params.WalletID),
			Purpose:  int64(params.Scope.Purpose),
			CoinType: int64(params.Scope.Coin),
			OldName:  params.OldName,
		},
	)
}
