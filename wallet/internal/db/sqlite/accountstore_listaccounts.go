package sqlite

import (
	"context"
	"fmt"
	"strconv"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListAccounts returns a slice of AccountInfo for all accounts, optionally
// filtered by name or key scope.
func (s *Store) ListAccounts(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	var accounts []db.AccountInfo

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		listQueries := accountListQueries{q: q}

		var err error

		accounts, err = db.ListAccountsWithOps(ctx, query, listQueries)

		return err
	})
	if err != nil {
		return nil, err
	}

	return accounts, nil
}

// accountListQueries adapts SQLite account listing queries to the shared
// ListAccountsOps interface for the ListAccountsWithOps workflow.
type accountListQueries struct {
	q *sqlc.Queries
}

// Verify accountListQueries implements ListAccountsOps.
var _ db.ListAccountsOps = accountListQueries{}

// ListByScope implements db.ListAccountsOps.
func (s accountListQueries) ListByScope(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	rows, err := s.q.ListAccountsByWalletScope(
		ctx, sqlc.ListAccountsByWalletScopeParams{
			ChainSyncOnly: query.ChainSyncOnly,
			WalletID:      int64(query.WalletID),
			Purpose:       int64(query.Scope.Purpose),
			CoinType:      int64(query.Scope.Coin),
		},
	)
	if err != nil {
		return nil, err
	}

	return db.ProcessAccountRows(
		rows,
		func(r sqlc.ListAccountsByWalletScopeRow) (*db.AccountInfo, int64,
			error) {

			info, err := accountRowToInfo(r)
			return info, r.ID, err
		},
	)
}

// ListByName implements db.ListAccountsOps.
func (s accountListQueries) ListByName(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	rows, err := s.q.ListAccountsByWalletAndName(
		ctx, sqlc.ListAccountsByWalletAndNameParams{
			ChainSyncOnly: query.ChainSyncOnly,
			WalletID:      int64(query.WalletID),
			AccountName:   *query.Name,
		},
	)
	if err != nil {
		return nil, err
	}

	return db.ProcessAccountRows(
		rows,
		func(r sqlc.ListAccountsByWalletAndNameRow) (*db.AccountInfo, int64,
			error) {

			info, err := accountRowToInfo(r)
			return info, r.ID, err
		},
	)
}

// ListAll implements db.ListAccountsOps.
func (s accountListQueries) ListAll(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	// Forward the opt-in predicate to SQL so excluded scan accounts never
	// reach row conversion, while ordinary account listing stays inclusive.
	rows, err := s.q.ListAccountsByWallet(
		ctx, sqlc.ListAccountsByWalletParams{
			WalletID:      int64(query.WalletID),
			ChainSyncOnly: query.ChainSyncOnly,
		},
	)
	if err != nil {
		return nil, err
	}

	return db.ProcessAccountRows(
		rows,
		func(r sqlc.ListAccountsByWalletRow) (*db.AccountInfo, int64,
			error) {

			info, err := accountRowToInfo(r)
			return info, r.ID, err
		},
	)
}

// AttachAccountBalances implements db.ListAccountsOps. It forwards to
// db.AttachAccountBalances with a backend-specific closure that runs
// AccountBalancesByIDs and converts the sqlc rows into the dialect-agnostic
// db.AccountBalance shape after the shared workflow has decided balances are
// needed.
func (s accountListQueries) AttachAccountBalances(ctx context.Context,
	walletID uint32, infos []db.AccountInfo) ([]db.AccountInfo, error) {

	return db.AttachAccountBalances(
		ctx, walletID, infos,
		func(ctx context.Context, walletID uint32,
			ids []int64) ([]db.AccountBalance, error) {

			rows, err := s.q.AccountBalancesByIDs(
				ctx, sqlc.AccountBalancesByIDsParams{
					WalletID:   int64(walletID),
					AccountIds: rowIDsJSON(ids),
				},
			)
			if err != nil {
				return nil, err
			}

			balances := make([]db.AccountBalance, len(rows))
			for i := range rows {
				balances[i] = db.AccountBalance{
					AccountID:   rows[i].AccountID,
					Confirmed:   rows[i].ConfirmedBalance,
					Unconfirmed: rows[i].UnconfirmedBalance,
				}
			}

			return balances, nil
		},
	)
}

// rowIDsJSON encodes row IDs for prepared queries that expand them with
// json_each. A single text argument keeps SQLite's statement reusable
// for different page and account counts.
func rowIDsJSON(ids []int64) string {
	const (
		// maxIDBytes covers a signed 64-bit ID and its separator.
		maxIDBytes = 21

		decimal = 10
	)

	buf := make([]byte, 0, len("[]")+len(ids)*maxIDBytes)
	buf = append(buf, '[')

	for i, id := range ids {
		if i > 0 {
			buf = append(buf, ',')
		}

		buf = strconv.AppendInt(buf, id, decimal)
	}

	buf = append(buf, ']')

	return string(buf)
}

// readAccounts reads all of a wallet's accounts from SQL, without balances,
// for the cache's stale-account reads.
func (s *Store) readAccounts(ctx context.Context,
	walletID uint32) ([]db.AccountInfo, error) {

	var accounts []db.AccountInfo

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		var err error

		accounts, err = loadAccountView(ctx, q, walletID)

		return err
	})
	if err != nil {
		return nil, err
	}

	return accounts, nil
}

// loadAccountView reads all of a wallet's accounts in list order, without
// balances, for the Store cache.
func loadAccountView(ctx context.Context, q *sqlc.Queries,
	walletID uint32) ([]db.AccountInfo, error) {

	accounts, err := accountListQueries{q: q}.ListAll(
		ctx, db.ListAccountsQuery{WalletID: walletID},
	)
	if err != nil {
		return nil, fmt.Errorf("load accounts: %w", err)
	}

	return accounts, nil
}
