package sqlite

import (
	"context"
	"fmt"
	"strconv"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListAccounts returns a slice of AccountInfo for all accounts, optionally
// filtered by name or key scope. The accounts and their balances come from
// the Store cache.
func (s *Store) ListAccounts(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	err := s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.ListAccounts(ctx, query)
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

// accountListQueries groups the SQLite query that lists a wallet's
// accounts for the Store cache and for write transactions.
type accountListQueries struct {
	q *sqlc.Queries
}

// ListAll lists all accounts for query.WalletID in list order, without
// balances.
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
