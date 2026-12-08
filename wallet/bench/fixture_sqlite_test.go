//go:build !test_db_postgres

package bench

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// loadBenchmarkFixtureRows preserves native constraints and reuses one
// statement per table inside a single write transaction.
func (f *sqlBenchmarkFixture) loadBenchmarkFixtureRows(tb testing.TB,
	tables []benchmarkFixtureTable) {

	tb.Helper()

	// Match the native driver options for foreign keys and time storage.
	db, err := sql.Open("sqlite", f.config.DataSource+
		"?_pragma=foreign_keys=on&_time_format=sqlite")

	require.NoError(tb, err)
	defer func() { require.NoError(tb, db.Close()) }()

	ctx := tb.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(tb, err)

	defer func() { _ = tx.Rollback() }()

	for _, table := range tables {
		// The fixed Go column list determines the bound parameter list.
		params := strings.Repeat("?, ", len(table.Columns)-1) + "?"
		query := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			table.Name, strings.Join(table.Columns, ", "), params,
		)
		// Scope the statement to this table, including early failure.
		func() {
			stmt, err := tx.PrepareContext(ctx, query)
			require.NoError(tb, err)

			defer func() { require.NoError(tb, stmt.Close()) }()

			for _, row := range table.Rows {
				_, err = stmt.ExecContext(ctx, row...)
				require.NoError(tb, err, "load %s", table.Name)
			}
		}()
	}

	require.NoError(tb, tx.Commit())
}

// sqlDerivedBranchBaseline records the open SQLite reset connection and
// pre-iteration branch cursor so address or key allocations reset cleanly.
type sqlDerivedBranchBaseline struct {
	// db holds the dedicated single-connection SQLite handle closed at
	// benchmark cleanup.
	db *sql.DB

	// walletID identifies the restored benchmark wallet row.
	walletID int64

	// accountID identifies the account whose derived branch is reset.
	accountID int64

	// branch selects the external (0) or internal (1) derivation branch.
	branch int64

	// nextIndex stores the cursor restored on accounts after deleting rows.
	nextIndex int64
}

// sqlAccountScopeBaseline records the open SQLite reset connection and
// pre-iteration key-scope state so account creation writes reset cleanly.
type sqlAccountScopeBaseline struct {
	// db holds the dedicated single-connection SQLite handle closed at
	// benchmark cleanup.
	db *sql.DB

	// walletID identifies the restored benchmark wallet row.
	walletID int64

	// scopeID identifies the key_scopes row restored after each iteration.
	scopeID int64

	// nextAccountNumber stores the scope counter restored after deletions.
	nextAccountNumber int64

	// maxAccountID stores the highest seeded account ID in this scope.
	maxAccountID int64
}

// openSQLiteResetDB opens a dedicated single-connection SQLite handle with WAL,
// foreign keys, and busy timeout enabled and registers cleanup closure.
func openSQLiteResetDB(tb testing.TB, dataSource string) *sql.DB {
	tb.Helper()

	dsn := dataSource +
		"?_pragma=foreign_keys=on&_pragma=journal_mode=wal" +
		"&_pragma=busy_timeout=5000&_time_format=sqlite"

	db, err := sql.Open("sqlite", dsn)
	require.NoError(tb, err)

	db.SetMaxOpenConns(1)
	tb.Cleanup(func() {
		require.NoError(tb, db.Close())
	})

	return db
}

// captureDerivedBranch snapshots the account ID and derivation cursor for one
// account branch before timed address or key allocation begins.
func (f *sqlBenchmarkFixture) captureDerivedBranch(tb testing.TB,
	walletID uint32, scope waddrmgr.KeyScope, accountNumber uint32,
	internal bool) sqlDerivedBranchBaseline {

	tb.Helper()

	var accountID, nextExternal, nextInternal int64

	db := openSQLiteResetDB(tb, f.config.DataSource)

	const query = `
		SELECT a.id, a.next_external_index, a.next_internal_index
		FROM accounts AS a
		INNER JOIN key_scopes AS ks ON ks.id = a.scope_id
		WHERE a.wallet_id = ?
			AND ks.wallet_id = ?
			AND ks.purpose = ?
			AND ks.coin_type = ?
			AND a.account_number = ?
	`

	err := db.QueryRowContext(
		tb.Context(), query, int64(walletID), int64(walletID),
		int64(scope.Purpose), int64(scope.Coin), int64(accountNumber),
	).Scan(&accountID, &nextExternal, &nextInternal)
	require.NoError(tb, err)

	branch := int64(0)
	nextIndex := nextExternal

	if internal {
		branch = 1
		nextIndex = nextInternal
	}

	return sqlDerivedBranchBaseline{
		db:        db,
		walletID:  int64(walletID),
		accountID: accountID,
		branch:    branch,
		nextIndex: nextIndex,
	}
}

// reset atomically deletes newly allocated derived addresses and restores the
// account branch cursor on SQLite, failing if no allocated row was removed.
func (b sqlDerivedBranchBaseline) reset(ctx context.Context) error {
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin derived branch reset: %w", err)
	}

	defer func() { _ = tx.Rollback() }()

	// Delete the newly derived child rows first to satisfy the foreign key on
	// addresses before deleting parent rows and restoring the cursor.
	addressIDs, err := deleteSQLiteDerivedAddresses(ctx, tx, b)
	if err != nil {
		return err
	}

	err = deleteSQLiteAddressesByID(ctx, tx, b.walletID, addressIDs)
	if err != nil {
		return err
	}

	updateQuery := `
		UPDATE accounts
		SET next_external_index = ?
		WHERE id = ? AND wallet_id = ?
	`
	if b.branch == 1 {
		updateQuery = `
			UPDATE accounts
			SET next_internal_index = ?
			WHERE id = ? AND wallet_id = ?
		`
	}

	res, err := tx.ExecContext(
		ctx, updateQuery, b.nextIndex, b.accountID, b.walletID,
	)
	if err != nil {
		return fmt.Errorf("restore branch cursor: %w", err)
	}

	updated, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("read updated cursor count: %w", err)
	}

	if updated != 1 {
		return fmt.Errorf("expected 1 updated account row, got %d",
			updated)
	}

	return tx.Commit()
}

// deleteSQLiteDerivedAddresses deletes derived_addresses rows at or above the
// baseline index and returns their parent address IDs.
func deleteSQLiteDerivedAddresses(ctx context.Context, tx *sql.Tx,
	b sqlDerivedBranchBaseline) ([]int64, error) {

	const deleteDerivedQuery = `
		DELETE FROM derived_addresses
		WHERE wallet_id = ?
			AND account_id = ?
			AND address_branch = ?
			AND address_index >= ?
		RETURNING address_id
	`

	rows, err := tx.QueryContext(
		ctx, deleteDerivedQuery, b.walletID, b.accountID, b.branch,
		b.nextIndex,
	)
	if err != nil {
		return nil, fmt.Errorf("delete derived addresses: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var addressIDs []int64
	for rows.Next() {
		var addrID int64

		err = rows.Scan(&addrID)
		if err != nil {
			return nil, fmt.Errorf("scan derived address id: %w",
				err)
		}

		addressIDs = append(addressIDs, addrID)
	}

	err = rows.Err()
	if err != nil {
		return nil, fmt.Errorf("iterate deleted derived addresses: %w",
			err)
	}

	if len(addressIDs) == 0 {
		return nil, errors.New("expected deleted derived address " +
			"rows, got 0")
	}

	return addressIDs, nil
}

// deleteSQLiteAddressesByID removes parent address rows matching deleted
// derived addresses and verifies exact deleted row counts.
func deleteSQLiteAddressesByID(ctx context.Context, tx *sql.Tx,
	walletID int64, addressIDs []int64) error {

	const deleteAddrQuery = `
		DELETE FROM addresses
		WHERE wallet_id = ? AND id = ?
	`

	stmt, err := tx.PrepareContext(ctx, deleteAddrQuery)
	if err != nil {
		return fmt.Errorf("prepare address delete: %w", err)
	}

	defer func() { _ = stmt.Close() }()

	var deletedAddresses int64
	for _, addrID := range addressIDs {
		res, err := stmt.ExecContext(ctx, walletID, addrID)
		if err != nil {
			return fmt.Errorf("delete address %d: %w", addrID, err)
		}

		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("read deleted address count: %w", err)
		}

		deletedAddresses += rowsAffected
	}

	if deletedAddresses != int64(len(addressIDs)) {
		return fmt.Errorf("expected %d deleted address rows, got %d",
			len(addressIDs), deletedAddresses)
	}

	return nil
}

// captureAccountScope snapshots the key scope cursor and maximum seeded
// account ID before timed NewAccount or ImportAccount writes begin.
func (f *sqlBenchmarkFixture) captureAccountScope(tb testing.TB,
	walletID uint32, scope waddrmgr.KeyScope) sqlAccountScopeBaseline {

	tb.Helper()

	var accountScopeID, nextAccountNumber, maxAccountID int64

	db := openSQLiteResetDB(tb, f.config.DataSource)

	const scopeQuery = `
		SELECT id, next_account_number
		FROM key_scopes
		WHERE wallet_id = ?
			AND purpose = ?
			AND coin_type = ?
	`

	err := db.QueryRowContext(
		tb.Context(), scopeQuery, int64(walletID),
		int64(scope.Purpose), int64(scope.Coin),
	).Scan(&accountScopeID, &nextAccountNumber)
	require.NoError(tb, err)

	const maxAccountQuery = `
		SELECT COALESCE(MAX(id), 0)
		FROM accounts
		WHERE wallet_id = ? AND scope_id = ?
	`

	err = db.QueryRowContext(
		tb.Context(), maxAccountQuery, int64(walletID), accountScopeID,
	).Scan(&maxAccountID)
	require.NoError(tb, err)

	return sqlAccountScopeBaseline{
		db:                db,
		walletID:          int64(walletID),
		scopeID:           accountScopeID,
		nextAccountNumber: nextAccountNumber,
		maxAccountID:      maxAccountID,
	}
}

// reset atomically deletes newly created or imported account rows and restores
// the key scope account counter on SQLite, failing if no account row was
// removed.
func (b sqlAccountScopeBaseline) reset(ctx context.Context) error {
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin account scope reset: %w", err)
	}

	defer func() { _ = tx.Rollback() }()

	// Delete encrypted account secrets before removing parent account rows
	// and restoring the scope's next-account counter.
	err = deleteSQLiteNewAccounts(ctx, tx, b)
	if err != nil {
		return err
	}

	const updateScopeQuery = `
		UPDATE key_scopes
		SET next_account_number = ?
		WHERE id = ? AND wallet_id = ?
	`

	res, err := tx.ExecContext(
		ctx, updateScopeQuery, b.nextAccountNumber, b.scopeID,
		b.walletID,
	)
	if err != nil {
		return fmt.Errorf("restore scope cursor: %w", err)
	}

	updated, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("read updated scope count: %w", err)
	}

	if updated != 1 {
		return fmt.Errorf("expected 1 updated key scope row, got %d",
			updated)
	}

	return tx.Commit()
}

// deleteSQLiteNewAccounts deletes account_secrets and accounts created after
// the baseline snapshot in dependency order and verifies at least one account
// row was removed.
func deleteSQLiteNewAccounts(ctx context.Context, tx *sql.Tx,
	b sqlAccountScopeBaseline) error {

	const deleteSecretsQuery = `
		DELETE FROM account_secrets
		WHERE account_id IN (
			SELECT id
			FROM accounts
			WHERE wallet_id = ? AND scope_id = ? AND id > ?
		)
	`

	_, err := tx.ExecContext(
		ctx, deleteSecretsQuery, b.walletID, b.scopeID, b.maxAccountID,
	)
	if err != nil {
		return fmt.Errorf("delete account secrets: %w", err)
	}

	const deleteAccountsQuery = `
		DELETE FROM accounts
		WHERE wallet_id = ? AND scope_id = ? AND id > ?
	`

	res, err := tx.ExecContext(
		ctx, deleteAccountsQuery, b.walletID, b.scopeID, b.maxAccountID,
	)
	if err != nil {
		return fmt.Errorf("delete accounts: %w", err)
	}

	deleted, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("read deleted account count: %w", err)
	}

	if deleted == 0 {
		return errors.New("expected deleted account rows, got 0")
	}

	return nil
}
