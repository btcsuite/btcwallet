//go:build test_db_postgres

package bench

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// loadBenchmarkFixtureRows copies rows in one transaction while retaining
// their primary and foreign key references.
func (f *sqlBenchmarkFixture) loadBenchmarkFixtureRows(tb testing.TB,
	tables []benchmarkFixtureTable) {

	tb.Helper()

	ctx := tb.Context()
	// Triggers resolve sibling wallet tables through the native search path.
	config, err := pgx.ParseConfig(f.config.DataSource)
	require.NoError(tb, err)

	config.RuntimeParams["search_path"] = pg.WalletSchemaName + ", pg_temp"
	conn, err := pgx.ConnectConfig(ctx, config)

	require.NoError(tb, err)
	defer func() {
		require.NoError(tb, conn.Close(context.WithoutCancel(ctx)))
	}()

	tx, err := conn.Begin(ctx)
	require.NoError(tb, err)

	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	for _, table := range tables {
		count, err := tx.CopyFrom(ctx,
			pgx.Identifier{pg.WalletSchemaName, table.Name},
			table.Columns, pgx.CopyFromRows(table.Rows),
		)
		require.NoError(tb, err, "load %s", table.Name)
		require.Equal(tb, int64(len(table.Rows)), count)
	}

	// COPY loads explicit IDs and confirmation order without advancing
	// their sequences. Set them to the imported high-water marks so the
	// archived database retains the normal allocator state.
	for _, table := range []string{
		"wallets", "key_scopes", "accounts", "addresses", "transactions",
		"utxos",
	} {
		setPostgresBenchmarkSequence(tb, tx, table, "id")
	}

	setPostgresBenchmarkSequence(tb, tx, "transactions", "confirmed_order")
	require.NoError(tb, tx.Commit(ctx))

	// Refresh planner statistics before the native census reads the wallet.
	require.NoError(tb, analyzeBenchmarkPostgres(ctx, f.container))
}

// setPostgresBenchmarkSequence aligns the sequence owned by an imported
// column with its saved values. Empty tables retain the initial next ID.
func setPostgresBenchmarkSequence(tb testing.TB, tx pgx.Tx,
	table, column string) {

	tb.Helper()

	// Both names come from the fixed sequence list and refer to this
	// private database's migrated wallet schema.
	relation := pgx.Identifier{pg.WalletSchemaName, table}.Sanitize()
	attr := pgx.Identifier{column}.Sanitize()
	query := "SELECT setval(pg_get_serial_sequence($1, $2), coalesce(max(" +
		attr + "), 1), count(" + attr + ") > 0) FROM " + relation
	_, err := tx.Exec(tb.Context(), query, relation, column)
	require.NoError(tb, err)
}

// sqlDerivedBranchBaseline records the open PostgreSQL reset connection and
// pre-iteration branch cursor so address or key allocations reset cleanly.
type sqlDerivedBranchBaseline struct {
	// conn holds the dedicated PostgreSQL connection closed at cleanup.
	conn *pgx.Conn

	// walletID identifies the restored benchmark wallet row.
	walletID int64

	// accountID identifies the account whose derived branch is reset.
	accountID int64

	// branch selects the external (0) or internal (1) derivation branch.
	branch int64

	// nextIndex stores the cursor restored on accounts after deleting rows.
	nextIndex int64
}

// sqlAccountScopeBaseline records the open PostgreSQL reset connection and
// pre-iteration key-scope state so account creation writes reset cleanly.
type sqlAccountScopeBaseline struct {
	// conn holds the dedicated PostgreSQL connection closed at cleanup.
	conn *pgx.Conn

	// walletID identifies the restored benchmark wallet row.
	walletID int64

	// scopeID identifies the key_scopes row restored after each iteration.
	scopeID int64

	// nextAccountNumber stores the scope counter restored after deletions.
	nextAccountNumber int64

	// maxAccountID stores the highest seeded account ID in this scope.
	maxAccountID int64
}

// openPostgresResetConn opens a dedicated PostgreSQL connection configured with
// the native wallet search_path and registers cleanup closure.
func openPostgresResetConn(tb testing.TB, dsn string) *pgx.Conn {
	tb.Helper()

	cfg, err := pgx.ParseConfig(dsn)
	require.NoError(tb, err)

	cfg.RuntimeParams["search_path"] = pg.WalletSchemaName + ", pg_temp"

	conn, err := pgx.ConnectConfig(tb.Context(), cfg)
	require.NoError(tb, err)

	tb.Cleanup(func() {
		err := conn.Close(context.WithoutCancel(tb.Context()))
		require.NoError(tb, err)
	})

	return conn
}

// captureDerivedBranch snapshots the account ID and derivation cursor for one
// account branch before timed address or key allocation begins.
func (f *sqlBenchmarkFixture) captureDerivedBranch(tb testing.TB,
	walletID uint32, scope waddrmgr.KeyScope, accountNumber uint32,
	internal bool) sqlDerivedBranchBaseline {

	tb.Helper()

	var accountID, nextExternal, nextInternal int64

	conn := openPostgresResetConn(tb, f.config.DataSource)

	const query = `
		SELECT a.id, a.next_external_index, a.next_internal_index
		FROM accounts AS a
		INNER JOIN key_scopes AS ks ON ks.id = a.scope_id
		WHERE a.wallet_id = $1
			AND ks.wallet_id = $1
			AND ks.purpose = $2
			AND ks.coin_type = $3
			AND a.account_number = $4
	`

	err := conn.QueryRow(
		tb.Context(), query, int64(walletID), int64(scope.Purpose),
		int64(scope.Coin), int64(accountNumber),
	).Scan(&accountID, &nextExternal, &nextInternal)
	require.NoError(tb, err)

	branch := int64(0)
	nextIndex := nextExternal

	if internal {
		branch = 1
		nextIndex = nextInternal
	}

	return sqlDerivedBranchBaseline{
		conn:      conn,
		walletID:  int64(walletID),
		accountID: accountID,
		branch:    branch,
		nextIndex: nextIndex,
	}
}

// reset atomically deletes newly allocated derived addresses and restores the
// account branch cursor on PostgreSQL, failing if no allocated row was
// removed.
func (b sqlDerivedBranchBaseline) reset(ctx context.Context) error {
	tx, err := b.conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin derived branch reset: %w", err)
	}

	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// Delete the newly derived child rows first to satisfy the foreign key on
	// addresses before deleting parent rows and restoring the cursor.
	addressIDs, err := deletePostgresDerivedAddresses(ctx, tx, b)
	if err != nil {
		return err
	}

	const deleteAddrQuery = `
		DELETE FROM addresses
		WHERE wallet_id = $1 AND id = ANY($2)
	`

	tag, err := tx.Exec(ctx, deleteAddrQuery, b.walletID, addressIDs)
	if err != nil {
		return fmt.Errorf("delete addresses: %w", err)
	}

	if tag.RowsAffected() != int64(len(addressIDs)) {
		return fmt.Errorf("expected %d deleted address rows, got %d",
			len(addressIDs), tag.RowsAffected())
	}

	updateQuery := `
		UPDATE accounts
		SET next_external_index = $1
		WHERE id = $2 AND wallet_id = $3
	`
	if b.branch == 1 {
		updateQuery = `
			UPDATE accounts
			SET next_internal_index = $1
			WHERE id = $2 AND wallet_id = $3
		`
	}

	tag, err = tx.Exec(
		ctx, updateQuery, b.nextIndex, b.accountID, b.walletID,
	)
	if err != nil {
		return fmt.Errorf("restore branch cursor: %w", err)
	}

	if tag.RowsAffected() != 1 {
		return fmt.Errorf("expected 1 updated account row, got %d",
			tag.RowsAffected())
	}

	return tx.Commit(ctx)
}

// deletePostgresDerivedAddresses deletes derived_addresses rows at or above the
// baseline index and returns their parent address IDs.
func deletePostgresDerivedAddresses(ctx context.Context, tx pgx.Tx,
	b sqlDerivedBranchBaseline) ([]int64, error) {

	const deleteDerivedQuery = `
		DELETE FROM derived_addresses
		WHERE wallet_id = $1
			AND account_id = $2
			AND address_branch = $3
			AND address_index >= $4
		RETURNING address_id
	`

	rows, err := tx.Query(
		ctx, deleteDerivedQuery, b.walletID, b.accountID, b.branch,
		b.nextIndex,
	)
	if err != nil {
		return nil, fmt.Errorf("delete derived addresses: %w", err)
	}

	defer rows.Close()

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

// captureAccountScope snapshots the key scope cursor and maximum seeded
// account ID before timed NewAccount or ImportAccount writes begin.
func (f *sqlBenchmarkFixture) captureAccountScope(tb testing.TB,
	walletID uint32, scope waddrmgr.KeyScope) sqlAccountScopeBaseline {

	tb.Helper()

	var accountScopeID, nextAccountNumber, maxAccountID int64

	conn := openPostgresResetConn(tb, f.config.DataSource)

	const scopeQuery = `
		SELECT id, next_account_number
		FROM key_scopes
		WHERE wallet_id = $1
			AND purpose = $2
			AND coin_type = $3
	`

	err := conn.QueryRow(
		tb.Context(), scopeQuery, int64(walletID),
		int64(scope.Purpose), int64(scope.Coin),
	).Scan(&accountScopeID, &nextAccountNumber)
	require.NoError(tb, err)

	const maxAccountQuery = `
		SELECT COALESCE(MAX(id), 0)
		FROM accounts
		WHERE wallet_id = $1 AND scope_id = $2
	`

	err = conn.QueryRow(
		tb.Context(), maxAccountQuery, int64(walletID), accountScopeID,
	).Scan(&maxAccountID)
	require.NoError(tb, err)

	return sqlAccountScopeBaseline{
		conn:              conn,
		walletID:          int64(walletID),
		scopeID:           accountScopeID,
		nextAccountNumber: nextAccountNumber,
		maxAccountID:      maxAccountID,
	}
}

// reset atomically deletes newly created or imported account rows and restores
// the key scope account counter on PostgreSQL, failing if no account row was
// removed.
func (b sqlAccountScopeBaseline) reset(ctx context.Context) error {
	tx, err := b.conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin account scope reset: %w", err)
	}

	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// Delete encrypted account secrets before removing parent account rows
	// and restoring the scope's next-account counter.
	err = deletePostgresNewAccounts(ctx, tx, b)
	if err != nil {
		return err
	}

	const updateScopeQuery = `
		UPDATE key_scopes
		SET next_account_number = $1
		WHERE id = $2 AND wallet_id = $3
	`

	tag, err := tx.Exec(
		ctx, updateScopeQuery, b.nextAccountNumber, b.scopeID,
		b.walletID,
	)
	if err != nil {
		return fmt.Errorf("restore scope cursor: %w", err)
	}

	if tag.RowsAffected() != 1 {
		return fmt.Errorf("expected 1 updated key scope row, got %d",
			tag.RowsAffected())
	}

	return tx.Commit(ctx)
}

// deletePostgresNewAccounts deletes account_secrets and accounts created after
// the baseline snapshot in dependency order and verifies at least one account
// row was removed.
func deletePostgresNewAccounts(ctx context.Context, tx pgx.Tx,
	b sqlAccountScopeBaseline) error {

	const deleteSecretsQuery = `
		DELETE FROM account_secrets
		WHERE account_id IN (
			SELECT id
			FROM accounts
			WHERE wallet_id = $1 AND scope_id = $2 AND id > $3
		)
	`

	_, err := tx.Exec(
		ctx, deleteSecretsQuery, b.walletID, b.scopeID, b.maxAccountID,
	)
	if err != nil {
		return fmt.Errorf("delete account secrets: %w", err)
	}

	const deleteAccountsQuery = `
		DELETE FROM accounts
		WHERE wallet_id = $1 AND scope_id = $2 AND id > $3
	`

	tag, err := tx.Exec(
		ctx, deleteAccountsQuery, b.walletID, b.scopeID, b.maxAccountID,
	)
	if err != nil {
		return fmt.Errorf("delete accounts: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return errors.New("expected deleted account rows, got 0")
	}

	return nil
}
