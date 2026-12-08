//go:build test_db_postgres

package bench

import (
	"context"
	"testing"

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
