//go:build !test_db_postgres

package bench

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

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
