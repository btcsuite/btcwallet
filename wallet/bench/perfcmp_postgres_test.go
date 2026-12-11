//go:build test_db_postgres

package bench

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// perfAnalyze refreshes planner statistics after extra rows are recorded, so
// measured plans do not depend on when autovacuum runs.
func perfAnalyze(tb testing.TB, native *sqlBenchmarkFixture) {
	tb.Helper()

	require.NoError(tb, analyzeBenchmarkPostgres(tb.Context(),
		native.container))
}
