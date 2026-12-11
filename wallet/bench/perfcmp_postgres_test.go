//go:build test_db_postgres

package bench

import (
	"io"
	"strconv"
	"strings"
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

// perfDBSize returns pg_database_size of the benchmark database.
func perfDBSize(tb testing.TB, native *sqlBenchmarkFixture) int64 {
	tb.Helper()

	code, output, err := native.container.Exec(tb.Context(), []string{
		"psql", "-X", "-U", "postgres", "-d", "postgres", "-tA", "-c",
		"SELECT pg_database_size('postgres')",
	})
	require.NoError(tb, err)
	require.Zero(tb, code)

	data, err := io.ReadAll(output)
	require.NoError(tb, err)

	// Exec output carries a multiplexed stream header; keep the digits.
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}

		return -1
	}, string(data))
	size, err := strconv.ParseInt(digits, 10, 64)
	require.NoError(tb, err)

	return size
}
