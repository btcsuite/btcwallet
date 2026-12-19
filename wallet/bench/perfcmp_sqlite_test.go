//go:build !test_db_postgres

package bench

import (
	"os"
	"testing"
)

// perfAnalyze is a no-op on SQLite: the wallet never runs ANALYZE there.
func perfAnalyze(testing.TB, *sqlBenchmarkFixture) {}

// perfDBSize returns the bytes the SQLite database and its WAL occupy.
func perfDBSize(tb testing.TB, native *sqlBenchmarkFixture) int64 {
	tb.Helper()

	var total int64
	for _, suffix := range []string{"", "-wal"} {
		info, err := os.Stat(native.config.DataSource + suffix)
		if err == nil {
			total += info.Size()
		}
	}

	return total
}
