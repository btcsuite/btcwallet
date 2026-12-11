//go:build !test_db_postgres

package bench

import "testing"

// perfAnalyze is a no-op on SQLite: the wallet never runs ANALYZE there.
func perfAnalyze(testing.TB, *sqlBenchmarkFixture) {}
