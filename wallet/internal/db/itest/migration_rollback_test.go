//go:build itest

package itest

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMigrationsRollbackReapply ensures that the full migration chain
// can be cleanly rolled back and then reapplied without errors, and verifies
// that migration 000010 drops outputs_to_watch while rolling back to 000009
// recreates a queryable view before reapplying 000010 drops it again.
func TestMigrationsRollbackReapply(t *testing.T) {
	t.Parallel()

	// Arrange: Open a freshly migrated test store at the latest version
	// (000010) and confirm outputs_to_watch is already absent from the
	// catalog.
	s := NewTestStore(t)
	require.False(t, outputsToWatchViewExists(t, s.DB()))

	// Act: Step back one migration to version 000009 (the shipped
	// v0.19.0/v0.19.1-rc1 schema) to exercise 000010.down.sql.
	err := s.RollbackOneMigration(t.Context())
	require.NoError(t, err, "failed to rollback one migration")

	// Assert: Verify outputs_to_watch was recreated and is queryable with
	// its expected columns at version 000009. QueryRowContext closes its
	// cursor inside Scan before ApplyAllMigrations drops the view.
	require.True(t, outputsToWatchViewExists(t, s.DB()))

	var viewRows int

	err = s.DB().QueryRowContext(
		t.Context(),
		"SELECT COUNT(*) FROM ("+
			"SELECT wallet_id, tx_hash, output_index, raw_tx "+
			"FROM outputs_to_watch"+
			") AS v",
	).Scan(&viewRows)
	require.NoError(t, err)
	require.Zero(t, viewRows)

	// Act: Reapply migrations via the shipped ApplyMigrations path to
	// exercise upgrading from version 000009 to 000010.
	err = s.ApplyAllMigrations()
	require.NoError(t, err, "failed to apply migration 000010")

	// Assert: Verify outputs_to_watch is absent again after upgrading from
	// version 000009 to 000010.
	require.False(t, outputsToWatchViewExists(t, s.DB()))

	// Act: Roll back the entire migration chain to ensure 000010..000001
	// tear down cleanly, then reapply all migrations from scratch.
	err = s.RollbackAllMigrations()
	require.NoError(t, err, "failed to rollback all migrations")

	err = s.ApplyAllMigrations()
	require.NoError(t, err, "failed to reapply all migrations")

	// Assert: Verify outputs_to_watch remains absent after full rollback
	// and reapply.
	require.False(t, outputsToWatchViewExists(t, s.DB()))
}
