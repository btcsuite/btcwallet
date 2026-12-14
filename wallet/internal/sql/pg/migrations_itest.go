//go:build itest

package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RollbackOneMigration rolls back the latest applied PostgreSQL migration using
// the canonical embedded migration source and dedicated connection ownership.
func RollbackOneMigration(ctx context.Context, db *sql.DB) (resultErr error) {
	// Reuse newMigrationInstance so the test exercises the exact embedded
	// source, btcwallet schema pin, and borrowed connection setup.
	m, err := newMigrationInstance(ctx, db)
	if err != nil {
		return err
	}

	// Return the borrowed migration connection on both success and failure so
	// the caller's database pool stays usable for follow-up assertions.
	defer func() {
		resultErr = errors.Join(resultErr, closeMigration(m))
	}()

	err = m.Steps(-1)
	if err != nil {
		return fmt.Errorf("rollback one migration: %w", err)
	}

	return nil
}
