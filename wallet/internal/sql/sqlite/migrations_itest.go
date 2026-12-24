//go:build itest

package sqlite

import (
	"database/sql"
	"fmt"
)

// RollbackOneMigration rolls back the latest applied SQLite migration using
// the canonical embedded migration source and existing database handle.
func RollbackOneMigration(db *sql.DB) error {
	// Reuse newMigrationInstance so the test exercises the exact embedded
	// source and SQLite driver configuration used by production startup.
	m, err := newMigrationInstance(db)
	if err != nil {
		return err
	}

	// Step down by one migration without closing m, matching
	// RollbackMigrations so the caller's *sql.DB pool stays open.
	err = m.Steps(-1)
	if err != nil {
		return fmt.Errorf("rollback one migration: %w", err)
	}

	return nil
}
