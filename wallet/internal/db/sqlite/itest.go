//go:build itest

package sqlite

import (
	"context"
	"database/sql"

	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// DB returns the underlying *sql.DB connection for integration testing.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Queries returns the underlying sqlc queries for integration testing.
func (s *Store) Queries() *sqlc.Queries {
	return s.queries
}

// RollbackAllMigrations rolls back all SQLite migrations.
func (s *Store) RollbackAllMigrations() error {
	return sqlite.RollbackMigrations(s.db)
}

// RollbackOneMigration rolls back the latest applied SQLite migration.
func (s *Store) RollbackOneMigration(_ context.Context) error {
	return sqlite.RollbackOneMigration(s.db)
}

// ApplyAllMigrations reapplies all SQLite migrations.
func (s *Store) ApplyAllMigrations() error {
	return sqlite.ApplyMigrations(s.db)
}
