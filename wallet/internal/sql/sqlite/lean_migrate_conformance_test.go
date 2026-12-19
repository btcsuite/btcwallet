package sqlite

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gomigrate "github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite" // Registers the sqlite driver.
)

// leanMigrateVector is one migrate-driver vector from the Lean model
// (Formal/Migration/MigrateDriver.lean).
type leanMigrateVector struct {
	Driver string `json:"driver"`
	Read   string `json:"read"`
	Before struct {
		Row *struct {
			Version int  `json:"version"`
			Dirty   bool `json:"dirty"`
		} `json:"row"`
		Schema int `json:"schema"`
	} `json:"before"`
	After struct {
		Row *struct {
			Version int  `json:"version"`
			Dirty   bool `json:"dirty"`
		} `json:"row"`
	} `json:"after"`
	Err          *string `json:"err"`
	NextStartErr *string `json:"nextStartErr"`
}

// TestLeanMigrateVersionReadFailure replays the model's A6 vector on a real
// SQLite database: a fully migrated database whose Version() read fails. The
// failure is produced by a schema_migrations row whose version does not scan
// into an int, which reaches the same `err != nil` branch as a busy or I/O
// error in the driver's Version().
func TestLeanMigrateVersionReadFailure(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../testdata/lean_migration_vectors.json")
	require.NoError(t, err)

	var vectors struct {
		Migrate []leanMigrateVector `json:"migrate"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))

	var vec *leanMigrateVector
	for i := range vectors.Migrate {
		v := &vectors.Migrate[i]
		if v.Driver == "sqlite" && v.Read == "fail" && v.Before.Row != nil &&
			v.Before.Schema == 9 {

			vec = v
		}
	}

	require.NotNil(t, vec)

	dbConn, err := sql.Open(
		"sqlite", filepath.Join(t.TempDir(), "lean.sqlite"),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dbConn.Close() })
	dbConn.SetMaxOpenConns(1)

	// Arrange: a clean, fully migrated database, then a version row the
	// driver cannot scan.
	require.NoError(t, ApplyMigrations(dbConn))
	_, err = dbConn.ExecContext(
		t.Context(), `UPDATE schema_migrations SET version = 'x'`,
	)
	require.NoError(t, err)

	// Act: open again, as a store start does.
	err = ApplyMigrations(dbConn)

	// Assert: the model's predicted error, dirty row and blocked restart.
	require.NotNil(t, vec.Err)
	require.Equal(t, "ddlExists", *vec.Err)
	require.ErrorContains(t, err, "already exists")

	var (
		version int
		dirty   bool
	)
	require.NoError(t, dbConn.QueryRowContext(
		t.Context(),
		`SELECT version, dirty FROM schema_migrations`,
	).Scan(&version, &dirty))
	require.NotNil(t, vec.After.Row)
	require.Equal(t, vec.After.Row.Version, version)
	require.Equal(t, vec.After.Row.Dirty, dirty)

	err = ApplyMigrations(dbConn)

	require.NotNil(t, vec.NextStartErr)
	require.Equal(t, "dirty", *vec.NextStartErr)

	var dirtyErr gomigrate.ErrDirty
	require.ErrorAs(t, err, &dirtyErr)
}
