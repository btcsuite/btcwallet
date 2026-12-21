//go:build itest && test_db_postgres

package itest

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/pg"
	pgschema "github.com/btcsuite/btcwallet/wallet/internal/sql/pg"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/docker/go-connections/nat"
	gomigrate "github.com/golang-migrate/migrate/v4"
	migratedb "github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// pgTestStore owns integration-only adapters around a PostgreSQL Store.
type pgTestStore struct {
	*pg.Store

	sqlDB *sql.DB
}

var _ db.Store = (*pgTestStore)(nil)

// DB returns the shared-pool database/sql adapter used by integration tests.
func (s *pgTestStore) DB() *sql.DB {
	return s.sqlDB
}

// RollbackAllMigrations rolls back all PostgreSQL migrations.
func (s *pgTestStore) RollbackAllMigrations() error {
	return pgschema.RollbackMigrations(context.Background(), s.sqlDB)
}

// RollbackOneMigration rolls back the latest applied PostgreSQL migration.
func (s *pgTestStore) RollbackOneMigration(ctx context.Context) error {
	return pgschema.RollbackOneMigration(ctx, s.sqlDB)
}

// ApplyAllMigrations reapplies all PostgreSQL migrations.
func (s *pgTestStore) ApplyAllMigrations() error {
	return pgschema.ApplyMigrations(context.Background(), s.sqlDB)
}

// Close closes the integration adapter and native PostgreSQL Store.
func (s *pgTestStore) Close() error {
	err := s.sqlDB.Close()
	storeErr := s.Store.Close()

	if err != nil {
		return fmt.Errorf("close integration database: %w", err)
	}

	return storeErr
}

const (
	// pgMaxIdentifierLen is the PostgreSQL maximum identifier length
	// (NAMEDATALEN - 1).
	pgMaxIdentifierLen = 63

	// pgHashSuffixLen is the length of the deterministic hash suffix
	// appended to truncated database names (8 hex chars from CRC32).
	pgHashSuffixLen = 8

	// pgHashSeparator is the separator between the truncated prefix and
	// the hash suffix.
	pgHashSeparator = "_"
)

var (
	// Shared container instance, reused across tests for performance.
	// This is safe to use concurrently because we only share the container
	// and not the database inside it. Each test gets its own database.
	pgContainer *postgres.PostgresContainer

	// Ensure the container is created only once.
	pgContainerOnce sync.Once

	// Error returned by the container creation operation. We need to store
	// it to return when the error already occurred during test setup.
	errPGContainer error

	// Timeout for waiting for the postgres container to start. Needs to
	// consider container image download time.
	pgInitTimeout = 2 * time.Minute

	// Timeout for terminating the postgres container after the test suite.
	pgTerminateTimeout = 1 * time.Minute

	// Shared admin DB pool reused for creating per-test databases and
	// initializing the template DB once per container.
	pgAdminDBOnce sync.Once
	pgAdminDB     *sql.DB
	pgAdminDSN    string
	errPGAdminDB  error

	// Process-scoped pre-migrated template database state. Using a single
	// template database avoids running ~2s of full SQL migrations for every
	// NewTestStore call while pgTemplateMu serializes CREATE DATABASE ...
	// TEMPLATE to prevent PostgreSQL SQLSTATE 55006 source lock conflicts.
	pgTemplateDBName = "btcwallet_test_template"
	pgTemplateOnce   sync.Once
	errPGTemplate    error
	pgTemplateMu     sync.Mutex
)

// testParallelism returns the effective test parallelism level. It reads the
// -test.parallel flag when set, falling back to GOMAXPROCS (the default used by
// the Go test runner).
func testParallelism() int {
	f := flag.Lookup("test.parallel")
	if f == nil {
		return runtime.GOMAXPROCS(0)
	}

	n, err := strconv.Atoi(f.Value.String())
	if err != nil || n <= 0 {
		return runtime.GOMAXPROCS(0)
	}

	return n
}

// TestMain ensures the shared postgres container is terminated after the
// integration test suite completes to avoid leaking docker resources.
func TestMain(m *testing.M) {
	code := m.Run()

	// Close the shared admin DB pool before stopping the container so no
	// idle sockets remain during teardown.
	if pgAdminDB != nil {
		_ = pgAdminDB.Close()
	}

	// Terminate the container after the test suite completes.
	if pgContainer != nil {
		ctx, cancel := context.WithTimeout(
			context.Background(), pgTerminateTimeout,
		)
		// As the tests already completed, we can stop the container
		// immediately.
		err := pgContainer.Terminate(
			ctx, testcontainers.StopTimeout(0),
		)

		cancel()

		if err != nil {
			_, _ = fmt.Fprintf(
				os.Stderr, "failed to terminate postgres container: %v\n",
				err,
			)
		}
	}

	os.Exit(code)
}

// PostgresConfig holds configuration for the test PostgreSQL database.
type PostgresConfig struct {
	// Image is the Docker image to use.
	Image string

	// Database is the database name.
	Database string

	// Username is the database user.
	Username string

	// Password is the database password.
	Password string
}

// DefaultPostgresConfig returns the default PostgreSQL test configuration.
func DefaultPostgresConfig() PostgresConfig {
	return PostgresConfig{
		Image:    "postgres:18-alpine",
		Database: "postgres",
		Username: "postgres",
		Password: "postgres",
	}
}

// GetPostgresContainer returns the shared PostgreSQL container instance.
// The container is created once and reused across all tests for performance.
func GetPostgresContainer(ctx context.Context) (*postgres.PostgresContainer,
	error) {

	pgContainerOnce.Do(func() {
		cfg := DefaultPostgresConfig()

		// PostgreSQL 18 can begin listening on the TCP port before it is
		// ready to handle client queries, so wait for a successful SQL round
		// trip instead of only waiting for the port to open.
		waitForSQL := wait.ForSQL(
			"5432/tcp", "pgx", func(host string, port nat.Port) string {
				hostPort := net.JoinHostPort(host, port.Port())

				return fmt.Sprintf(
					"postgres://%s:%s@%s/%s?sslmode=disable",
					cfg.Username, cfg.Password, hostPort, cfg.Database,
				)
			},
		).WithStartupTimeout(pgInitTimeout)

		p := testParallelism()
		m := db.DefaultMaxConnections

		// pgMaxConns is the Postgres max_connections budget for the
		// test container. We budget 4x the steady-state pool size to
		// absorb connection lifecycle overlap during parallel test
		// teardown and startup without trying to model each transient
		// connection source separately. The 2x multiplier proved too
		// tight on CI runs that produce many concurrent
		// CreateWallet/CreateDB subtests, so the budget is widened
		// here to avoid spurious "too many clients" failures.
		pgMaxConns := 4 * p * m

		pgContainer, errPGContainer = postgres.Run(ctx,
			cfg.Image,
			postgres.WithDatabase(cfg.Database),
			postgres.WithUsername(cfg.Username),
			postgres.WithPassword(cfg.Password),
			testcontainers.WithCmd(
				"-c", fmt.Sprintf("max_connections=%d", pgMaxConns),
				"-c", "fsync=off",
				"-c", "synchronous_commit=off",
				"-c", "full_page_writes=off",
			),
			testcontainers.WithWaitStrategyAndDeadline(
				pgInitTimeout, waitForSQL,
			),
		)
	})

	return pgContainer, errPGContainer
}

// sanitizePgDBNameString converts a database name string to a valid PostgreSQL
// database name. It converts to lowercase and replaces special characters with
// underscores. If the resulting name exceeds PostgreSQL's 63-byte identifier
// limit, it is truncated with a deterministic CRC32 hash suffix to prevent
// collisions from long subtest names that share the same prefix.
func sanitizePgDBNameString(dbName string) string {
	// Convert to lowercase.
	dbName = strings.ToLower(dbName)

	// Replace slashes and other special chars with underscores.
	reg := regexp.MustCompile(`[^a-z0-9_]`)
	dbName = reg.ReplaceAllString(dbName, "_")

	// PostgreSQL database names are limited to 63 characters.
	// If truncation is needed, append a deterministic hash suffix to prevent
	// collisions from long subtest names with identical prefixes.
	if len(dbName) > pgMaxIdentifierLen {
		// Reserve space for separator and hash suffix.
		suffixLen := len(pgHashSeparator) + pgHashSuffixLen
		prefixLen := pgMaxIdentifierLen - suffixLen

		// Compute deterministic CRC32 hash of the full sanitized name.
		checksum := crc32.ChecksumIEEE([]byte(dbName))
		hashSuffix := fmt.Sprintf("%08x", checksum)

		// Truncate prefix and append hash suffix.
		dbName = dbName[:prefixLen] + pgHashSeparator + hashSuffix
	}

	return dbName
}

// sanitizedPgDBName converts a test name to a valid PostgreSQL database name.
// It converts to lowercase and replaces special characters with underscores.
// If the resulting name exceeds PostgreSQL's 63-byte identifier limit, it is
// truncated with a deterministic CRC32 hash suffix to prevent collisions from
// long subtest names that share the same prefix.
func sanitizedPgDBName(t *testing.T) string {
	t.Helper()

	dbName := sanitizePgDBNameString(t.Name())

	if len(t.Name()) > pgMaxIdentifierLen {
		t.Logf("database name truncated to %d characters with hash suffix: %s",
			pgMaxIdentifierLen, dbName)
	}

	return dbName
}

// NewTestStore creates a new PostgreSQL database connection with migrations
// applied. Each parallel subtest must call NewTestStore itself rather than
// sharing a store created by the parent test. When a parent test creates the
// store and its subtests call t.Parallel(), the parent finishes and releases
// its parallel slot while the subtests are still running. A new parent test
// fills that slot and opens another store, but the original subtests still
// hold their connections. This leads to more open connections than the parallel
// limit allows, exhausting the PostgreSQL connection pool. Avoid this by
// creating NewTestStore inside each parallel subtest so its lifecycle is tied
// to the subtest's parallel slot.
func NewTestStore(t *testing.T) *pgTestStore {
	t.Helper()

	return NewTestStoreWithDerive(t, mockDeriveFunc())
}

// NewTestStoreWithDerive creates a new PostgreSQL database for testing with the
// provided address derivation function.
func NewTestStoreWithDerive(t *testing.T,
	deriveAddress db.AddressDerivationFunc) *pgTestStore {

	t.Helper()

	store, _ := newReopenableTestStore(t, deriveAddress)

	return store
}

// newReopenableTestStore retains the same database configuration across opens
// so batch tests can prove progress survives a closed connection pool.
func newReopenableTestStore(t *testing.T,
	deriveAddress db.AddressDerivationFunc) (*pgTestStore,
	func() *pgTestStore) {

	t.Helper()

	testConnStr := newPostgresMigratedDSN(t)
	identity, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)

	cfg := pg.Config{
		Dsn:            testConnStr,
		MaxConnections: 0,
		DeriveAddress:  deriveAddress,
		Identity:       identity,
	}

	open := func() *pgTestStore {
		native, err := pg.NewStore(t.Context(), cfg)
		require.NoError(t, err, "failed to create postgres store")

		// Keep the administration adapter in the harness, sharing the exact
		// native pool that normal Store operations use.
		store := &pgTestStore{
			Store: native,
			sqlDB: stdlib.OpenDBFromPool(native.Pool()),
		}

		t.Cleanup(func() {
			_ = store.Close()
		})

		return store
	}

	return open(), open
}

// getPGAdminDB returns the process-shared admin connection and base DSN.
func getPGAdminDB(ctx context.Context) (*sql.DB, string, error) {
	pgAdminDBOnce.Do(func() {
		initCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx), pgInitTimeout,
		)
		defer cancel()

		var container *postgres.PostgresContainer

		container, errPGAdminDB = GetPostgresContainer(initCtx)
		if errPGAdminDB != nil {
			return
		}

		pgAdminDSN, errPGAdminDB = container.ConnectionString(
			initCtx, "sslmode=disable",
		)
		if errPGAdminDB != nil {
			return
		}

		pgAdminDB, errPGAdminDB = sql.Open("pgx", pgAdminDSN)
		if errPGAdminDB != nil {
			return
		}

		errPGAdminDB = pgAdminDB.PingContext(initCtx)
		if errPGAdminDB != nil {
			_ = pgAdminDB.Close()
			pgAdminDB = nil
		}
	})

	return pgAdminDB, pgAdminDSN, errPGAdminDB
}

// ensurePostgresTemplate creates and migrates pgTemplateDBName once per
// container, then closes the Store so parallel tests can clone it cleanly.
func ensurePostgresTemplate(ctx context.Context) error {
	pgTemplateOnce.Do(func() {
		initCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx), pgInitTimeout,
		)
		defer cancel()

		var (
			adminDB  *sql.DB
			adminDSN string
		)

		adminDB, adminDSN, errPGTemplate = getPGAdminDB(initCtx)
		if errPGTemplate != nil {
			return
		}

		_, errPGTemplate = adminDB.ExecContext(
			initCtx, "CREATE DATABASE "+pgTemplateDBName,
		)
		if errPGTemplate != nil {
			return
		}

		var identity db.DatabaseIdentity

		identity, errPGTemplate = db.NewDatabaseIdentity(
			&chaincfg.RegressionNetParams, nil,
		)
		if errPGTemplate != nil {
			return
		}

		templateDSN := strings.Replace(
			adminDSN, "/postgres?", "/"+pgTemplateDBName+"?", 1,
		)

		store, err := pg.NewStore(initCtx, pg.Config{
			Dsn:            templateDSN,
			MaxConnections: 1,
			Identity:       identity,
		})
		if err != nil {
			errPGTemplate = err
			return
		}

		errPGTemplate = store.Close()
	})

	return errPGTemplate
}

// createPostgresTestDB creates a per-test PostgreSQL database cloned from
// pgTemplateDBName when useTemplate is true or empty otherwise, returning its
// DSN.
func createPostgresTestDB(t *testing.T, useTemplate bool) string {
	t.Helper()

	ctx := t.Context()
	adminDB, connStr, err := getPGAdminDB(ctx)
	require.NoError(t, err, "failed to get postgres admin DB")

	dbName := sanitizedPgDBName(t)
	stmt := "CREATE DATABASE " + dbName

	if useTemplate {
		require.NoError(
			t, ensurePostgresTemplate(ctx),
			"failed to initialize postgres template database",
		)

		stmt += " TEMPLATE " + pgTemplateDBName

		// Serialize CREATE DATABASE ... TEMPLATE so parallel tests do
		// not hit PostgreSQL's source-database lock (SQLSTATE 55006).
		pgTemplateMu.Lock()
		defer pgTemplateMu.Unlock()
	}

	_, err = adminDB.ExecContext(ctx, stmt)
	require.NoError(t, err, "failed to create test database")

	return strings.Replace(connStr, "/postgres?", "/"+dbName+"?", 1)
}

// newPostgresIdentityDSN uses admin SQL to isolate one schema-absent DSN.
func newPostgresIdentityDSN(t *testing.T) string {
	t.Helper()

	return createPostgresTestDB(t, false)
}

// newPostgresMigratedDSN clones the pre-migrated pgTemplateDBName database for
// a test.
func newPostgresMigratedDSN(t *testing.T) string {
	t.Helper()

	return createPostgresTestDB(t, true)
}

// postgresDatabaseIdentityFixture exposes PostgreSQL setup behind the shared
// contract while keeping the concrete NewStore call visible in this file.
func postgresDatabaseIdentityFixture(t *testing.T,
	dsn string) databaseIdentityFixture {

	t.Helper()

	return databaseIdentityFixture{
		driver: "pgx",
		source: dsn,
		open: func(identity db.DatabaseIdentity) (
			io.Closer, error) {

			store, err := pg.NewStore(
				t.Context(), pg.Config{Dsn: dsn, Identity: identity},
			)
			if store == nil {
				return nil, err
			}

			return store, err
		},
		malformations: map[string][]string{
			// Preserve the marker table while removing its required row.
			"missing singleton": {
				"DELETE FROM btcwallet.database_identity",
			},
			// Replace the marker with one missing every identity column.
			"unreadable table": {
				"DROP TABLE btcwallet.database_identity",
				"CREATE TABLE btcwallet.database_identity (id SMALLINT)",
			},
			// Remove constraints so PostgreSQL can persist oversized magic.
			"invalid stored value": {
				"DROP TABLE btcwallet.database_identity",
				`CREATE TABLE btcwallet.database_identity (
					id SMALLINT PRIMARY KEY,
					genesis_hash BYTEA NOT NULL,
					network_magic BIGINT NOT NULL,
					signet_challenge_digest BYTEA
				)`,
				`INSERT INTO btcwallet.database_identity VALUES (
					1, decode(repeat('00', 32), 'hex'), 4294967296, NULL
				)`,
			},
		},
	}
}

// newDatabaseIdentityFixture gives the shared contract one isolated database.
func newDatabaseIdentityFixture(t *testing.T) databaseIdentityFixture {
	t.Helper()

	return postgresDatabaseIdentityFixture(t, newPostgresIdentityDSN(t))
}

// TestPostgresDatabaseIdentityRejectsPopulatedSchema proves startup does not
// add any relation beside foreign state in an unmarked wallet namespace.
func TestPostgresDatabaseIdentityRejectsPopulatedSchema(t *testing.T) {
	// Arrange: Seed a function-only schema to prove non-adoption.
	dsn := newPostgresIdentityDSN(t)
	q := "CREATE FUNCTION btcwallet.f() RETURNS int LANGUAGE SQL RETURN 1"
	seed, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	_, err = seed.ExecContext(t.Context(), "CREATE SCHEMA btcwallet")
	require.NoError(t, err)
	_, err = seed.ExecContext(t.Context(), q)
	require.NoError(t, err)
	fixture := postgresDatabaseIdentityFixture(t, dsn)
	identity, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)

	// Act: Attempt startup, then count every durable schema relation.
	store, openErr := openAndCloseIdentityStore(t, fixture, identity)

	var functionPresent, relationsAbsent bool

	inspectErr := seed.QueryRowContext(t.Context(), `
		SELECT
			to_regprocedure('btcwallet.f()') IS NOT NULL,
			NOT EXISTS (
				SELECT 1 FROM pg_class AS c
				JOIN pg_namespace AS n ON n.oid = c.relnamespace
				WHERE n.nspname = 'btcwallet'
			)
	`).Scan(&functionPresent, &relationsAbsent)
	closeErr := seed.Close()

	// Assert: The function remains and no identity, migration, or wallet
	// relation was added.
	require.ErrorIs(t, openErr, db.ErrDatabaseIdentityMismatch)
	require.Nil(t, store)
	require.NoError(t, errors.Join(inspectErr, closeErr))
	require.True(t, functionPresent)
	require.True(t, relationsAbsent)
}

// childSpendingTxIDs reads active direct children from retained input facts.
// Include confirmed children because lifecycle tests assert both states.
func childSpendingTxIDs(t *testing.T, store *pgTestStore, walletID uint32,
	txHash chainhash.Hash) []int64 {

	t.Helper()

	// No Store method or sqlc query lists active direct children, including
	// confirmed ones: ListConflictingTransactions finds competing spenders,
	// and ListUnminedTransactions excludes confirmed rows. Read retained
	// input facts directly to check lifecycle effects without adding a
	// production query used only by tests.
	rows, err := store.DB().QueryContext(
		t.Context(), `
		SELECT DISTINCT i.tx_id FROM tx_inputs AS i
		JOIN transactions AS t ON t.wallet_id = i.wallet_id AND t.id = i.tx_id
		WHERE i.wallet_id = $1 AND i.prev_tx_hash = $2
		AND t.tx_status IN (0, 1) ORDER BY i.tx_id
	`, walletID, txHash[:],
	)
	require.NoError(t, err)

	defer func() { require.NoError(t, rows.Close()) }()

	var ids []int64
	for rows.Next() {
		var id int64

		require.NoError(t, rows.Scan(&id))

		ids = append(ids, id)
	}

	require.NoError(t, rows.Err())

	return ids
}

// txIDByHash returns the database row ID for the given wallet-scoped
// transaction hash and reports whether the row exists.
func txIDByHash(t *testing.T, store *pgTestStore, walletID uint32,
	txHash chainhash.Hash) (int64, bool) {

	t.Helper()

	meta, err := store.Queries().GetTransactionMetaByHash(
		t.Context(), sqlc.GetTransactionMetaByHashParams{
			WalletID: int64(walletID),
			TxHash:   txHash[:],
		},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false
		}

		require.NoError(t, err)
	}

	return meta.ID, true
}

// setTxStatus rewrites one wallet-scoped transaction row to the provided
// status using the internal status-update query.
func setTxStatus(t *testing.T, store *pgTestStore, walletID uint32,
	txHash chainhash.Hash, status db.TxStatus) {

	t.Helper()

	txID, ok := txIDByHash(t, store, walletID, txHash)
	require.True(t, ok)

	rows, err := store.Queries().UpdateTransactionStatusByIDs(
		t.Context(), sqlc.UpdateTransactionStatusByIDsParams{
			WalletID: int64(walletID),
			Status:   int16(status),
			TxIds:    []int64{txID},
		},
	)
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)
}

// walletUtxoExists reports whether one wallet-scoped outpoint is currently
// present in the UTXO set.
func walletUtxoExists(t *testing.T, store *pgTestStore,
	walletID uint32,
	outPoint wire.OutPoint) bool {

	t.Helper()

	_, err := store.Queries().GetUtxoIDByOutpoint(
		t.Context(), sqlc.GetUtxoIDByOutpointParams{
			WalletID:    int64(walletID),
			TxHash:      outPoint.Hash[:],
			OutputIndex: int32(outPoint.Index),
		},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}

		require.NoError(t, err)
	}

	return true
}

// walletUtxoSpent distinguishes an eligible claim from a missing credit.
// Ownership must survive before unavailable funding can count as spent.
func walletUtxoSpent(t *testing.T, store *pgTestStore, walletID uint32,
	outPoint wire.OutPoint) bool {

	t.Helper()

	_, err := store.Queries().GetWalletCreditByOutpoint(
		t.Context(), sqlc.GetWalletCreditByOutpointParams{
			WalletID: int64(walletID), TxHash: outPoint.Hash[:],
			OutputIndex: int32(outPoint.Index),
		},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}

	require.NoError(t, err)

	return !walletUtxoExists(t, store, walletID, outPoint)
}

// insertReplacementEdge records one replacement edge between two wallet-scoped
// transaction rows.
func insertReplacementEdge(t *testing.T, store *pgTestStore, walletID uint32,
	replacedID, replacementID int64) {

	t.Helper()

	_, err := store.DB().ExecContext(
		t.Context(),
		"INSERT INTO tx_replacements (wallet_id, replaced_tx_id, "+
			"replacement_tx_id) VALUES ($1, $2, $3)",
		int64(walletID), replacedID, replacementID,
	)
	require.NoError(t, err)
}

// leaseRows returns the number of lease rows the wallet holds.
func leaseRows(t *testing.T, store *pgTestStore, walletID uint32) int {
	t.Helper()

	var count int

	err := store.DB().QueryRowContext(
		t.Context(),
		"SELECT COUNT(*) FROM utxo_leases WHERE wallet_id = $1",
		int64(walletID),
	).Scan(&count)
	require.NoError(t, err)

	return count
}

// replacementRows returns the number of replacement edges the wallet holds.
func replacementRows(t *testing.T, store *pgTestStore, walletID uint32) int {
	t.Helper()

	var count int

	err := store.DB().QueryRowContext(
		t.Context(),
		"SELECT COUNT(*) FROM tx_replacements WHERE wallet_id = $1",
		int64(walletID),
	).Scan(&count)
	require.NoError(t, err)

	return count
}

// rejectBranchRowDelete installs a trigger that aborts the removal of one
// transaction row, so a test can prove the whole write rolls back. The hash is
// inlined because CREATE TRIGGER takes no bind parameters.
func rejectBranchRowDelete(t *testing.T, store *pgTestStore,
	txHash chainhash.Hash) {

	t.Helper()

	_, err := store.DB().ExecContext(
		t.Context(),
		`CREATE FUNCTION reject_branch_row_delete() RETURNS TRIGGER AS $$
		BEGIN
			RAISE EXCEPTION 'injected delete failure';
		END;
		$$ LANGUAGE plpgsql`,
	)
	require.NoError(t, err)

	_, err = store.DB().ExecContext(
		t.Context(),
		fmt.Sprintf(
			"CREATE TRIGGER reject_branch_row_delete BEFORE DELETE ON "+
				"transactions FOR EACH ROW WHEN "+
				"(old.tx_hash = decode('%x', 'hex')) "+
				"EXECUTE FUNCTION reject_branch_row_delete()",
			txHash[:],
		),
	)
	require.NoError(t, err)
}

// TestPostgresMigrationConstructorFailureReleasesPool proves metadata startup
// failure returns its borrowed connection instead of exhausting the only slot.
func TestPostgresMigrationConstructorFailureReleasesPool(t *testing.T) {
	t.Parallel()

	// Arrange: Leave the wallet schema absent so metadata creation fails only
	// after the migration driver acquires its dedicated connection.
	cfg, err := pgxpool.ParseConfig(newPostgresIdentityDSN(t))
	require.NoError(t, err)

	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })

	// Act: Enter public migration setup, then require another native borrower
	// to obtain the same pool slot under a deadline after the failure.
	migrationErr := pgschema.ApplyMigrations(t.Context(), sqlDB)

	ctx, cancel := context.WithTimeout(t.Context(), db.DefaultConnectionTimeout)
	defer cancel()

	conn, acquireErr := pool.Acquire(ctx)
	require.NoError(t, acquireErr)

	defer conn.Release()

	var one int

	err = conn.QueryRow(ctx, "SELECT 1").Scan(&one)

	// Assert: The absent namespace is the intended constructor failure, and
	// native SQL still works because setup returned the dedicated connection.
	// golang-migrate stores the driver cause in OrigErr instead of Unwrap.
	var migrationFailure *migratedb.Error
	require.ErrorAs(t, migrationErr, &migrationFailure)

	var pgErr *pgconn.PgError
	require.ErrorAs(t, migrationFailure.OrigErr, &pgErr)
	require.Equal(t, "3F000", pgErr.Code)
	require.NoError(t, err)
	require.Equal(t, 1, one)
}

// TestPostgresMigrationFailureReleasesPool proves an Up failure returns its
// borrowed one-slot connection after driver construction succeeds.
func TestPostgresMigrationFailureReleasesPool(t *testing.T) {
	t.Parallel()

	// Arrange: Seed only dirty migration metadata, allowing driver setup to
	// succeed while forcing Up to reject state before applying wallet SQL.
	cfg, err := pgxpool.ParseConfig(newPostgresIdentityDSN(t))
	require.NoError(t, err)

	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	_, err = sqlDB.ExecContext(t.Context(), `
		CREATE SCHEMA btcwallet;
		CREATE TABLE btcwallet.schema_migrations (
			version BIGINT PRIMARY KEY, dirty BOOLEAN NOT NULL
		);
		INSERT INTO btcwallet.schema_migrations VALUES (1, true)
	`)
	require.NoError(t, err)

	// Act: Run the public migration API against dirty metadata, then borrow
	// the sole native slot with a deadline to expose a retained connection.
	migrationErr := pgschema.ApplyMigrations(t.Context(), sqlDB)

	ctx, cancel := context.WithTimeout(t.Context(), db.DefaultConnectionTimeout)
	defer cancel()

	conn, acquireErr := pool.Acquire(ctx)
	require.NoError(t, acquireErr)

	defer conn.Release()

	var one int

	err = conn.QueryRow(ctx, "SELECT 1").Scan(&one)

	// Assert: Up reported its intended dirty-state failure while the caller's
	// pool remains open and can execute native queries after migration cleanup.
	var dirtyErr gomigrate.ErrDirty
	require.ErrorAs(t, migrationErr, &dirtyErr)
	require.NoError(t, err)
	require.Equal(t, 1, one)
}

// TestPostgresStoreReusesSingleConnection verifies migration and administration
// return the only pool slot for a subsequent public Store read.
func TestPostgresStoreReusesSingleConnection(t *testing.T) {
	t.Parallel()

	// Arrange: Open the normal Store with a one-slot pool and its harness-only
	// administration adapter. Startup already claims identity before migration.
	identity, err := db.NewDatabaseIdentity(&chaincfg.RegressionNetParams, nil)
	require.NoError(t, err)
	native, err := pg.NewStore(t.Context(), pg.Config{
		Dsn:            newPostgresIdentityDSN(t),
		Identity:       identity,
		MaxConnections: 1,
	})
	require.NoError(t, err)

	store := &pgTestStore{
		Store: native,
		sqlDB: stdlib.OpenDBFromPool(native.Pool()),
	}
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	ctx, cancel := context.WithTimeout(t.Context(), db.DefaultConnectionTimeout)
	defer cancel()

	// Act: Borrow through the administration adapter, then read through the
	// public Store while that adapter remains open. Both need the only slot.
	pingErr := store.DB().PingContext(ctx)
	wallets, readErr := store.ListWallets(ctx, db.ListWalletsQuery{
		Page: newTestReq[uint32](t, 1),
	})

	// Assert: Successful operations and an empty result prove the borrowed
	// slot was returned before the Store or administration adapter was closed.
	require.NoError(t, pingErr)
	require.NoError(t, readErr)
	require.Empty(t, wallets.Items)
}

// txInputOutPoints reads the documented input facts through the existing DB
// fixture, preserving stored positions so mapping errors cannot hide in order.
func txInputOutPoints(t *testing.T, store *pgTestStore, walletID uint32,
	txHash chainhash.Hash) map[int64]wire.OutPoint {

	t.Helper()

	txID, ok := txIDByHash(t, store, walletID, txHash)
	require.True(t, ok)

	rows, err := store.DB().QueryContext(t.Context(), `
		SELECT input_index, prev_tx_hash, prev_output_index FROM tx_inputs
		WHERE wallet_id = $1 AND tx_id = $2 ORDER BY input_index
	`, walletID, txID)
	require.NoError(t, err)

	defer func() { require.NoError(t, rows.Close()) }()

	inputs := make(map[int64]wire.OutPoint)
	for rows.Next() {
		var (
			index       int64
			prevHash    []byte
			outputIndex int64
		)

		require.NoError(t, rows.Scan(&index, &prevHash, &outputIndex))

		hash, err := chainhash.NewHash(prevHash)
		require.NoError(t, err)

		output, err := db.Int64ToUint32(outputIndex)
		require.NoError(t, err)

		inputs[index] = wire.OutPoint{
			Hash:  *hash,
			Index: output,
		}
	}

	require.NoError(t, rows.Err())

	return inputs
}

// TestPostgresCreateDerivedAccountsSingleCommit verifies PostgreSQL persists
// all accounts created in a batch within one transaction (single distinct
// xmin across all inserted rows).
func TestPostgresCreateDerivedAccountsSingleCommit(t *testing.T) {
	t.Parallel()

	// Arrange: prepare 8 purpose-1017 accounts for a fresh PostgreSQL wallet.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "batch-single-commit-pg")
	scope1017 := db.KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	schema := db.ScopeAddrMap[db.KeyScopeBIP0084]
	accts := make([]db.BatchDerivedAccount, 8)
	accts[0] = db.BatchDerivedAccount{
		Name:          "default",
		AccountNumber: 0,
	}

	for i := uint32(1); i < 8; i++ {
		accts[i] = db.BatchDerivedAccount{
			Name:          fmt.Sprintf("act:%d", i),
			AccountNumber: i,
		}
	}

	// Act: insert the batch through CreateDerivedAccounts.
	got, err := store.CreateDerivedAccounts(
		t.Context(), db.CreateDerivedAccountsParams{
			WalletID:    walletID,
			Scope:       scope1017,
			AddrSchema:  &schema,
			Accounts:    accts,
			NoChainSync: true,
		}, SpendableDeriveFn(),
	)

	// Assert: all 8 rows share one PostgreSQL commit transaction (xmin).
	require.NoError(t, err)
	require.Len(t, got, 8)

	scopeID := GetKeyScopeID(t, store.Queries(), walletID, scope1017)

	var rowCount, xminCount int

	err = store.DB().QueryRowContext(
		t.Context(),
		"SELECT count(*), count(DISTINCT xmin::text) "+
			"FROM accounts WHERE scope_id = $1",
		scopeID,
	).Scan(&rowCount, &xminCount)
	require.NoError(t, err)
	require.Equal(t, 8, rowCount)
	require.Equal(t, 1, xminCount)
}

// outputsToWatchViewExists checks PostgreSQL information_schema for the
// outputs_to_watch view inside the wallet schema.
func outputsToWatchViewExists(t *testing.T, dbConn *sql.DB) bool {
	t.Helper()

	var count int

	err := dbConn.QueryRowContext(
		t.Context(),
		"SELECT COUNT(*) FROM information_schema.views "+
			"WHERE table_schema = $1 AND table_name = $2",
		pgschema.WalletSchemaName, "outputs_to_watch",
	).Scan(&count)
	require.NoError(t, err)

	return count > 0
}

// TestCreateWalletCanceledWhilePostgresPoolExhausted verifies that a waiting
// Create abandons connection admission before it can claim a mutation.
func TestCreateWalletCanceledWhilePostgresPoolExhausted(t *testing.T) {
	t.Parallel()

	// Arrange: Hold every connection of the Store's actual pgx pool.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())
	pool := store.Pool()
	held := make([]*pgxpool.Conn, 0, pool.Config().MaxConns)

	releasePool := func() {
		for _, conn := range held {
			conn.Release()
		}

		held = nil
	}
	defer releasePool()

	for range pool.Config().MaxConns {
		conn, err := pool.Acquire(t.Context())
		require.NoError(t, err)

		held = append(held, conn)
	}

	caller, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	owner, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()

	admission, release := db.NewWalletCreateAdmission(caller, owner)
	defer release()

	params := CreateWalletParamsFixture("blocked-create")
	params.Admission = admission

	// Act: Request creation while the pool stays exhausted.
	info, err := store.CreateWallet(admission.Context(), params)

	// Assert: The request settles before any held connection is released,
	// and no wallet or account artifacts survive reopening.
	require.Nil(t, info)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, admission.CallerError(), context.DeadlineExceeded)
	releasePool()
	require.NoError(t, store.Close())
	store = reopen()
	assertNoWalletGenesis(t, store.DB())
}
