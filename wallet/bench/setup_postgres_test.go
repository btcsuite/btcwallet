//go:build test_db_postgres

package bench

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/pg"
	dockercontainer "github.com/docker/docker/api/types/container"
	"github.com/docker/go-connections/nat"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// benchmarkPostgresImage fixes the server build across measurements and keeps
// its pg_dump/pg_restore tools matched to the database being measured.
const benchmarkPostgresImage = "postgres:18-alpine@sha256:" +
	"9a8afca54e7861fd90fab5fdf4c42477a6b1cb7d293595148e674e0a3181de15"

// setupBenchmarkPostgres provisions the pinned server and owns its cleanup.
// Return its DSN so Wallet startup and snapshot commands share this container.
func setupBenchmarkPostgres(tb testing.TB) (*postgres.PostgresContainer,
	string) {

	tb.Helper()

	// SQL readiness waits through the image's bootstrap server.
	readiness := wait.ForSQL(
		"5432/tcp", "pgx",
		func(host string, port nat.Port) string {
			return fmt.Sprintf(
				"postgres://postgres:postgres@%s/postgres?sslmode=disable",
				net.JoinHostPort(host, port.Port()),
			)
		},
	)

	// Hosts whose published Docker ports are unreachable can reach the
	// server by container IP instead; wait for the server log rather than
	// a SQL probe through the mapped port.
	viaIP := os.Getenv("BTCWALLET_BENCH_PG_CONTAINER_IP") != ""

	var strategy wait.Strategy = readiness
	if viaIP {
		strategy = wait.ForLog(
			"database system is ready to accept connections",
		).WithOccurrence(2)
	}

	container, err := postgres.Run(
		tb.Context(), benchmarkPostgresImage,
		postgres.WithDatabase("postgres"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),

		// Retain native durability instead of the module's fsync=off default.
		testcontainers.WithCmd("postgres", "-c", "fsync=on"),
		testcontainers.WithWaitStrategyAndDeadline(
			2*time.Minute, strategy,
		),
		testcontainers.WithHostConfigModifier(
			func(config *dockercontainer.HostConfig) {
				config.NanoCPUs = 1_000_000_000
				config.Memory = 1 << 30
				config.CpusetCpus = os.Getenv(
					"BTCWALLET_BENCH_SERVER_CPUSET",
				)
			},
		),
	)

	// Early failures can return nil; startup/readiness failures can return a
	// partial container. Register cleanup before the fatal error check so a
	// partially started server is terminated when setup fails.
	if container != nil {
		tb.Cleanup(func() {
			ctx, cancel := context.WithTimeout(
				context.WithoutCancel(tb.Context()), time.Minute,
			)
			defer cancel()

			require.NoError(tb, container.Terminate(
				ctx, testcontainers.StopTimeout(0),
			))
		})
	}

	require.NoError(tb, err)

	if viaIP {
		ip, err := container.ContainerIP(tb.Context())
		require.NoError(tb, err)

		return container, fmt.Sprintf(
			"postgres://postgres:postgres@%s/postgres?sslmode=disable",
			net.JoinHostPort(ip, "5432"),
		)
	}

	dsn, err := container.ConnectionString(
		tb.Context(), "sslmode=disable",
	)
	require.NoError(tb, err)

	return container, dsn
}

// sqlBenchmarkFixture keeps the native container with the Manager configuration
// used for preparation, archive restore and measured reads in this invocation.
type sqlBenchmarkFixture struct {
	config    wallet.ManagerConfig
	container *postgres.PostgresContainer
}

// newSQLBenchmarkFixture provisions the native server before Wallet startup.
func newSQLBenchmarkFixture(tb testing.TB) *sqlBenchmarkFixture {
	tb.Helper()

	container, dsn := setupBenchmarkPostgres(tb)

	return &sqlBenchmarkFixture{
		config: wallet.ManagerConfig{
			Backend:     wallet.DBBackendPostgres,
			DataSource:  dsn,
			ChainParams: chaincfg.RegressionNetParams,
		},
		container: container,
	}
}

// openStore creates the native schema and returns the Store used to
// check fixture counts before snapshotting.
func (f *sqlBenchmarkFixture) openStore(tb testing.TB) (db.Store,
	func() error) {

	tb.Helper()

	identity, err := db.NewDatabaseIdentity(&f.config.ChainParams, nil)
	require.NoError(tb, err)

	store, err := pg.NewStore(tb.Context(), pg.Config{
		Dsn:      f.config.DataSource,
		Identity: identity,
	})
	require.NoError(tb, err)

	return store, store.Close
}

// snapshot dumps inside the pinned server image so client and server versions
// match. The common publisher owns closing the custom archive reader.
func (f *sqlBenchmarkFixture) snapshot(tb testing.TB) io.ReadCloser {
	tb.Helper()

	code, output, err := f.container.Exec(tb.Context(), []string{
		"pg_dump", "-U", "postgres", "-d", "postgres", "-Fc",
		"--no-owner", "--no-acl", "-f", "/tmp/benchmark.dump",
	})
	require.NoError(tb, err)
	diagnostic, err := io.ReadAll(output)
	require.NoError(tb, err)
	require.Zero(tb, code, "pg_dump: %s", diagnostic)
	source, err := f.container.CopyFileFromContainer(
		tb.Context(), "/tmp/benchmark.dump",
	)
	require.NoError(tb, err)

	return source
}

// restore replaces this invocation's database before Manager startup. Clean
// handles the first run's seeded database as well as a later cache hit.
func (f *sqlBenchmarkFixture) restore(tb testing.TB, fixture string) {
	tb.Helper()

	require.NoError(tb, f.container.CopyFileToContainer(
		tb.Context(), fixture, "/tmp/benchmark.dump", 0o600,
	))
	code, output, err := f.container.Exec(tb.Context(), []string{
		"pg_restore", "-U", "postgres", "-d", "postgres",
		"--exit-on-error", "--clean", "--if-exists", "--no-owner",
		"--no-acl", "/tmp/benchmark.dump",
	})
	require.NoError(tb, err)
	diagnostic, err := io.ReadAll(output)
	require.NoError(tb, err)
	require.Zero(tb, code, "pg_restore: %s", diagnostic)

	// Archives omit planner statistics. Analyze the private restore so timed
	// reads use data-aware plans without rebuilding saved data.
	require.NoError(tb, analyzeBenchmarkPostgres(tb.Context(), f.container))
}

// analyzeBenchmarkPostgres gives the fixture census and restored reads
// planner statistics based on their loaded wallet data.
func analyzeBenchmarkPostgres(ctx context.Context,
	container *postgres.PostgresContainer) error {

	code, output, err := container.Exec(ctx, []string{
		"psql", "-X", "-U", "postgres", "-d", "postgres",
		"-v", "ON_ERROR_STOP=1", "-c", "ANALYZE",
	})
	if err != nil {
		return fmt.Errorf("run ANALYZE: %w", err)
	}

	diagnostic, err := io.ReadAll(output)
	if err != nil {
		return fmt.Errorf("read ANALYZE output: %w", err)
	}

	if code != 0 {
		return fmt.Errorf("ANALYZE exited with %d: %s", code, diagnostic)
	}

	return nil
}
