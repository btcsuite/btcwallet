package wallet

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sync/atomic"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	_ "github.com/jackc/pgx/v5/stdlib" // Registers the pgx driver.
	"github.com/stretchr/testify/require"
)

// leanVectorsPath is the JSON emitted by the Lean model
// (formal/lean/scripts/EmitMigrationVectors.lean on wallet-diff-harness).
const leanVectorsPath = "testdata/lean_migration_vectors.json"

// leanOptResult is a model read result: either ok with an optional number,
// or a named error.
type leanOptResult struct {
	Ok  *uint32 `json:"ok"`
	Err string  `json:"err"`
}

// UnmarshalJSON keeps {"ok": null} distinct from a missing ok key.
func (r *leanOptResult) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage

	err := json.Unmarshal(b, &raw)
	if err != nil {
		return err
	}

	if e, ok := raw["err"]; ok {
		return json.Unmarshal(e, &r.Err)
	}

	return json.Unmarshal(raw["ok"], &r.Ok)
}

// leanNumberVector is one public-import account number vector.
type leanNumberVector struct {
	Backend      string        `json:"backend"`
	ScopeGiven   bool          `json:"scopeGiven"`
	AccountIndex uint32        `json:"accountIndex"`
	Read         leanOptResult `json:"read"`
}

// leanVectors is the subset of the Lean output the wallet tests consume.
type leanVectors struct {
	AccountNumbers []leanNumberVector `json:"accountNumbers"`
}

// loadLeanVectors reads the Lean vectors.
func loadLeanVectors(t *testing.T) leanVectors {
	t.Helper()

	raw, err := os.ReadFile(leanVectorsPath)
	require.NoError(t, err)

	var v leanVectors
	require.NoError(t, json.Unmarshal(raw, &v))

	return v
}

// leanManager opens a fresh Manager for the named backend.
func leanManager(t *testing.T, backend string) *Manager {
	t.Helper()

	switch backend {
	case "kvdb":
		return testKVDBManager(t)

	case "sqlite":
		return testSQLiteManager(t)

	case "postgres":
		return leanPostgresManager(t)
	}

	t.Fatalf("unknown backend %s", backend)

	return nil
}

// leanPGCounter makes database names unique within one test process.
var leanPGCounter atomic.Uint64

// leanPostgresManager opens a Manager over a fresh database on the server
// named by LEAN_PG_DSN (a postgres:// URL to an admin database). The test is
// skipped when the variable is unset.
func leanPostgresManager(t *testing.T) *Manager {
	t.Helper()

	dsn := os.Getenv("LEAN_PG_DSN")
	if dsn == "" {
		t.Skip("LEAN_PG_DSN not set")
	}

	admin, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })

	name := fmt.Sprintf("lean_%d_%d", os.Getpid(), leanPGCounter.Add(1))
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+name)
	require.NoError(t, err)

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	u.Path = "/" + name

	m, err := NewManager(t.Context(), ManagerConfig{
		Backend:     DBBackendPostgres,
		DataSource:  u.String(),
		ChainParams: chainParams,
		ChainSource: createTestChain(t),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stopManagerForTest(t, m) })

	_, err = m.Start(t.Context())
	require.NoError(t, err)

	return m
}

// leanAccountKey derives the depth-3 BIP84 account key m/84'/0'/index'.
func leanAccountKey(t *testing.T, index uint32) *hdkeychain.ExtendedKey {
	t.Helper()

	root, err := hdkeychain.NewMaster(
		[]byte("lean-migration-conformance-seed!"), &chainParams,
	)
	require.NoError(t, err)

	key := root
	for _, child := range []uint32{
		84 + hdkeychain.HardenedKeyStart, hdkeychain.HardenedKeyStart,
		index + hdkeychain.HardenedKeyStart,
	} {
		key, err = key.DeriveNonStandard(child) //nolint:staticcheck
		require.NoError(t, err)
	}

	pub, err := key.Neuter()
	require.NoError(t, err)

	return pub
}

// TestLeanAccountNumberConformance checks the public import path against the
// Lean model's walletReadNum: each vector imports one depth-3 key into a fresh
// wallet and compares the number GetAccount reports, or the rejection.
func TestLeanAccountNumberConformance(t *testing.T) {
	t.Parallel()

	for _, vec := range loadLeanVectors(t).AccountNumbers {
		name := vec.Backend
		if vec.ScopeGiven {
			name += " scoped"
		}

		t.Run(fmt.Sprintf("%s %d", name, vec.AccountIndex), func(t *testing.T) {
			t.Parallel()

			m := leanManager(t, vec.Backend)
			w, err := m.Create(managerLifecycleCreateParams("lean"))
			require.NoError(t, err)

			params := ImportAccountParams{
				Name:     "lean-acct",
				XPub:     leanAccountKey(t, vec.AccountIndex),
				AddrType: waddrmgr.WitnessPubKey,
			}

			scope := waddrmgr.KeyScopeBIP0084
			if vec.ScopeGiven {
				params.Scope = &scope
			}

			info, err := w.ImportAccount(t.Context(), params, false)
			if vec.Read.Err != "" {
				require.Equal(t, "invalidParam", vec.Read.Err)
				require.ErrorIs(t, err, ErrInvalidParam)

				return
			}

			require.NoError(t, err)
			stored, err := w.GetAccount(
				t.Context(), NewAccountSelectorByName(scope, "lean-acct"),
			)
			require.NoError(t, err)
			require.Equal(t, info, stored)

			var got *uint32
			if stored.AccountNumber != nil {
				n := uint32(*stored.AccountNumber)
				got = &n
			}

			require.Equal(t, vec.Read.Ok, got, "index %d", vec.AccountIndex)
		})
	}
}

// TestLeanFingerprintCrossBackend checks cross_new_sql / cross_lf_sql on the
// public API: an imported account and its first child report the supplied
// fingerprint, with nil distinct from zero, on every backend.
func TestLeanFingerprintCrossBackend(t *testing.T) {
	t.Parallel()

	zero, typical := MasterFingerprint(0), MasterFingerprint(0xC0DEC0DE)
	cases := map[string]*MasterFingerprint{
		"nil": nil, "zero": &zero, "typical": &typical,
	}

	for _, backend := range []string{"kvdb", "sqlite", "postgres"} {
		for label, fp := range cases {
			t.Run(backend+" "+label, func(t *testing.T) {
				t.Parallel()

				m := leanManager(t, backend)
				w, err := m.Create(managerLifecycleCreateParams("lean"))
				require.NoError(t, err)

				scope := waddrmgr.KeyScopeBIP0084
				_, err = w.ImportAccount(t.Context(), ImportAccountParams{
					Name: "lean-acct", XPub: leanAccountKey(t, 3),
					Scope: &scope, MasterKeyFingerprint: fp,
				}, false)
				require.NoError(t, err)

				selector := NewAccountSelectorByName(scope, "lean-acct")
				acct, err := w.GetAccount(t.Context(), selector)
				require.NoError(t, err)
				require.Equal(t, fp, acct.MasterKeyFingerprint)

				child, err := w.NewAddress(t.Context(), selector, false)
				require.NoError(t, err)
				read, err := w.GetAddressInfo(t.Context(),
					GetAddressInfoQuery{Addr: child.Addr, SkipBalance: true})
				require.NoError(t, err)
				require.NotNil(t, read.Derivation)
				require.Equal(t, fp, read.Derivation.MasterKeyFingerprint)
				require.Equal(t, uint32(3), read.Derivation.Account)
			})
		}
	}
}

// TestLeanDerivedChildFingerprint checks the D1 candidate from the Lean model
// (d1_child_vs_account): the default account created with a seed wallet must
// report the same root fingerprint at the account and on its children, on
// every backend.
func TestLeanDerivedChildFingerprint(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"kvdb", "sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			m := leanManager(t, backend)
			params := sqliteCreateParams(t)
			w, err := m.Create(params)
			require.NoError(t, err)

			root, err := hdkeychain.NewMaster(params.Seed, &chainParams)
			require.NoError(t, err)
			rootPub, err := root.Neuter()
			require.NoError(t, err)

			want := w.masterFingerprint
			require.NotZero(t, want, "root %s", rootPub.String())

			scope := waddrmgr.KeyScopeBIP0084
			selector := NewAccountSelectorByNumber(scope, 0)
			acct, err := w.GetAccount(t.Context(), selector)
			require.NoError(t, err)
			require.NotNil(t, acct.MasterKeyFingerprint)
			require.Equal(t, want, uint32(*acct.MasterKeyFingerprint))

			child, err := w.NewAddress(t.Context(), selector, false)
			require.NoError(t, err)
			read, err := w.GetAddressInfo(t.Context(),
				GetAddressInfoQuery{Addr: child.Addr, SkipBalance: true})
			require.NoError(t, err)
			require.NotNil(t, read.Derivation)
			require.NotNil(t, read.Derivation.MasterKeyFingerprint)
			require.Equal(t, want,
				uint32(*read.Derivation.MasterKeyFingerprint),
				"child fingerprint differs from the account's")
		})
	}
}
