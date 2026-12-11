package kvdb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/stretchr/testify/require"
)

// leanVectorsPath is the JSON emitted by the Lean model
// (formal/lean/scripts/EmitMigrationVectors.lean on wallet-diff-harness).
const leanVectorsPath = "../../../testdata/lean_migration_vectors.json"

// leanOmittedBucketKey names ADR 0021's omission bucket. It is spelled out
// here so the test compiles on branches that do not define it.
var leanOmittedBucketKey = []byte("account-fingerprint-omitted")

// leanOptResult is a model read result: ok with an optional value, or a
// named error.
type leanOptResult struct {
	Ok  *uint32
	Err string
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

// leanLayout is the model's KvFp: the native row value, the raw side-bucket
// value, and the omission marker.
type leanLayout struct {
	Native   uint32  `json:"native"`
	FpBucket []uint8 `json:"fpBucket"`
	Omitted  bool    `json:"omitted"`
}

// leanFpVector is one fingerprint vector.
type leanFpVector struct {
	Writer   string        `json:"writer"`
	Supplied *uint32       `json:"supplied"`
	Layout   leanLayout    `json:"layout"`
	ReadNew  leanOptResult `json:"readNew"`
	ReadLF   leanOptResult `json:"readLF"` //nolint:tagliatelle // Lean key.
}

// leanRule selects which model reader the branch under test implements:
// "lf" for master since ADR 0021 (btcwallet#1630) landed, and "new" for
// v0.19.0, which read a legacy zero imported fingerprint as unknown.
func leanRule() string {
	if r := os.Getenv("LEAN_FP_RULE"); r != "" {
		return r
	}

	return "lf"
}

// loadLeanFpVectors reads the fingerprint vectors.
func loadLeanFpVectors(t *testing.T) []leanFpVector {
	t.Helper()

	raw, err := os.ReadFile(leanVectorsPath)
	require.NoError(t, err)

	var v struct {
		Fingerprints []leanFpVector `json:"fingerprints"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))

	return v.Fingerprints
}

// leanAccountPub derives a depth-3 BIP84 account key.
func leanAccountPub(t *testing.T) *hdkeychain.ExtendedKey {
	t.Helper()

	key, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{0x4C}, hdkeychain.RecommendedSeedLen),
		&chaincfg.SimNetParams,
	)
	require.NoError(t, err)

	for _, idx := range []uint32{
		84 + hdkeychain.HardenedKeyStart, hdkeychain.HardenedKeyStart,
		hdkeychain.HardenedKeyStart,
	} {
		key, err = key.Derive(idx)
		require.NoError(t, err)
	}

	pub, err := key.Neuter()
	require.NoError(t, err)

	return pub
}

// writeLeanLayout writes a model layout byte for byte: the waddrmgr row
// through the v0.18.1 writer NewAccountWatchingOnly, then the raw side-bucket
// entries. It returns the account's waddrmgr slot.
func writeLeanLayout(t *testing.T, dbConn walletdb.DB, mgr *waddrmgr.Manager,
	name string, l leanLayout) uint32 {

	t.Helper()

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var slot uint32

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		slot, err = scopedMgr.NewAccountWatchingOnly(
			ns, name, leanAccountPub(t), l.Native, nil,
		)
		if err != nil {
			return err
		}

		key := newAccountCreatedAtKey(scope, slot)
		if l.FpBucket != nil {
			b, err := ns.CreateBucketIfNotExists(
				accountMasterFingerprintBucketKey,
			)
			if err != nil {
				return err
			}

			err = b.Put(key[:], l.FpBucket)
			if err != nil {
				return err
			}
		}

		if l.Omitted {
			b, err := ns.CreateBucketIfNotExists(leanOmittedBucketKey)
			if err != nil {
				return err
			}

			return b.Put(key[:], []byte{1})
		}

		return nil
	})
	require.NoError(t, err)

	return slot
}

// readLeanLayout reads back the raw layout the Store wrote for a slot.
func readLeanLayout(t *testing.T, dbConn walletdb.DB, mgr *waddrmgr.Manager,
	slot uint32) leanLayout {

	t.Helper()

	scope := waddrmgr.KeyScopeBIP0084
	scopedMgr, err := mgr.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var l leanLayout

	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		props, err := scopedMgr.AccountPropertiesUncached(ns, slot)
		if err != nil {
			return err
		}

		l.Native = props.MasterKeyFingerprint

		key := newAccountCreatedAtKey(scope, slot)

		fpBucket := ns.NestedReadBucket(accountMasterFingerprintBucketKey)
		if fpBucket != nil {
			if v := fpBucket.Get(key[:]); v != nil {
				l.FpBucket = append([]uint8{}, v...)
			}
		}

		if b := ns.NestedReadBucket(leanOmittedBucketKey); b != nil {
			l.Omitted = b.Get(key[:]) != nil
		}

		return nil
	})
	require.NoError(t, err)

	return l
}

// TestLeanFingerprintReaders writes every model layout (v0.18.1, v0.19.0,
// ADR 0021 and the rejected empty marker) byte for byte and checks the
// Store's account and child reads against the model reader for this branch.
func TestLeanFingerprintReaders(t *testing.T) {
	t.Parallel()

	rule := leanRule()

	for i, vec := range loadLeanFpVectors(t) {
		name := fmt.Sprintf("%s-%d", vec.Writer, i)
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want := vec.ReadNew
			if rule == "lf" {
				want = vec.ReadLF
			}

			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)
			mgr := newSpendableAddrMgr(t, dbConn)
			store := NewStore(dbConn, nil, mgr)

			writeLeanLayout(t, dbConn, mgr, name, vec.Layout)

			acctName := name

			acct, err := store.GetAccount(t.Context(), db.GetAccountQuery{
				Scope: db.KeyScopeBIP0084, Name: &acctName,
				SkipBalance: true,
			})
			if want.Err != "" {
				require.Equal(t, "badWidth", want.Err)
				require.ErrorIs(t, err, errMasterFingerprintUnexpectedSize)

				return
			}

			require.NoError(t, err)
			require.Equal(t, want.Ok, acct.MasterKeyFingerprint,
				"account read, layout %+v", vec.Layout)

			child, err := store.NewDerivedAddress(t.Context(),
				db.NewDerivedAddressParams{
					AccountName: name, Scope: db.KeyScopeBIP0084,
				},
			)
			require.NoError(t, err)
			require.Equal(t, want.Ok, child.MasterKeyFingerprint,
				"child read, layout %+v", vec.Layout)
		})
	}
}

// TestLeanFingerprintWriter checks the Store's imported-account writer
// against the model writer for this branch (writeNew or writeLF): the
// native row value, the side-bucket bytes and the omission marker.
func TestLeanFingerprintWriter(t *testing.T) {
	t.Parallel()

	rule := leanRule()

	for i, vec := range loadLeanFpVectors(t) {
		if vec.Writer != rule {
			continue
		}

		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()

			dbConn, cleanup := newTestDB(t)
			t.Cleanup(cleanup)
			mgr := newSpendableAddrMgr(t, dbConn)
			store := NewStore(dbConn, nil, mgr)

			info, err := store.CreateImportedAccount(t.Context(),
				db.CreateImportedAccountParams{
					Name:              "lean",
					Scope:             db.KeyScopeBIP0084,
					PublicKey:         []byte(leanAccountPub(t).String()),
					MasterFingerprint: vec.Supplied,
				},
			)
			require.NoError(t, err)

			require.NotNil(t, info.AccountID)
			got := readLeanLayout(t, dbConn, mgr, *info.AccountID)

			want := vec.Layout
			if len(want.FpBucket) == 0 {
				want.FpBucket = nil
			}

			require.Equal(t, want, got)
		})
	}
}
