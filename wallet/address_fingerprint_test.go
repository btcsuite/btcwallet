package wallet

import (
	"encoding/binary"
	"testing"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// verifyDerivedChildReportsRootFingerprint checks that a default seed-derived
// account and its child address report the same nonzero wallet root
// fingerprint across account metadata, address metadata, and PSBT derivation
// lookup.
func verifyDerivedChildReportsRootFingerprint(t *testing.T,
	manager *Manager) {

	t.Helper()

	// Arrange: Create a seed-derived wallet and select its default BIP84
	// account.
	w, err := manager.Create(t.Context(), sqliteCreateParams(t))
	require.NoError(t, err)

	want := w.masterFingerprint
	require.NotZero(t, want)

	selector := NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 0)

	// Act: Read the account, allocate a child address, and query both its
	// address metadata and PSBT derivation origin.
	acct, err := w.GetAccount(t.Context(), selector)
	require.NoError(t, err)

	child, err := w.NewAddress(t.Context(), selector, false)
	require.NoError(t, err)

	info, err := w.GetAddressInfo(t.Context(), GetAddressInfoQuery{
		Addr:        child.Addr,
		SkipBalance: true,
	})
	require.NoError(t, err)

	derivation, err := w.GetDerivationInfo(t.Context(), child.Addr)
	require.NoError(t, err)

	// Assert: Account metadata, child address metadata, and PSBT
	// derivation info all report the wallet's real root fingerprint. The
	// PSBT record holds the codec's little-endian integer for those bytes.
	wantFP := MasterFingerprint(want)
	require.Equal(t, &wantFP, acct.MasterKeyFingerprint)
	require.NotNil(t, child.Derivation)
	require.Equal(t, &wantFP, child.Derivation.MasterKeyFingerprint)
	require.NotNil(t, info.Derivation)
	require.Equal(t, &wantFP, info.Derivation.MasterKeyFingerprint)
	require.Equal(
		t, binary.BigEndian.AppendUint32(nil, want),
		binary.LittleEndian.AppendUint32(
			nil, derivation.MasterKeyFingerprint,
		),
	)
}

// TestDerivedChildReportsRootFingerprint verifies that a child address of a
// seed-derived default account reports the wallet's real root fingerprint on
// both kvdb and SQLite backends.
func TestDerivedChildReportsRootFingerprint(t *testing.T) {
	t.Parallel()

	t.Run("kvdb", func(t *testing.T) {
		t.Parallel()

		verifyDerivedChildReportsRootFingerprint(
			t, testKVDBManager(t),
		)
	})

	t.Run("sqlite", func(t *testing.T) {
		t.Parallel()

		verifyDerivedChildReportsRootFingerprint(
			t, testSQLiteManager(t),
		)
	})
}
