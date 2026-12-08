package keyvault

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestDeriveChildMatchesLegacyOnCleanParent regression-guards the
// runtime-check helper: for a 32-byte parent (the common case for every
// existing wallet), DeriveChild must produce the exact same child
// bytes that the legacy DeriveNonStandard path would have, because that
// path is what every previously-persisted btcwallet key was derived
// under. Diverging here would silently lose UTXOs at any address that
// already lives on disk.
func TestDeriveChildMatchesLegacyOnCleanParent(t *testing.T) {
	t.Parallel()

	seed := bytes.Repeat([]byte{0xAA}, hdkeychain.RecommendedSeedLen)
	masterKey, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)
	require.False(
		t, masterKey.IsAffectedByIssue172(),
		"test seed should produce a full 32-byte master key",
	)

	for _, i := range []uint32{
		hdkeychain.HardenedKeyStart,
		hdkeychain.HardenedKeyStart + 1,
		hdkeychain.HardenedKeyStart + 7,
		hdkeychain.HardenedKeyStart + 49,
		hdkeychain.HardenedKeyStart + 84,
	} {
		got, err := DeriveChild(masterKey, i)
		require.NoError(t, err)

		//nolint:staticcheck
		want, err := masterKey.DeriveNonStandard(i)
		require.NoError(t, err)

		require.Equal(
			t, want.String(), got.String(),
			"DeriveChild(%d) must match DeriveNonStandard on a clean parent",
			i,
		)
	}
}

// TestDeriveAccountKeyShortCoinKeyMatchesWaddrmgr verifies that when the
// intermediate coin-type key has a <32-byte scalar (BIP-32 issue #172),
// DeriveAccountKey keeps the legacy non-standard derivation for account 0
// while using standard 32-byte derivation for account > 0 to match waddrmgr's
// Base58Check-reloaded coin-type key.
func TestDeriveAccountKeyShortCoinKeyMatchesWaddrmgr(t *testing.T) {
	t.Parallel()

	// Arrange: Build a deterministic regtest seed whose m/1017'/1' coin-type
	// key triggers IsAffectedByIssue172, then simulate waddrmgr's Base58Check
	// round-trip of that coin-type key to obtain the reference account keys.
	mustKey := func(k *hdkeychain.ExtendedKey,
		err error) *hdkeychain.ExtendedKey {

		t.Helper()
		require.NoError(t, err)
		t.Cleanup(k.Zero)

		return k
	}

	seed := make([]byte, hdkeychain.RecommendedSeedLen)
	binary.BigEndian.PutUint32(seed[:4], 717)

	root := mustKey(hdkeychain.NewMaster(seed, &chaincfg.RegressionNetParams))
	scope := waddrmgr.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}

	purposeKey := mustKey(
		DeriveChild(root, scope.Purpose+hdkeychain.HardenedKeyStart),
	)
	coinKey := mustKey(
		DeriveChild(purposeKey, scope.Coin+hdkeychain.HardenedKeyStart),
	)
	require.True(
		t, coinKey.IsAffectedByIssue172(),
		"test vector coin-type key must have a <32-byte scalar",
	)

	// Reload coinKey from Base58Check just as waddrmgr does from storage,
	// left-padding the short scalar to 32 bytes for nonzero accounts.
	reloadedCoinKey := mustKey(hdkeychain.NewKeyFromString(coinKey.String()))
	require.False(t, reloadedCoinKey.IsAffectedByIssue172())

	const testAccount = uint32(6)

	wantAcc0 := mustKey(DeriveChild(coinKey, hdkeychain.HardenedKeyStart))
	stdAcc0 := mustKey(reloadedCoinKey.Derive(hdkeychain.HardenedKeyStart))
	wantAcc6 := mustKey(
		reloadedCoinKey.Derive(testAccount + hdkeychain.HardenedKeyStart),
	)
	nonStdAcc6 := mustKey(
		DeriveChild(coinKey, testAccount+hdkeychain.HardenedKeyStart),
	)

	// Act: Derive account 0 and account 6 through DeriveAccountKey.
	gotAcc0 := mustKey(DeriveAccountKey(root, scope, 0))
	gotAcc6 := mustKey(DeriveAccountKey(root, scope, testAccount))

	// Assert: Account 0 matches the in-memory non-standard derivation (and
	// differs from the 32-byte reloaded derivation), while account 6 matches
	// waddrmgr's reloaded 32-byte derivation (and differs from non-standard).
	require.Equal(t, wantAcc0.String(), gotAcc0.String())
	require.NotEqual(t, stdAcc0.String(), gotAcc0.String())
	require.Equal(t, wantAcc6.String(), gotAcc6.String())
	require.NotEqual(t, nonStdAcc6.String(), gotAcc6.String())
}
