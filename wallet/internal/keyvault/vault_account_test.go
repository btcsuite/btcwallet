package keyvault

import (
	"bytes"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/snacl"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// errSealFailed is returned by a test encryptor to simulate a cipher failure.
var errSealFailed = errors.New("seal failed")

// TestWalletVaultDeriveAccount verifies the vault derives the BIP44 account
// from its unlocked HD root and returns only public facts and ciphertext. The
// vault has no Store, so any Store access would panic: derivation must run
// from runtime state alone, as it does inside a Store transaction.
func TestWalletVaultDeriveAccount(t *testing.T) {
	t.Parallel()

	// Arrange: An unlocked spendable vault and the expected account key,
	// walked from the same root along m/84'/1'/9'.
	vault := NewWalletVault(nil, 7, false)
	vault.unlockedState = makeUnlockedState(t)
	t.Cleanup(vault.Lock)

	root := vault.unlockedState.hdRootKey
	scope := waddrmgr.KeyScope{Purpose: 84, Coin: 1}

	want := root
	for _, index := range []uint32{84, 1, 9} {
		var err error

		want, err = DeriveChild(want, index+hdkeychain.HardenedKeyStart)
		require.NoError(t, err)
	}

	wantPub, err := want.Neuter()
	require.NoError(t, err)
	rootPub, err := root.ECPubKey()
	require.NoError(t, err)

	// Act: Derive the account through the public vault operation.
	data, err := vault.DeriveAccount(scope, 9)

	// Assert: The public key and fingerprint match, and the ciphertext opens
	// under the private crypto key to the account's extended private key.
	require.NoError(t, err)
	require.Equal(t, []byte(wantPub.String()), data.PublicKey)
	require.Equal(
		t, db.MasterKeyFingerprint(rootPub), data.MasterKeyFingerprint,
	)

	plaintext, err := vault.unlockedState.cryptoKeyPrivate.Decrypt(
		data.EncryptedPrivateKey,
	)
	require.NoError(t, err)
	require.Equal(t, want.String(), string(plaintext))
}

// TestWalletVaultDeriveAccountLocked verifies a locked vault refuses
// derivation with ErrVaultLocked, which Wallet maps to a state error.
func TestWalletVaultDeriveAccountLocked(t *testing.T) {
	t.Parallel()

	// Arrange: A locked spendable vault.
	vault := NewWalletVault(nil, 7, false)

	// Act: Try to derive an account.
	data, err := vault.DeriveAccount(waddrmgr.KeyScopeBIP0084, 0)

	// Assert: The lock state refuses without material.
	require.ErrorIs(t, err, ErrVaultLocked)
	require.Nil(t, data)
}

// TestWalletVaultDeriveAccountWatchOnly verifies an unlocked watch-only vault,
// which holds no private crypto key or HD root, refuses derivation.
func TestWalletVaultDeriveAccountWatchOnly(t *testing.T) {
	t.Parallel()

	// Arrange: A watch-only vault unlocked with only its script key.
	vault := NewWalletVault(nil, 7, true)
	vault.unlockedState = &unlockedState{cryptoKeyScript: snacl.CryptoKey{1}}
	t.Cleanup(vault.Lock)

	// Act: Try to derive an account.
	data, err := vault.DeriveAccount(waddrmgr.KeyScopeBIP0084, 0)

	// Assert: The missing private crypto key refuses without material.
	require.ErrorIs(t, err, errUnsupportedCryptoKeyType)
	require.Nil(t, data)
}

// TestWalletVaultDeriveAccountNumberTooHigh verifies an account above the
// BIP44 range keeps the Store's exhaustion identity, which Wallet reports as
// ErrAccountDerivationExhausted.
func TestWalletVaultDeriveAccountNumberTooHigh(t *testing.T) {
	t.Parallel()

	// Arrange: An unlocked spendable vault.
	vault := NewWalletVault(nil, 7, false)
	vault.unlockedState = makeUnlockedState(t)
	t.Cleanup(vault.Lock)

	// Act: Request the first number above the account range.
	data, err := vault.DeriveAccount(
		waddrmgr.KeyScopeBIP0084, db.MaxAccountNumber+1,
	)

	// Assert: The range error refuses without material.
	require.ErrorIs(t, err, db.ErrMaxAccountNumberReached)
	require.Nil(t, data)
}

// TestWalletVaultDeriveAccountGuardJoinsCleanup uses the private guarded phase
// because the public operation exposes neither its plaintext nor an in-guard
// pause. Lock must wait for an active derivation and its cleanup.
func TestWalletVaultDeriveAccountGuardJoinsCleanup(t *testing.T) {
	t.Parallel()

	// Arrange: Pause the real derivation inside its encrypt step, keeping a
	// reference to the serialized account key it seals.
	vault := NewWalletVault(nil, 7, false)
	vault.unlockedState = makeUnlockedState(t)
	t.Cleanup(vault.Lock)

	var plaintext []byte

	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	result := make(chan error, 1)
	go func() {
		_, err := vault.deriveAccount(
			waddrmgr.KeyScopeBIP0084, 3,
			func(key *snacl.CryptoKey, secret []byte) ([]byte, error) {
				plaintext = secret

				close(entered)
				<-release

				return key.Encrypt(secret)
			},
		)
		result <- err
	}()

	<-entered

	// Act: Probe the guard and start Lock while derivation is paused.
	free := vault.mtx.TryLock()
	if free {
		vault.mtx.Unlock()
	}

	locked := make(chan bool, 1)
	go func() {
		vault.Lock()

		locked <- bytes.Equal(make([]byte, len(plaintext)), plaintext)
	}()

	// Assert: Lock returns only after derivation finished and cleared the
	// serialized account key.
	require.False(t, free, "DeriveAccount released the secret-use guard")
	require.Empty(t, locked)
	require.False(t, bytes.Equal(make([]byte, len(plaintext)), plaintext))
	close(release)
	require.NoError(t, <-result)
	require.True(t, <-locked, "Lock returned before plaintext cleanup")
	require.True(t, vault.IsLocked())
}

// TestWalletVaultDeriveAccountEncryptErrorCleanup verifies a cipher failure
// still clears the serialized account key and releases the guard. Only the
// private phase can observe that buffer.
func TestWalletVaultDeriveAccountEncryptErrorCleanup(t *testing.T) {
	t.Parallel()

	// Arrange: An unlocked vault whose encrypt step fails after reading the
	// serialized account key.
	vault := NewWalletVault(nil, 7, false)
	vault.unlockedState = makeUnlockedState(t)
	t.Cleanup(vault.Lock)

	var plaintext []byte

	// Act: Fail at the last step of the guarded phase.
	data, err := vault.deriveAccount(
		waddrmgr.KeyScopeBIP0084, 3,
		func(_ *snacl.CryptoKey, secret []byte) ([]byte, error) {
			plaintext = secret

			return nil, errSealFailed
		},
	)

	// Assert: The error returns no material, the key bytes are cleared and
	// the guard is free.
	require.ErrorIs(t, err, errSealFailed)
	require.Nil(t, data)
	require.NotEmpty(t, plaintext)
	require.Equal(t, make([]byte, len(plaintext)), plaintext)
	require.True(t, vault.mtx.TryLock())
	vault.mtx.Unlock()
}

// TestWalletVaultDeriveAccountPanicCleanup verifies unwinding from a panic in
// vault-owned code clears the serialized account key and releases the guard.
func TestWalletVaultDeriveAccountPanicCleanup(t *testing.T) {
	t.Parallel()

	// Arrange: An unlocked vault whose encrypt step panics after reading the
	// serialized account key.
	vault := NewWalletVault(nil, 7, false)
	vault.unlockedState = makeUnlockedState(t)
	t.Cleanup(vault.Lock)

	var plaintext []byte

	// Act: Panic while the guard is held.
	require.PanicsWithValue(t, "encrypt panic", func() {
		_, _ = vault.deriveAccount(
			waddrmgr.KeyScopeBIP0084, 3,
			func(_ *snacl.CryptoKey, secret []byte) ([]byte, error) {
				plaintext = secret

				panic("encrypt panic")
			},
		)
	})

	// Assert: The key bytes are cleared and the guard is usable again.
	require.NotEmpty(t, plaintext)
	require.Equal(t, make([]byte, len(plaintext)), plaintext)
	require.True(t, vault.mtx.TryLock())
	vault.mtx.Unlock()
}
