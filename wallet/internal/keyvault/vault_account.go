package keyvault

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/snacl"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// DeriveAccount derives the account at m/purpose'/coin'/account' from the
// unlocked HD root and returns its storable material. See Vault for the
// contract.
func (v *WalletVault) DeriveAccount(scope waddrmgr.KeyScope,
	account uint32) (*db.DerivedAccountData, error) {

	data, err := v.deriveAccount(scope, account, (*snacl.CryptoKey).Encrypt)
	if err != nil {
		return nil, fmt.Errorf("wallet %d vault DeriveAccount: %w",
			v.walletID, err)
	}

	return data, nil
}

// accountEncryptor seals a serialized account private key. Production uses
// CryptoKey.Encrypt; tests retain its plaintext argument to observe cleanup,
// or pause or panic to check the guard. It is vault-owned code, never supplied
// by Wallet callers.
type accountEncryptor func(*snacl.CryptoKey, []byte) ([]byte, error)

// deriveAccount owns the whole guarded derivation. It uses only runtime state,
// so it never touches the Store and is safe inside a Store transaction. encrypt
// must not retain the crypto key or its plaintext argument.
func (v *WalletVault) deriveAccount(scope waddrmgr.KeyScope, account uint32,
	encrypt accountEncryptor) (*db.DerivedAccountData, error) {

	v.mtx.Lock()
	defer v.mtx.Unlock()

	if v.unlockedState == nil {
		return nil, ErrVaultLocked
	}

	// A watch-only vault has no private crypto key, so this also refuses
	// watch-only wallets before any derivation.
	cryptoKey, err := v.selectUnlockedCryptoKey(waddrmgr.CKTPrivate)
	if err != nil {
		return nil, err
	}

	data, err := deriveAccountMaterial(
		v.unlockedState.hdRootKey, cryptoKey, scope, account, encrypt,
	)
	if errors.Is(err, errInvalidAccountChild) {
		return nil, fmt.Errorf("%w: %w", db.ErrAccountChildUnavailable, err)
	}

	return data, err
}

// deriveAccountMaterial derives one account's public key, encrypted private
// key, and master key fingerprint from root and cryptoKey. Both unlocked
// WalletVault.DeriveAccount and spendable genesis creation share this helper
// so account material and key zeroing stay in one place.
func deriveAccountMaterial(root *hdkeychain.ExtendedKey,
	cryptoKey *snacl.CryptoKey, scope waddrmgr.KeyScope, account uint32,
	encrypt accountEncryptor) (*db.DerivedAccountData, error) {

	rootPubKey, err := root.ECPubKey()
	if err != nil {
		return nil, fmt.Errorf("master pubkey: %w", err)
	}

	accountPriv, err := DeriveAccountKey(root, scope, account)
	if err != nil {
		return nil, fmt.Errorf("derive account: %w", err)
	}
	defer accountPriv.Zero()

	accountPub, err := accountPriv.Neuter()
	if err != nil {
		return nil, fmt.Errorf("neuter account key: %w", err)
	}

	// String returns an immutable copy of the xprv that cannot be cleared
	// (ADR 0010). Clear the byte copy that the cipher reads.
	plaintext := []byte(accountPriv.String())
	defer clear(plaintext)

	ciphertext, err := encrypt(cryptoKey, plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt account priv: %w", err)
	}

	return &db.DerivedAccountData{
		PublicKey:            []byte(accountPub.String()),
		EncryptedPrivateKey:  ciphertext,
		MasterKeyFingerprint: db.MasterKeyFingerprint(rootPubKey),
	}, nil
}
