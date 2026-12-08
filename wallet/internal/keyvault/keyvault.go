// Package keyvault defines the encryption boundary for wallet key material.
package keyvault

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/signing"
)

// ErrInvalidPassphrase reports that the provided vault passphrase is wrong.
var ErrInvalidPassphrase = errors.New("invalid vault passphrase")

// ErrEmptyPassphrase reports that wallet creation or passphrase rotation
// omitted a required passphrase.
var ErrEmptyPassphrase = errors.New("empty vault passphrase")

// ErrVaultLocked reports that an operation requiring unlocked runtime state
// was attempted while the vault was locked.
var ErrVaultLocked = errors.New("vault is locked")

// ErrScriptNotFound reports that the wallet stores no encrypted script for the
// selected script pubkey: the script pubkey is unknown, it has no secret row,
// or the row holds no script.
var ErrScriptNotFound = errors.New("no encrypted script")

// ErrNotImplemented reports that a vault does not serve an operation. Only the
// legacy kvdb vault returns it, for operations that its callers still run
// through UnsafeVault during the kvdb migration.
var ErrNotImplemented = errors.New("vault operation not implemented")

// ErrNoPrivateKey reports that the selected account stores no encrypted private
// key, as for watch-only accounts.
var ErrNoPrivateKey = errors.New("account has no private key")

// ErrVaultUnlocked reports that an unlock operation was attempted while the
// vault was already unlocked.
var ErrVaultUnlocked = errors.New("vault is already unlocked")

// Vault manages the lock lifecycle of wallet key material and the operations
// that keep plaintext secrets inside the vault.
type Vault interface {
	// Unlock unlocks the vault with the provided passphrase.
	//
	// If the passphrase is invalid, or the unlock operation fails, the vault
	// must remain locked. If Unlock is called while the vault is already
	// unlocked, it must return ErrVaultUnlocked without validating the provided
	// passphrase.
	//
	// Callers must not run Unlock concurrently with another Unlock or with
	// ChangePassphrase; Wallet serializes them on its main loop. That
	// exclusion lets the vault read credentials from the Store without
	// holding the guard that operations inside a Store transaction wait for.
	Unlock(ctx context.Context, passphrase []byte) error

	// Lock locks the vault and erases secret material from memory. Lock is
	// idempotent.
	Lock()

	// IsLocked reports whether the vault is currently locked.
	IsLocked() bool

	// Encrypt encrypts plaintext key material with the selected crypto key
	// type.
	Encrypt(keyType waddrmgr.CryptoKeyType, plaintext []byte) ([]byte, error)

	// DeriveAccount derives the hardened BIP44 account
	// m/scope.Purpose'/scope.Coin'/account' from the wallet's HD root. It
	// returns the account's extended public key, its extended private key
	// encrypted for storage, and the root key fingerprint; no plaintext
	// private key leaves the vault. The caller validates scope and account;
	// an account above db.MaxAccountNumber returns
	// db.ErrMaxAccountNumberReached. An invalid hardened account child
	// returns an error matching db.ErrAccountChildUnavailable; invalid
	// purpose or coin-type children do not.
	//
	// It uses only unlocked runtime state and never calls the Store, so a
	// caller may run it inside a Store transaction. A locked vault returns
	// ErrVaultLocked; a watch-only vault refuses before any derivation.
	DeriveAccount(scope waddrmgr.KeyScope, account uint32) (
		*db.DerivedAccountData, error)

	// DecryptScript returns the plaintext script stored for the output with
	// the given script pubkey, as a new copy that the caller owns. It
	// returns ErrVaultLocked if already locked, or ErrScriptNotFound when
	// no script is stored.
	DecryptScript(ctx context.Context, scriptPubKey []byte) ([]byte, error)

	// ECDH returns SHA256(compressed(d*remote)), where d is the private key
	// at path within scope and path.InternalAccount is the BIP44 account
	// number. The private key and shared point never leave the vault. An
	// account without a private key returns ErrNoPrivateKey.
	ECDH(ctx context.Context, scope waddrmgr.KeyScope,
		path waddrmgr.DerivationPath,
		remote *btcec.PublicKey) ([32]byte, error)

	// ChangePassphrase re-wraps the persisted wallet secrets according to
	// params.
	//
	// Invalid parameters take precedence over context and backend-specific
	// errors. A request with no selected passphrase or an incomplete private
	// old/new pair returns ErrEmptyPassphrase before any secret is read or
	// mutated.
	//
	// The rotation preserves the vault's original locked/unlocked state: an
	// unlocked vault stays unlocked with its runtime keys unchanged, and a
	// locked vault leaves no decrypted state behind. The old passphrase is
	// required even while locked, because a locked vault holds no decrypted
	// keys and must re-derive the old master key from the persisted
	// parameters before re-wrapping under the new one.
	//
	// Callers must not run ChangePassphrase concurrently with Unlock or
	// another ChangePassphrase; see Unlock.
	ChangePassphrase(ctx context.Context,
		params ChangePassphraseParams) error

	// PubKey returns the public key of the selected private key. It
	// derives through the private key, so it also serves hardened
	// children, which an account XPub cannot derive.
	//
	// A selector that signing.ValidateKeySelector refuses returns
	// signing.ErrInvalidKeySelector, and a locked vault returns
	// ErrVaultLocked, both before any Store read. An unlocked vault returns
	// ErrNoPrivateKey for an account or import without a private key,
	// including an import the Store reports as db.ErrSecretNotFound; kvdb
	// reports a script it does not know that way too. Other Store errors,
	// such as db.ErrAccountNotFound or the SQL db.ErrAddressNotFound for a
	// missing key, keep their identity. A Lock that lands after the Store
	// read still returns ErrVaultLocked.
	PubKey(ctx context.Context, sel signing.KeySelector) (*btcec.PublicKey,
		error)

	// SignDigest signs req.Digest with the selected key after applying
	// req.Tweak. It checks in PubKey's order: a request that fails
	// Validate returns its error (signing.ErrInvalidKeySelector or
	// signing.ErrInvalidMode), then a locked vault returns ErrVaultLocked,
	// both before any Store read. After the read it reports errors as
	// PubKey does. The private key and every intermediate secret are
	// cleared before it returns.
	SignDigest(ctx context.Context, req signing.DigestRequest) (
		signing.Signature, error)
}

// UnsafeVault is a Vault that exposes plaintext secrets to its callers.
//
// Decrypt hands secret material, including private keys, to code outside the
// vault, so the vault cannot clear it or make Lock wait for its use. ADR 0010
// replaces each Decrypt caller with a typed vault operation. Do not add new
// Decrypt callers.
type UnsafeVault interface {
	Vault

	// Decrypt decrypts ciphertext key material with the selected crypto key
	// type. The caller owns the plaintext and must clear it.
	Decrypt(keyType waddrmgr.CryptoKeyType, ciphertext []byte) ([]byte, error)

	// ExportPrivateKey returns an independent copy of the selected key for
	// SQL UnsafeSigner. The caller must zero it after use; Lock cannot clear
	// the copy. Selector, lock, and Store errors follow Vault.PubKey. Legacy
	// vaults return ErrNotImplemented.
	ExportPrivateKey(ctx context.Context, selector signing.KeySelector) (
		*btcec.PrivateKey, error)
}

// ErrPublicPassphraseUnsupported reports that a backend was asked to rotate a
// public passphrase it does not have. SQL wallets protect all key material
// under one passphrase; only the legacy kvdb format keeps a separate public
// half.
var ErrPublicPassphraseUnsupported = errors.New(
	"public passphrase rotation unsupported",
)

// ChangePassphraseParams contains the passphrase halves to rotate.
//
// The two halves are independent because the legacy kvdb format protects
// public metadata and private key material under separate passphrases and can
// rotate either or both in one transaction. A non-nil old passphrase selects
// that half. Private rotation requires non-empty old and new passphrases;
// legacy public passphrases may be empty. At least one half must be selected.
type ChangePassphraseParams struct {
	// PublicOld and PublicNew contain the old and new public passphrases. A
	// non-nil PublicOld requests their rotation.
	//
	// Deprecated: only the legacy kvdb format has a separate public
	// passphrase. Remove these fields with kvdb support.
	PublicOld []byte
	PublicNew []byte

	// PrivateOld and PrivateNew contain the old and new private passphrases.
	// A non-nil PrivateOld requests their rotation.
	PrivateOld []byte
	PrivateNew []byte
}

// Validate verifies backend-neutral passphrase rotation requirements.
func (p ChangePassphraseParams) Validate() error {
	publicChangeSelected := p.PublicOld != nil
	privateChangeSelected := p.PrivateOld != nil

	if !privateChangeSelected && p.PrivateNew != nil {
		return fmt.Errorf("private old passphrase: %w", ErrEmptyPassphrase)
	}

	if !publicChangeSelected && !privateChangeSelected {
		return fmt.Errorf("no passphrase selected: %w", ErrEmptyPassphrase)
	}

	if privateChangeSelected && len(p.PrivateOld) == 0 {
		return fmt.Errorf("private old passphrase: %w", ErrEmptyPassphrase)
	}

	if privateChangeSelected && len(p.PrivateNew) == 0 {
		return fmt.Errorf("private new passphrase: %w", ErrEmptyPassphrase)
	}

	return nil
}
