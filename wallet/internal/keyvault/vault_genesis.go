package keyvault

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/snacl"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// CreateWalletSecrets generates the initial encrypted secret material for a new
// wallet, mirroring the genesis waddrmgr.Create performs for the legacy
// backend. It derives a master private key from privatePassphrase, generates
// fresh script (and, for spendable wallets, private) crypto keys, encrypts
// them, and — for a spendable wallet — encrypts the master HD private key
// under the private crypto key. The result is the db.WalletSecrets the store
// persists and that WalletVault.Unlock later reproduces via
// decryptWalletSecrets.
//
// A watch-only wallet holds no signing material, so only the script crypto key
// is produced and hdRootKey is ignored (it may be nil or neutered). Every
// wallet requires a non-empty privatePassphrase because it protects the script
// crypto key. A spendable wallet additionally requires a non-nil, private
// hdRootKey. Violations are rejected before any secret material is derived.
//
// The returned secrets contain only ciphertext. Every plaintext buffer this
// function controls is zeroed before returning; the copies it cannot wipe are
// the immutable strings returned by hdRootKey.String() and each default
// account's accountPriv.String(), which Go keeps read-only on the heap until
// garbage collected.
// CreateWalletSecrets derives a new SQL wallet's secrets (and, for spendable
// wallets, encrypted account-zero material for all canonical default scopes)
// at the production scrypt cost. Tests that cannot afford it call
// createWalletSecretsWithScrypt directly with cheaper parameters. Cancellation
// is checked before and after scrypt and between default-account derivations.
func CreateWalletSecrets(ctx context.Context, privatePassphrase []byte,
	hdRootKey *hdkeychain.ExtendedKey, watchOnly bool) (*db.WalletSecrets,
	[]db.InitialDerivedAccount, error) {

	return createWalletSecretsWithScrypt(
		ctx, privatePassphrase, hdRootKey, watchOnly,
		&waddrmgr.DefaultScryptOptions,
	)
}

// createWalletSecretsWithScrypt is CreateWalletSecrets with the key-derivation
// cost as a parameter, so tests can use FastScryptOptions.
func createWalletSecretsWithScrypt(ctx context.Context,
	privatePassphrase []byte, hdRootKey *hdkeychain.ExtendedKey,
	watchOnly bool, scrypt *waddrmgr.ScryptOptions) (*db.WalletSecrets,
	[]db.InitialDerivedAccount, error) {

	// Validate the genesis inputs up front, before any secret material is
	// derived or persisted. Watch-only wallets accept a nil (or neutered)
	// root key but still require a passphrase for their script key.
	err := ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	err = validateGenesisInputs(privatePassphrase, hdRootKey, watchOnly)
	if err != nil {
		return nil, nil, err
	}

	// Derive the master private key from the passphrase using the supplied
	// scrypt parameters. NewSecretKey generates a fresh salt and derives
	// the key; Marshal persists the parameters (salt + N/R/P), not the key
	// itself, so Unlock can re-derive it from the same passphrase.
	masterKey, err := snacl.NewSecretKey(
		&privatePassphrase, scrypt.N, scrypt.R, scrypt.P,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("new master private key: %w", err)
	}
	defer masterKey.Zero()

	// Scrypt runs synchronously. Observe cancellation as soon as it
	// returns, and let the deferred wipe release the derived key.
	err = ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	// Every wallet, watch-only included, protects scripts with a script
	// crypto key encrypted under the master key.
	cryptoKeyScript, err := snacl.GenerateCryptoKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate crypto key script: %w", err)
	}
	defer cryptoKeyScript.Zero()

	encryptedCryptoKeyScript, err := masterKey.Encrypt(cryptoKeyScript[:])
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt crypto key script: %w", err)
	}

	secrets := &db.WalletSecrets{
		MasterPrivParams:         masterKey.Marshal(),
		EncryptedCryptoScriptKey: encryptedCryptoKeyScript,
	}

	// A watch-only wallet has no private signing material, so the script
	// key is all it needs.
	if watchOnly {
		return secrets, nil, nil
	}

	initialAccounts, err := prepareSpendableGenesis(
		ctx, masterKey, hdRootKey, secrets,
	)
	if err != nil {
		return nil, nil, err
	}

	return secrets, initialAccounts, nil
}

// prepareSpendableGenesis adds the encrypted private root and account-zero
// material while the caller's master key remains available.
func prepareSpendableGenesis(ctx context.Context, masterKey *snacl.SecretKey,
	hdRootKey *hdkeychain.ExtendedKey, secrets *db.WalletSecrets) (
	[]db.InitialDerivedAccount, error) {

	// A spendable wallet additionally holds a private crypto key protecting
	// private material, plus the master HD private key encrypted under it.
	cryptoKeyPrivate, err := snacl.GenerateCryptoKey()
	if err != nil {
		return nil, fmt.Errorf("generate crypto key private: %w", err)
	}
	defer cryptoKeyPrivate.Zero()

	encryptedCryptoKeyPrivate, err := masterKey.Encrypt(cryptoKeyPrivate[:])
	if err != nil {
		return nil, fmt.Errorf("encrypt crypto key private: %w", err)
	}

	// hdRootKey.String() returns an immutable plaintext xprv; that string
	// copy cannot be wiped, but the byte buffer we hand to Encrypt can, so
	// zero it once the ciphertext is produced.
	hdRootKeyBytes := []byte(hdRootKey.String())
	defer clear(hdRootKeyBytes)

	encryptedMasterHDPrivKey, err := cryptoKeyPrivate.Encrypt(
		hdRootKeyBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("encrypt master HD private key: %w", err)
	}

	secrets.EncryptedCryptoPrivKey = encryptedCryptoKeyPrivate
	secrets.EncryptedMasterHdPrivKey = encryptedMasterHDPrivKey

	// Derive encrypted account-zero material for all canonical default
	// scopes while cryptoKeyPrivate is live in memory so SQL spendable
	// genesis matches waddrmgr.Create without re-running scrypt.
	initialAccounts, err := deriveDefaultInitialAccounts(
		ctx, hdRootKey, cryptoKeyPrivate,
	)
	if err != nil {
		return nil, err
	}

	return initialAccounts, nil
}

// deriveDefaultInitialAccounts derives encrypted account-zero material for all
// canonical default key scopes during spendable SQL wallet creation.
func deriveDefaultInitialAccounts(ctx context.Context,
	hdRootKey *hdkeychain.ExtendedKey, cryptoKeyPrivate *snacl.CryptoKey) (
	[]db.InitialDerivedAccount, error) {

	// Walk waddrmgr.DefaultKeyScopes to match the legacy genesis scope
	// inventory and seal each account-zero private key under the live
	// cryptoKeyPrivate before createWalletSecretsWithScrypt zeroes it.
	initialAccounts := make(
		[]db.InitialDerivedAccount, 0, len(waddrmgr.DefaultKeyScopes),
	)
	for _, scope := range waddrmgr.DefaultKeyScopes {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		derived, err := deriveAccountMaterial(
			hdRootKey, cryptoKeyPrivate, scope,
			waddrmgr.DefaultAccountNum,
			(*snacl.CryptoKey).Encrypt,
		)
		if err != nil {
			return nil, fmt.Errorf(
				"derive default account %v: %w", scope, err,
			)
		}

		initialAccounts = append(
			initialAccounts, db.InitialDerivedAccount{
				Scope:   db.KeyScope(scope),
				Derived: derived,
			},
		)
	}

	return initialAccounts, nil
}

// validateGenesisInputs rejects invalid genesis inputs before any secret
// material is derived or persisted. Watch-only wallets accept a nil or
// neutered root key, but every wallet requires a non-empty private passphrase.
func validateGenesisInputs(privatePassphrase []byte,
	hdRootKey *hdkeychain.ExtendedKey, watchOnly bool) error {

	if len(privatePassphrase) == 0 {
		return fmt.Errorf("private passphrase: %w", ErrEmptyPassphrase)
	}

	if watchOnly {
		return nil
	}

	// A spendable wallet needs an HD root key to derive keys from.
	if hdRootKey == nil {
		return fmt.Errorf("%w: spendable wallet requires an HD root "+
			"key", errUnexpectedState)
	}

	// The root key must be private; a neutered/xpub key cannot serve as a
	// spendable wallet's master private key.
	if !hdRootKey.IsPrivate() {
		return errRootKeyNotPrivate
	}

	return nil
}
