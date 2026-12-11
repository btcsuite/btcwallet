package db

import (
	"context"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/waddrmgr"
)

// Validate checks wallet creation parameters for store-level invariants.
// Every wallet must store the key-derivation parameters and script crypto key;
// spendable wallets must include private wallet secret material, while
// watch-only wallets must not include it.
func (p *CreateWalletParams) Validate() error {
	if len(p.MasterKeyPrivParams) == 0 {
		return fmt.Errorf("wallet %q master private parameters: %w", p.Name,
			ErrMissingField)
	}

	if len(p.EncryptedCryptoScriptKey) == 0 {
		return fmt.Errorf("wallet %q encrypted script crypto key: %w", p.Name,
			ErrMissingField)
	}

	err := p.validateInitialImportedAccounts()
	if err != nil {
		return err
	}

	return p.validateSecretOwnership()
}

// validateInitialImportedAccounts rejects imports that set fields genesis
// owns: the wallet ID and the commit decision.
func (p *CreateWalletParams) validateInitialImportedAccounts() error {
	for _, acct := range p.InitialImportedAccounts {
		if acct.WalletID != 0 || acct.DryRun {
			return fmt.Errorf("wallet %q initial imported account "+
				"%q: wallet ID and dry run are set by genesis: %w",
				p.Name, acct.Name, ErrInvalidParam)
		}
	}

	return nil
}

// validateSecretOwnership requires private secrets on spendable wallets and
// refuses them, including derived initial accounts, on watch-only wallets.
func (p *CreateWalletParams) validateSecretOwnership() error {
	if !p.IsWatchOnly {
		if len(p.EncryptedCryptoPrivKey) == 0 {
			return fmt.Errorf("wallet %q private crypto key: %w", p.Name,
				ErrMissingField)
		}

		if len(p.EncryptedMasterPrivKey) == 0 {
			return fmt.Errorf("wallet %q master HD private key: %w", p.Name,
				ErrMissingField)
		}

		return nil
	}

	if len(p.EncryptedCryptoPrivKey) == 0 &&
		len(p.EncryptedMasterPrivKey) == 0 &&
		len(p.InitialAccounts) == 0 {

		return nil
	}

	if len(p.InitialAccounts) > 0 {
		return fmt.Errorf(
			"watch-only wallet %q initial derived accounts: %w",
			p.Name, ErrWatchOnlyViolation,
		)
	}

	return fmt.Errorf("watch-only wallet %q private secrets: %w", p.Name,
		ErrWatchOnlyViolation)
}

// CreateWalletOps is the backend adapter the shared CreateWallet workflow
// uses after the backend has already validated the public request.
//
// The shared creation algorithm is intentionally ordered:
//   - insert the wallet row first to allocate the stable wallet ID
//   - insert wallet secrets second using that allocated ID
//   - insert wallet sync state third using the same ID
//   - insert any pre-derived initial accounts fourth using that ID
//   - insert any prepared initial imported accounts fifth using that ID
//   - fetch the created wallet info last using backend-local row conversion
//
// The adapter methods map directly to those transactional stages so the shared
// helper owns the sequencing while each backend keeps sqlc binding shapes,
// nullable handling, and final wallet-row conversion local.
type CreateWalletOps interface {
	// CreateWallet inserts the wallet row and returns its allocated ID.
	CreateWallet(ctx context.Context, params CreateWalletParams) (int64, error)

	// InsertWalletSecrets inserts the wallet secret row for the allocated
	// wallet ID.
	InsertWalletSecrets(ctx context.Context, walletID int64,
		params CreateWalletParams) error

	// InsertWalletSyncState inserts the initial sync-state row for the
	// allocated wallet ID.
	InsertWalletSyncState(ctx context.Context, walletID int64,
		birthday time.Time) error

	// InsertInitialAccount inserts one pre-derived account-zero row and
	// its scope and secret rows for the allocated wallet ID inside the
	// same genesis transaction.
	InsertInitialAccount(ctx context.Context,
		params CreateDerivedAccountParams,
		derive AccountDerivationFunc) error

	// ListWalletAccounts lists the wallet's accounts inside the genesis
	// transaction, so imports can be identity-checked against them.
	ListWalletAccounts(ctx context.Context, walletID uint32) ([]AccountInfo,
		error)

	// InsertInitialImportedAccount inserts one prepared imported account
	// for the allocated wallet ID inside the same genesis transaction and
	// returns it. The caller checks its XPub identity.
	InsertInitialImportedAccount(ctx context.Context,
		params CreateImportedAccountParams) (*AccountInfo, error)

	// GetWalletByID fetches and normalizes the created wallet row using
	// backend-local query and conversion logic.
	GetWalletByID(ctx context.Context, walletID int64) (*WalletInfo, error)
}

// CreateWalletWithOps runs the backend-independent CreateWallet write workflow
// once the caller has already validated params and opened a backend-specific
// SQL transaction.
//
// The helper owns only the ordered transactional sequencing. It does not
// validate the public request, but it does fetch the created wallet through the
// adapter after the write stages succeed.
func CreateWalletWithOps(ctx context.Context, params CreateWalletParams,
	ops CreateWalletOps) (*WalletInfo, error) {

	err := params.Admission.Claim()
	if err != nil {
		return nil, err
	}

	walletID, err := ops.CreateWallet(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("create wallet: %w", err)
	}

	err = ops.InsertWalletSecrets(ctx, walletID, params)
	if err != nil {
		return nil, fmt.Errorf("insert wallet secrets: %w", err)
	}

	err = ops.InsertWalletSyncState(ctx, walletID, params.Birthday)
	if err != nil {
		return nil, fmt.Errorf("insert wallet sync state: %w", err)
	}

	err = insertInitialAccounts(ctx, walletID, params.InitialAccounts, ops)
	if err != nil {
		return nil, err
	}

	err = insertInitialImportedAccounts(
		ctx, walletID, params.InitialImportedAccounts, ops,
	)
	if err != nil {
		return nil, err
	}

	info, err := ops.GetWalletByID(ctx, walletID)
	if err != nil {
		return nil, fmt.Errorf("fetch created wallet: %w", err)
	}

	return info, nil
}

// insertInitialAccounts converts the allocated wallet ID once and persists
// every pre-derived default account-zero entry in order inside the active
// genesis transaction.
func insertInitialAccounts(ctx context.Context, walletID int64,
	accounts []InitialDerivedAccount, ops CreateWalletOps) error {

	if len(accounts) == 0 {
		return nil
	}

	uid, err := Int64ToUint32(walletID)
	if err != nil {
		return fmt.Errorf(
			"convert wallet ID for initial accounts: %w", err,
		)
	}

	accountZero := uint32(waddrmgr.DefaultAccountNum)

	// Persist all pre-derived initial accounts inside the same genesis
	// transaction before reading the wallet back so account rows commit
	// atomically with wallet secrets and any account refusal rolls back
	// wallet creation.
	for _, acct := range accounts {
		derived := acct.Derived
		acctParams := CreateDerivedAccountParams{
			WalletID:      uid,
			Scope:         acct.Scope,
			Name:          waddrmgr.DefaultAccountName,
			AccountNumber: &accountZero,
		}
		derive := func(_ context.Context, _ KeyScope, _ uint32,
			_ bool) (*DerivedAccountData, error) {

			return derived, nil
		}

		err = ops.InsertInitialAccount(ctx, acctParams, derive)
		if err != nil {
			return fmt.Errorf(
				"insert initial account %v: %w",
				acct.Scope, err,
			)
		}
	}

	return nil
}

// insertInitialImportedAccounts persists prepared imports in request order
// inside the active genesis transaction, so any refusal rolls back the wallet.
// It lists the wallet once and checks each import against an index of earlier
// owners, keeping the work linear in the number of imports.
func insertInitialImportedAccounts(ctx context.Context, walletID int64,
	accounts []CreateImportedAccountParams, ops CreateWalletOps) error {

	if len(accounts) == 0 {
		return nil
	}

	uid, err := Int64ToUint32(walletID)
	if err != nil {
		return fmt.Errorf(
			"convert wallet ID for initial imported accounts: %w", err,
		)
	}

	existing, err := ops.ListWalletAccounts(ctx, uid)
	if err != nil {
		return fmt.Errorf("list accounts for initial imports: %w", err)
	}

	index := NewAccountIdentityIndex(existing, len(accounts))
	for _, acct := range accounts {
		acct.WalletID = uid

		// Check after insertion so occupied names and numbers keep
		// precedence over identity collisions.
		info, err := ops.InsertInitialImportedAccount(ctx, acct)
		if err == nil {
			err = index.Add(*info)
		}

		if err != nil {
			return fmt.Errorf("insert initial imported account %q: %w",
				acct.Name, err)
		}
	}

	return nil
}
