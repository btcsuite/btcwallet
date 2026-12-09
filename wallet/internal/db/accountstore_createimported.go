package db

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
)

// CreateImportedAccountInsertRequest carries the normalized account insert
// parameters for the shared imported-account creation workflow.
type CreateImportedAccountInsertRequest struct {
	// ScopeID is the resolved key-scope row ID for the account's scope pair.
	ScopeID int64

	// AccountNumber retains a known path while the key remains imported.
	AccountNumber *uint32

	// Name is the imported account's display name.
	Name string

	// PublicKey is the extended public key for the imported account.
	PublicKey []byte

	// MasterFingerprint is optional origin metadata. Nil binds SQL NULL;
	// a supplied zero retains that valid fingerprint value.
	MasterFingerprint *uint32

	// NoChainSync is the immutable automatic synchronization policy to store
	// with this account row.
	NoChainSync bool

	// AddrSchema overrides this account's branch types. Nil inherits the
	// scope schema, including for direct Store callers.
	AddrSchema *ScopeAddrSchema
}

// Validate validates required fields for creating an imported account.
func (params *CreateImportedAccountParams) Validate() error {
	if params.Name == "" {
		return ErrMissingAccountName
	}

	if len(params.PublicKey) == 0 {
		return ErrMissingAccountPublicKey
	}

	// A known number uses unhardened BIP32 bounds (full 31-bit unhardened
	// range on SQL) and derived-compatible branch rules without advancing
	// the derived account cursor.
	if params.AccountNumber != nil {
		err := validateAccountScopeAndSchema(
			params.Name, params.Scope, params.AddrSchema,
		)
		if err != nil {
			return err
		}

		if *params.AccountNumber >= hdkeychain.HardenedKeyStart {
			return fmt.Errorf("exact account number: %w",
				ErrInvalidParam)
		}

		return nil
	}

	return requireUnreservedAccountName(params.Name)
}

// ValidateWatchOnly prevents private-key material from entering a watch-only
// wallet. Signing wallets may also track externally held XPub accounts.
func (params *CreateImportedAccountParams) ValidateWatchOnly(
	walletIsWatchOnly bool) error {

	hasPrivateKey := len(params.EncryptedPrivateKey) > 0
	if walletIsWatchOnly && hasPrivateKey {
		return fmt.Errorf("wallet %d cannot create account %q: %w",
			params.WalletID, params.Name, ErrWatchOnlyViolation)
	}

	return nil
}

// CreateImportedAccountOps is the backend adapter the shared
// CreateImportedAccount workflow uses.
//
// The shared imported-account algorithm is intentionally ordered:
//   - validate the public request before any backend step runs
//   - load the wallet watch-only mode before enforcing wallet-mode invariants
//   - ensure the requested key scope exists before inserting the account
//   - insert the imported account row with the requested synchronization
//     policy and return only its created row ID
//   - optionally persist encrypted private material for spendable wallets
//   - reload the final AccountInfo from backend-specific account-property rows
//
// The adapter methods map directly to those stages so the shared helper keeps
// sequencing and invariants while each backend keeps sqlc query types, binding
// shapes, and row-to-AccountInfo conversions local.
type CreateImportedAccountOps interface {
	// PrepareWalletForAccountCreation returns the persisted wallet mode and
	// establishes backend serialization before any account write. PostgreSQL
	// locks the wallet row; SQLite serializes writers in its write transaction.
	PrepareWalletForAccountCreation(ctx context.Context,
		walletID uint32) (bool, error)

	// EnsureKeyScope returns the existing or newly created key-scope row ID for
	// the wallet/scope pair, using addrSchema when the caller overrides the
	// scope's default address schema.
	EnsureKeyScope(ctx context.Context, walletID uint32, scope KeyScope,
		addrSchema *ScopeAddrSchema) (int64, error)

	// CreateImportedAccount inserts the imported account row without
	// advancing the derived scope cursor, then returns the row ID.
	CreateImportedAccount(ctx context.Context,
		req CreateImportedAccountInsertRequest) (int64, error)

	// CreateAccountSecret persists encrypted private key material for
	// the imported account when the request includes it.
	CreateAccountSecret(ctx context.Context, accountID int64,
		encryptedPrivateKey []byte) error

	// GetAccountInfoByID reloads the final normalized public account
	// view for the created account row ID.
	GetAccountInfoByID(ctx context.Context, accountID int64) (*AccountInfo,
		error)
}

// validateCreateImportedParams runs the backend-independent validation
// sequence for the imported-account workflow before any backend write: basic
// field checks, the reserved-name guard, and the watch-only/private-key
// invariants resolved against the persisted wallet mode.
func validateCreateImportedParams(ctx context.Context,
	ops CreateImportedAccountOps, params CreateImportedAccountParams) error {

	err := params.Validate()
	if err != nil {
		return err
	}

	// PostgreSQL acquires its cooperative wallet-row lock here, after basic
	// request validation and before scope creation or account insertion.
	walletIsWatchOnly, err := ops.PrepareWalletForAccountCreation(
		ctx, params.WalletID,
	)
	if err != nil {
		return fmt.Errorf("wallet watch only: %w", err)
	}

	err = params.ValidateWatchOnly(walletIsWatchOnly)
	if err != nil {
		return err
	}

	return nil
}

// CreateImportedAccountWithOps runs the backend-independent imported-account
// workflow once the caller has opened a backend-specific SQL transaction.
//
// The helper owns the ordered sequencing so postgres and sqlite both validate
// before any backend step, enforce the same watch-only rules against the
// persisted wallet mode, create or reuse the same scope before the insert,
// optionally persist secret material only after the account exists, and return
// the same final AccountInfo shape loaded through backend-local conversions.
func CreateImportedAccountWithOps(ctx context.Context,
	params CreateImportedAccountParams,
	ops CreateImportedAccountOps) (*AccountInfo, error) {

	err := validateCreateImportedParams(ctx, ops, params)
	if err != nil {
		return nil, err
	}

	scopeID, err := ops.EnsureKeyScope(
		ctx, params.WalletID, params.Scope, params.AddrSchema,
	)
	if err != nil {
		return nil, fmt.Errorf("ensure scope: %w", err)
	}

	// Persist the account override even when EnsureKeyScope reused a scope
	// with different branch types; scope creation alone cannot retain it.
	return insertImportedAccountWithOps(ctx, ops, scopeID, params)
}

// insertImportedAccountWithOps writes one imported account row, persists any
// optional encrypted secret, and reloads the normalized AccountInfo.
func insertImportedAccountWithOps(ctx context.Context,
	ops CreateImportedAccountOps, scopeID int64,
	params CreateImportedAccountParams) (*AccountInfo, error) {

	insertReq := CreateImportedAccountInsertRequest{
		ScopeID:           scopeID,
		AccountNumber:     params.AccountNumber,
		Name:              params.Name,
		PublicKey:         params.PublicKey,
		MasterFingerprint: params.MasterFingerprint,
		NoChainSync:       params.NoChainSync,
		AddrSchema:        params.AddrSchema,
	}

	accountID, err := ops.CreateImportedAccount(ctx, insertReq)
	if err != nil {
		return nil, fmt.Errorf("create account: %w", err)
	}

	if len(params.EncryptedPrivateKey) > 0 {
		err = ops.CreateAccountSecret(
			ctx, accountID, params.EncryptedPrivateKey,
		)
		if err != nil {
			return nil, fmt.Errorf("insert account secrets: %w", err)
		}
	}

	accountInfo, err := ops.GetAccountInfoByID(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("get account info: %w", err)
	}

	return accountInfo, nil
}

// CreateImportedAccountsOps adds wallet-wide account listing to
// CreateImportedAccountOps for single-tx batch imported account creation.
type CreateImportedAccountsOps interface {
	CreateImportedAccountOps

	// ListWalletAccounts returns committed accounts for identity checks
	// inside the active write tx without loading balances.
	ListWalletAccounts(ctx context.Context, walletID uint32) ([]AccountInfo,
		error)
}

// ValidateImportedAccountsBatch validates batch invariants (no dry runs,
// uniform wallet ID, and per-item field validation) before opening a Store
// write tx. Callers must pass a non-empty slice; Store entry points
// short-circuit empty batches before calling this helper.
func ValidateImportedAccountsBatch(params []CreateImportedAccountParams) error {
	walletID := params[0].WalletID
	for _, item := range params {
		if item.DryRun {
			return fmt.Errorf("batch dry run: %w", ErrInvalidParam)
		}

		if item.WalletID != walletID {
			return fmt.Errorf("wallet ID mismatch: %w",
				ErrInvalidParam)
		}

		err := item.Validate()
		if err != nil {
			return err
		}
	}

	return nil
}

// CreateImportedAccountsWithOps locks, ensures each unique key scope once,
// inserts all imported accounts and optional secrets, and checks wallet-wide
// XPub identity uniqueness in one backend write tx. Callers must pass a
// non-empty slice validated with ValidateImportedAccountsBatch before opening
// the transaction.
func CreateImportedAccountsWithOps(ctx context.Context,
	params []CreateImportedAccountParams,
	ops CreateImportedAccountsOps) ([]AccountInfo, error) {

	// Acquire backend wallet lock once before reading existing accounts or
	// mutating scopes, then check watch-only compatibility for every item.
	existing, err := prepareBatchImportWallet(ctx, ops, params)
	if err != nil {
		return nil, err
	}

	scopeIDs := make(map[KeyScope]int64)
	results := make([]AccountInfo, 0, len(params))

	for _, item := range params {
		scopeID, err := ensureBatchScopeID(ctx, ops, scopeIDs, item)
		if err != nil {
			return nil, err
		}

		accountInfo, err := insertImportedAccountWithOps(
			ctx, ops, scopeID, item,
		)
		if err != nil {
			return nil, err
		}

		results = append(results, *accountInfo)
	}

	// Verify XPub identity uniqueness after inserts so database unique
	// constraints on occupied names retain precedence.
	err = CheckAccountIdentities(results, existing)
	if err != nil {
		return nil, err
	}

	return results, nil
}

// prepareBatchImportWallet acquires the backend wallet lock, validates
// watch-only rules across the batch, and loads existing wallet accounts.
func prepareBatchImportWallet(ctx context.Context,
	ops CreateImportedAccountsOps,
	params []CreateImportedAccountParams) ([]AccountInfo, error) {

	walletID := params[0].WalletID

	walletIsWatchOnly, err := ops.PrepareWalletForAccountCreation(
		ctx, walletID,
	)
	if err != nil {
		return nil, fmt.Errorf("wallet watch only: %w", err)
	}

	for _, item := range params {
		err = item.ValidateWatchOnly(walletIsWatchOnly)
		if err != nil {
			return nil, err
		}
	}

	existing, err := ops.ListWalletAccounts(ctx, walletID)
	if err != nil {
		return nil, fmt.Errorf("list wallet accounts: %w", err)
	}

	return existing, nil
}

// ensureBatchScopeID returns the cached key-scope ID or creates it once for
// the given batch item.
func ensureBatchScopeID(ctx context.Context, ops CreateImportedAccountsOps,
	scopeIDs map[KeyScope]int64,
	item CreateImportedAccountParams) (int64, error) {

	if scopeID, ok := scopeIDs[item.Scope]; ok {
		return scopeID, nil
	}

	scopeID, err := ops.EnsureKeyScope(
		ctx, item.WalletID, item.Scope, item.AddrSchema,
	)
	if err != nil {
		return 0, fmt.Errorf("ensure scope: %w", err)
	}

	scopeIDs[item.Scope] = scopeID

	return scopeID, nil
}
