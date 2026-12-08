package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
)

var (
	// ErrNilAccountDerivationFunc is returned when derived account creation
	// is called without a derivation callback.
	ErrNilAccountDerivationFunc = errors.New(
		"account derivation callback is nil",
	)

	// ErrNilDerivedAccountData is returned when the derivation callback
	// reports success but does not return any derived account material.
	ErrNilDerivedAccountData = errors.New("derived account data is nil")

	// errMissingDerivedPublicKey is returned when the derivation callback
	// returns data with an empty public key. Every derived account must
	// have a public key.
	errMissingDerivedPublicKey = errors.New(
		"derived account public key is empty",
	)

	// errWatchOnlyDerivedPrivateKey is returned when the derivation
	// callback returns an encrypted private key for a watch-only wallet,
	// which must hold no spending material.
	errWatchOnlyDerivedPrivateKey = errors.New(
		"watch-only wallet must not return encrypted account private key",
	)

	// errMissingDerivedPrivateKey is returned when the derivation callback
	// omits the encrypted private key for a spendable wallet.
	errMissingDerivedPrivateKey = errors.New(
		"spendable wallet must return encrypted account private key",
	)
)

// Validate validates required fields for creating a derived account.
func (params *CreateDerivedAccountParams) Validate() error {
	if params.Name == "" {
		return ErrMissingAccountName
	}

	err := validateAccountScopeAndSchema(
		params.Name, params.Scope, params.AddrSchema,
	)
	if err != nil {
		return err
	}

	// Exact selection excludes the imported-account sentinel; nil retains
	// the existing sequential subset.
	if params.AccountNumber != nil &&
		*params.AccountNumber > MaxAccountNumber {

		return fmt.Errorf("exact account number: %w", ErrInvalidParam)
	}

	return nil
}

// validateAccountScopeAndSchema checks shared name, unhardened scope, and
// branch schema constraints for derived and numbered imported accounts.
func validateAccountScopeAndSchema(name string, scope KeyScope,
	addrSchema *ScopeAddrSchema) error {

	err := requireUnreservedAccountName(name)
	if err != nil {
		return err
	}

	// Validate before adding hardened offsets so malformed path components
	// cannot wrap into a different derivation path or consume a scope cursor.
	if scope.Purpose >= hdkeychain.HardenedKeyStart ||
		scope.Coin >= hdkeychain.HardenedKeyStart {

		return fmt.Errorf("hardened scope component: %w", ErrInvalidParam)
	}

	// Account branches must be derivable from one key; script-bearing and
	// raw-key forms cannot serve as account address schemas.
	if addrSchema != nil {
		allowed := []AddressType{
			PubKeyHash, NestedWitnessPubKey, WitnessPubKey, TaprootPubKey,
		}
		for _, addrType := range []AddressType{
			addrSchema.ExternalAddrType,
			addrSchema.InternalAddrType,
		} {
			if !slices.Contains(allowed, addrType) {
				return fmt.Errorf("account branch schema: %w",
					ErrInvalidParam)
			}
		}
	}

	return nil
}

// Validate validates required batch fields, intra-batch uniqueness, and
// delegates per-account name, path, and schema rules to
// CreateDerivedAccountParams.Validate.
func (params *CreateDerivedAccountsParams) Validate() error {
	if len(params.Accounts) == 0 {
		return fmt.Errorf("empty batch accounts: %w", ErrInvalidParam)
	}

	var (
		seenNums  = make(map[uint32]struct{}, len(params.Accounts))
		seenNames = make(map[string]struct{}, len(params.Accounts))
	)
	for _, acct := range params.Accounts {
		num := acct.AccountNumber
		single := CreateDerivedAccountParams{
			WalletID:      params.WalletID,
			Scope:         params.Scope,
			AddrSchema:    params.AddrSchema,
			Name:          acct.Name,
			AccountNumber: &num,
		}

		err := single.Validate()
		if err != nil {
			return err
		}

		if _, dup := seenNums[num]; dup {
			return fmt.Errorf("duplicate account number %d: %w",
				num, ErrInvalidParam)
		}

		if _, dup := seenNames[acct.Name]; dup {
			return fmt.Errorf("duplicate account name %q: %w",
				acct.Name, ErrInvalidParam)
		}

		seenNums[num] = struct{}{}
		seenNames[acct.Name] = struct{}{}
	}

	return nil
}

// CreateDerivedAccountRow contains the backend-independent fields the shared
// CreateDerivedAccount workflow needs from the final insert row.
type CreateDerivedAccountRow struct {
	AccountID     int64
	AccountNumber sql.NullInt64
	CreatedAt     time.Time
}

// CreateDerivedAccountOps is the backend adapter the shared
// CreateDerivedAccount workflow uses.
//
// The shared account-creation algorithm is intentionally ordered:
//   - validate the public request before any backend step runs
//   - load the wallet watch-only mode so the returned AccountInfo matches the
//     stored wallet state
//   - ensure the requested key scope exists before allocating from its counter
//   - reserve the next or requested derived account number for that scope
//   - insert the derived account row with the allocated number and requested
//     synchronization policy
//   - normalize the inserted row into the public AccountInfo result
//
// The adapter methods map directly to those stages so the shared helper keeps
// the sequencing and invariants while each backend keeps its sqlc query types,
// binding shapes, and row conversions local.
type CreateDerivedAccountOps interface {
	// PrepareWalletForAccountCreation returns the wallet mode and establishes
	// backend serialization before scope or account writes. PostgreSQL locks
	// the wallet row; SQLite and kvdb serialize their write transactions.
	PrepareWalletForAccountCreation(ctx context.Context,
		walletID uint32) (bool, error)

	// EnsureScope returns the existing or newly created key-scope row ID
	// for the wallet/scope pair together with the schema persisted for that
	// scope. The persisted schema may differ from ScopeAddrMap when the
	// scope was originally created with a non-default override (e.g. an
	// imported account that overrode the BIP44 / BIP49 / BIP84 / BIP86
	// defaults). schema supplies creation metadata for an absent scope;
	// existing scopes return their persisted schema for comparison.
	EnsureScope(ctx context.Context, walletID uint32,
		scope KeyScope, schema *ScopeAddrSchema) (int64, ScopeAddrSchema,
		error)

	// AllocateAccountNumber reserves the next or requested account number
	// and advances the scope cursor without consuming lower holes. A nil
	// selector requests the next account; a value requests that exact number.
	// Repeated nil-selector calls in one transaction return increasing
	// numbers, which lets the workflow skip unavailable account children.
	AllocateAccountNumber(ctx context.Context, scopeID int64,
		accountNumber *uint32) (int64, error)

	// CreateDerivedAccount inserts the derived account row using the provided
	// scope ID, allocated account number, public account name, requested
	// synchronization policy, and wallet-derived material returned by the
	// workflow's AccountDerivationFunc. The adapter stores the policy verbatim
	// as immutable metadata and does not apply chain behavior.
	CreateDerivedAccount(ctx context.Context, scopeID int64,
		accountNumber int64, name string, noChainSync bool,
		d *DerivedAccountData) (CreateDerivedAccountRow, error)
}

// validateDerivedAccountData enforces the field rules documented on
// DerivedAccountData. Called by CreateDerivedAccountWithOps after the
// derivation callback returns.
func validateDerivedAccountData(data *DerivedAccountData,
	walletIsWatchOnly bool) error {

	if data == nil {
		return ErrNilDerivedAccountData
	}

	if len(data.PublicKey) == 0 {
		return errMissingDerivedPublicKey
	}

	// The private-key invariant is wallet-mode dependent: a watch-only
	// wallet must never store spending material, and a spendable wallet
	// must always carry an encrypted account-level private key so future
	// child derivations can sign.
	hasPrivKey := len(data.EncryptedPrivateKey) > 0
	switch {
	case walletIsWatchOnly && hasPrivKey:
		return errWatchOnlyDerivedPrivateKey

	case !walletIsWatchOnly && !hasPrivKey:
		return errMissingDerivedPrivateKey
	}

	return nil
}

// DeriveAndValidateAccount invokes the wallet-supplied derivation callback
// for the supplied account number and validates the returned material against
// the wallet's watch-only mode. Callers own account-number allocation
// ordering. It returns the same "derive account: ..." wrap on both
// callback and validation errors so callers see a single error shape
// regardless of which step failed.
func DeriveAndValidateAccount(ctx context.Context, scope KeyScope,
	accNum uint32, walletIsWatchOnly bool,
	deriveFn AccountDerivationFunc) (*DerivedAccountData, error) {

	derived, err := deriveFn(ctx, scope, accNum, walletIsWatchOnly)
	if err != nil {
		return nil, fmt.Errorf("derive account: %w", err)
	}

	err = validateDerivedAccountData(derived, walletIsWatchOnly)
	if err != nil {
		return nil, fmt.Errorf("derive account: %w", err)
	}

	return derived, nil
}

// allocateAndPreviewAccountNumber bridges the per-scope allocator and the
// uint32 preview that the derivation callback expects. It is split out
// of CreateDerivedAccountWithOps so the main workflow body stays under
// the cyclop budget and the "allocate then preview" pair is described
// in one place.
func allocateAndPreviewAccountNumber(ctx context.Context,
	ops CreateDerivedAccountOps, scopeID int64,
	accountNumber *uint32) (int64, uint32, error) {

	allocated, err := ops.AllocateAccountNumber(ctx, scopeID, accountNumber)
	if err != nil {
		return 0, 0, fmt.Errorf("allocate account number: %w", err)
	}

	accNumPreview, err := validateAccountNumber(allocated)
	if err != nil {
		return 0, 0, fmt.Errorf(
			"%w: %w", ErrMaxAccountNumberReached, err,
		)
	}

	return allocated, accNumPreview, nil
}

// maxAccountDeriveAttempts bounds how many account numbers one sequential
// request may try. A hardened account child is invalid with probability below
// 1 in 2^127, so a single skip is already implausible; allowing two in a row
// leaves margin without treating chance as the explanation for more. Reaching
// this bound means the derivation source is broken, and the request fails
// instead of walking the rest of the account range.
const maxAccountDeriveAttempts = 3

// allocateAndDeriveAccount allocates an account number and derives its
// material in the caller's write transaction.
//
// A sequential request moves past numbers whose account child is unavailable,
// up to maxAccountDeriveAttempts numbers in total. Each skipped number stays
// consumed by the scope cursor when the account commits, so no later request
// retries it. ErrMaxAccountNumberReached still ends the request at the top of
// the range. An exact request never substitutes another number, and any other
// failure, including reaching the attempt bound, rolls back the allocation.
func allocateAndDeriveAccount(ctx context.Context,
	params CreateDerivedAccountParams, ops CreateDerivedAccountOps,
	scopeID int64, walletIsWatchOnly bool,
	deriveFn AccountDerivationFunc) (int64, *DerivedAccountData, error) {

	var unavailableErr error
	for range maxAccountDeriveAttempts {
		allocated, accNum, err := allocateAndPreviewAccountNumber(
			ctx, ops, scopeID, params.AccountNumber,
		)
		if err != nil {
			return 0, nil, err
		}

		derived, err := DeriveAndValidateAccount(
			ctx, params.Scope, accNum, walletIsWatchOnly, deriveFn,
		)

		// BIP32 says to proceed with the next index when a child is
		// invalid. Only a sequential request has a next index: its caller
		// did not choose the number. An exact request allocates the same
		// number on every attempt, so retrying cannot succeed and the error
		// is returned at once.
		if params.AccountNumber == nil &&
			errors.Is(err, ErrAccountChildUnavailable) {

			unavailableErr = err

			continue
		}

		if err != nil {
			return 0, nil, err
		}

		return allocated, derived, nil
	}

	return 0, nil, fmt.Errorf("%d consecutive unavailable account "+
		"children: %w", maxAccountDeriveAttempts, unavailableErr)
}

// derivedAccountNumber converts a wallet-derived account's persisted account
// number, which must always be present, into its uint32 form.
func derivedAccountNumber(accountNumber sql.NullInt64) (uint32, error) {
	if !accountNumber.Valid {
		// This should never happen unless the query is modified incorrectly.
		return 0, ErrNilDBAccountNumber
	}

	number, err := Int64ToUint32(accountNumber.Int64)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMaxAccountNumberReached, err)
	}

	return number, nil
}

// CreateDerivedAccountWithOps runs the backend-independent
// CreateDerivedAccount workflow once the caller has opened a backend-specific
// SQL transaction.
//
// The helper owns the end-to-end sequencing so postgres and sqlite both:
// validate the public request first, allocate from the same scope counter only
// after that scope exists, invoke the wallet-supplied derivation callback to
// build the per-account material, preserve the same account-number overflow
// mapping, and build the same normalized AccountInfo result from the inserted
// row.
func CreateDerivedAccountWithOps(ctx context.Context,
	params CreateDerivedAccountParams,
	ops CreateDerivedAccountOps,
	deriveFn AccountDerivationFunc) (*AccountInfo, error) {

	if deriveFn == nil {
		return nil, ErrNilAccountDerivationFunc
	}

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	// PostgreSQL acquires its cooperative wallet-row lock here, after request
	// validation and before allocating a scope or account number.
	walletIsWatchOnly, err := ops.PrepareWalletForAccountCreation(
		ctx, params.WalletID,
	)
	if err != nil {
		return nil, fmt.Errorf("wallet watch only: %w", err)
	}

	scopeID, addrSchema, err := EnsureDerivedScope(
		ctx, params.WalletID, params.Scope, params.AddrSchema, ops,
	)
	if err != nil {
		return nil, err
	}

	allocated, derived, err := allocateAndDeriveAccount(
		ctx, params, ops, scopeID, walletIsWatchOnly, deriveFn,
	)
	if err != nil {
		return nil, err
	}

	row, err := ops.CreateDerivedAccount(
		ctx, scopeID, allocated, params.Name, params.NoChainSync, derived,
	)
	if err != nil {
		return nil, fmt.Errorf("create account: %w", err)
	}

	accNumber, err := derivedAccountNumber(row.AccountNumber)
	if err != nil {
		return nil, err
	}

	accountID, err := optionalAccountID(row.AccountID)
	if err != nil {
		return nil, err
	}

	masterFingerprint := derived.MasterKeyFingerprint

	return BuildAccountInfo(
		accountID, &accNumber, params.Name, false, 0, 0, 0,
		walletIsWatchOnly, params.NoChainSync, row.CreatedAt, params.Scope,
		addrSchema,
		derived.PublicKey, &masterFingerprint,
		0, 0,
	), nil
}

// EnsureDerivedScope ensures scope exists and verifies its persisted schema
// in the creation transaction before allocation, since another creator may
// have established the scope.
func EnsureDerivedScope(ctx context.Context, walletID uint32, scope KeyScope,
	reqSchema *ScopeAddrSchema,
	ops CreateDerivedAccountOps) (int64, ScopeAddrSchema, error) {

	scopeID, schema, err := ops.EnsureScope(
		ctx, walletID, scope, reqSchema,
	)
	if err != nil {
		return 0, ScopeAddrSchema{}, fmt.Errorf("ensure scope: %w", err)
	}

	if reqSchema != nil && *reqSchema != schema {
		return 0, ScopeAddrSchema{}, fmt.Errorf(
			"conflicting scope schema: %w", ErrInvalidParam,
		)
	}

	return scopeID, schema, nil
}

// BatchMissingAccount records a missing batch entry and its request index.
type BatchMissingAccount struct {
	// Index is the position of Account in params.Accounts.
	Index int

	// Account is the requested derived account name and exact number.
	Account BatchDerivedAccount
}

// BatchDerivedAccountPlan holds request-ordered matches and missing items.
type BatchDerivedAccountPlan struct {
	// Results aligns 1:1 with params.Accounts in request order.
	Results []AccountInfo

	// Missing holds batch entries requiring derivation and insertion.
	Missing []BatchMissingAccount
}

// ClassifyBatchDerivedAccounts preserves matching existing derived accounts
// in scope and rejects name, derived-slot, or sync-policy conflicts. Imported
// accounts reserve their names only and never conflict with derived numbers.
func ClassifyBatchDerivedAccounts(params CreateDerivedAccountsParams,
	existingInScope []AccountInfo) (*BatchDerivedAccountPlan, error) {

	byNum := make(map[uint32]AccountInfo, len(existingInScope))
	byName := make(map[string]struct{}, len(existingInScope))

	for _, acct := range existingInScope {
		byName[acct.AccountName] = struct{}{}
		if !acct.IsImported && acct.AccountNumber != nil {
			byNum[*acct.AccountNumber] = acct
		}
	}

	plan := &BatchDerivedAccountPlan{
		Results: make([]AccountInfo, len(params.Accounts)),
	}

	// Preserve matching derived entries with zeroed balances; reject any
	// slot, name, or sync-policy conflict before key derivation.
	for i, req := range params.Accounts {
		if acct, ok := byNum[req.AccountNumber]; ok {
			if acct.AccountName != req.Name ||
				acct.NoChainSync != params.NoChainSync {

				return nil, fmt.Errorf("account %d conflict: %w",
					req.AccountNumber, ErrAccountNumberConflict)
			}

			acct.ConfirmedBalance = 0
			acct.UnconfirmedBalance = 0
			plan.Results[i] = acct

			continue
		}

		if _, used := byName[req.Name]; used {
			return nil, fmt.Errorf("account name %q conflict: %w",
				req.Name, ErrAccountNameConflict)
		}

		plan.Missing = append(plan.Missing, BatchMissingAccount{
			Index:   i,
			Account: req,
		})
	}

	return plan, nil
}

// CreateDerivedAccountsOps adds wallet listing to CreateDerivedAccountOps.
type CreateDerivedAccountsOps interface {
	CreateDerivedAccountOps
	ListWalletAccounts(ctx context.Context, walletID uint32) ([]AccountInfo,
		error)
}

// CreateDerivedAccountsWithOps validates, classifies, derives, identity-checks,
// and atomically inserts missing derived accounts in one backend write tx.
func CreateDerivedAccountsWithOps(ctx context.Context,
	params CreateDerivedAccountsParams, ops CreateDerivedAccountsOps,
	deriveFn AccountDerivationFunc) ([]AccountInfo, error) {

	if deriveFn == nil {
		return nil, ErrNilAccountDerivationFunc
	}

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	watchOnly, err := ops.PrepareWalletForAccountCreation(ctx, params.WalletID)
	if err != nil {
		return nil, fmt.Errorf("wallet watch only: %w", err)
	}

	scopeID, schema, err := EnsureDerivedScope(
		ctx, params.WalletID, params.Scope, params.AddrSchema, ops,
	)
	if err != nil {
		return nil, err
	}

	plan, derived, maxNum, err := prepareBatchAccounts(
		ctx, params, schema, watchOnly, ops, deriveFn,
	)
	if err != nil {
		return nil, err
	}

	if len(plan.Missing) == 0 {
		return plan.Results, nil
	}

	err = commitBatchAccounts(
		ctx, ops, scopeID, schema, watchOnly, params, plan, maxNum,
		derived,
	)
	if err != nil {
		return nil, err
	}

	return plan.Results, nil
}

// prepareBatchAccounts loads existing accounts, classifies requested entries,
// derives missing keys, and verifies wallet-wide XPub identity uniqueness.
func prepareBatchAccounts(ctx context.Context,
	params CreateDerivedAccountsParams, schema ScopeAddrSchema,
	watchOnly bool, ops CreateDerivedAccountsOps,
	deriveFn AccountDerivationFunc) (*BatchDerivedAccountPlan,
	[]*DerivedAccountData, uint32, error) {

	allAccts, err := ops.ListWalletAccounts(ctx, params.WalletID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("list wallet accounts: %w", err)
	}

	var inScope []AccountInfo
	for _, a := range allAccts {
		if a.KeyScope == params.Scope {
			inScope = append(inScope, a)
		}
	}

	plan, err := ClassifyBatchDerivedAccounts(params, inScope)
	if err != nil || len(plan.Missing) == 0 {
		return plan, nil, 0, err
	}

	derived := make([]*DerivedAccountData, len(plan.Missing))
	cands := make([]AccountInfo, len(plan.Missing))
	maxNum := plan.Missing[0].Account.AccountNumber

	for i, m := range plan.Missing {
		d, err := DeriveAndValidateAccount(
			ctx, params.Scope, m.Account.AccountNumber, watchOnly,
			deriveFn,
		)
		if err != nil {
			return nil, nil, 0, err
		}

		derived[i] = d
		cands[i] = AccountInfo{
			KeyScope: params.Scope, AddrSchema: schema, PublicKey: d.PublicKey,
		}
		maxNum = max(maxNum, m.Account.AccountNumber)
	}

	err = CheckAccountIdentities(cands, allAccts)
	if err != nil {
		return nil, nil, 0, err
	}

	return plan, derived, maxNum, nil
}

// commitBatchAccounts advances the scope cursor once and inserts missing rows.
func commitBatchAccounts(ctx context.Context, ops CreateDerivedAccountsOps,
	scopeID int64, schema ScopeAddrSchema, watchOnly bool,
	params CreateDerivedAccountsParams, plan *BatchDerivedAccountPlan,
	maxNum uint32, derived []*DerivedAccountData) error {

	// Advance scope cursor once to max(created) before inserting rows.
	_, _, err := allocateAndPreviewAccountNumber(ctx, ops, scopeID, &maxNum)
	if err != nil {
		return err
	}

	for i, m := range plan.Missing {
		row, err := ops.CreateDerivedAccount(
			ctx, scopeID, int64(m.Account.AccountNumber),
			m.Account.Name, params.NoChainSync, derived[i],
		)
		if err != nil {
			return fmt.Errorf("create account: %w", err)
		}

		accNum, err := derivedAccountNumber(row.AccountNumber)
		if err != nil {
			return err
		}

		acctID, err := optionalAccountID(row.AccountID)
		if err != nil {
			return err
		}

		plan.Results[m.Index] = *BuildAccountInfo(
			acctID, &accNum, m.Account.Name, false, 0, 0, 0,
			watchOnly, params.NoChainSync, row.CreatedAt,
			params.Scope, schema, derived[i].PublicKey,
			&derived[i].MasterKeyFingerprint, 0, 0,
		)
	}

	return nil
}
