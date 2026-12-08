// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package wallet implements the account management for the wallet.
//
// TODO(yy): bring wrapcheck back when implementing the `Store` interface.
//
//nolint:wrapcheck
package wallet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/internal/zero"
	"github.com/btcsuite/btcwallet/netparams"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
)

var (
	// ErrAccountAlreadyExists is returned when an account operation would
	// take a name that is already used within the same key scope. Renaming
	// an account to its current name reports the same outcome.
	ErrAccountAlreadyExists = errors.New("account already exists")

	// ErrAccountIdentityCollision reports an account XPub whose public key
	// and chain code already own an overlapping branch schema in this wallet.
	ErrAccountIdentityCollision = errors.New("account identity collision")

	// ErrAccountOperationUnsupported is returned when the requested account
	// operation cannot be served by the wallet in its current mode, such as
	// deriving a new account on a watch-only wallet.
	ErrAccountOperationUnsupported = errors.New(
		"account operation unsupported by this wallet",
	)

	// ErrAccountDerivationExhausted is returned when a key scope has no
	// account number left to allocate.
	ErrAccountDerivationExhausted = errors.New(
		"account derivation range exhausted",
	)
)

// publicAccountErr exposes only the public identity and diagnostic text,
// preserving errors that already have the selected wallet-owned identity.
// Caller cancellation takes precedence over account failures.
func publicAccountErr(err, publicErr error) error {
	switch {
	case err == nil:
		return nil

	case errors.Is(err, context.Canceled):
		publicErr = context.Canceled

	case errors.Is(err, context.DeadlineExceeded):
		publicErr = context.DeadlineExceeded

	case publicErr != nil && errors.Is(err, publicErr):

		// Preflight and mode guards already supply wallet-owned errors;
		// preserve their operation context without another prefix.
		return err
	}

	if publicErr == nil {
		return errors.New(err.Error())
	}

	if err.Error() == publicErr.Error() {
		return publicErr
	}

	return fmt.Errorf("%w: %s", publicErr, err.Error())
}

// isAddrMgrErr unwraps legacy failures that waddrmgr.IsError cannot match
// because Store operations wrap ManagerError values with context.
func isAddrMgrErr(err error, code waddrmgr.ErrorCode) bool {
	var managerErr waddrmgr.ManagerError

	return errors.As(err, &managerErr) && managerErr.ErrorCode == code
}

// isAccountMissing treats an absent scope as an absent account so callers
// need not distinguish a missing container from a missing account row.
func isAccountMissing(err error) bool {
	return errors.Is(err, db.ErrAccountNotFound) ||
		errors.Is(err, db.ErrKeyScopeNotFound) ||
		isAddrMgrErr(err, waddrmgr.ErrAccountNotFound) ||
		isAddrMgrErr(err, waddrmgr.ErrScopeNotFound)
}

// isAccountNameConflict unifies preflight refusals with Store collisions,
// including names taken after the preflight read.
func isAccountNameConflict(err error) bool {
	return errors.Is(err, ErrAccountAlreadyExists) ||
		errors.Is(err, db.ErrAccountNameConflict) ||
		isAddrMgrErr(err, waddrmgr.ErrDuplicateAccount)
}

// newAccountErr separates name, scope, and derivation failures so a caller
// can correct the request or unlock the wallet without inspecting its backend.
func newAccountErr(err error) error {
	var publicErr error

	switch {
	// A failed commit may wrap cancellation after persistence; report
	// uncertainty before the ordinary caller-error boundary can mask it.
	case errors.Is(err, dbruntime.ErrAmbiguousTxCommit):
		return fmt.Errorf("%w: %s", ErrIndeterminateCommit, err.Error())

	case isAccountNameConflict(err),
		errors.Is(err, db.ErrAccountNumberConflict):
		publicErr = ErrAccountAlreadyExists

	case errors.Is(err, db.ErrAccountIdentityCollision):
		publicErr = ErrAccountIdentityCollision

	case errors.Is(err, errWatchOnlyAccountDerivation),
		errors.Is(err, ErrAccountOperationUnsupported):

		publicErr = ErrAccountOperationUnsupported

	case errors.Is(err, db.ErrMaxAccountNumberReached),
		isAddrMgrErr(err, waddrmgr.ErrAccountNumTooHigh):
		publicErr = ErrAccountDerivationExhausted

	case errors.Is(err, keyvault.ErrVaultLocked),
		isAddrMgrErr(err, waddrmgr.ErrLocked):
		publicErr = ErrStateForbidden

	// A transactional scope-schema conflict is also invalid creation input.
	case errors.Is(err, db.ErrUnknownKeyScope),
		errors.Is(err, db.ErrInvalidParam):
		publicErr = ErrInvalidParam

	case isAccountMissing(err):
		publicErr = ErrAccountNotFound
	}

	return publicAccountErr(err, publicErr)
}

// renameAccountErr distinguishes an occupied target from an absent source;
// the preflight and Store write can independently report either outcome.
func renameAccountErr(err error) error {
	var publicErr error

	switch {
	case isAccountNameConflict(err):
		publicErr = ErrAccountAlreadyExists

	case isAccountMissing(err):
		publicErr = ErrAccountNotFound
	}

	return publicAccountErr(err, publicErr)
}

// importAccountErr preserves public conflict and capability identities for
// imports while retaining the existing legacy scope-creation failures.
func importAccountErr(err error) error {
	var publicErr error

	switch {
	// Persistence may have succeeded even when the lost commit reply wraps
	// cancellation; preserve uncertainty before ordinary caller errors.
	case errors.Is(err, dbruntime.ErrAmbiguousTxCommit):
		return fmt.Errorf("%w: %s", ErrIndeterminateCommit, err.Error())

	// A known imported number shares the existing occupied-account result.
	case isAccountNameConflict(err),
		errors.Is(err, db.ErrAccountNumberConflict):
		publicErr = ErrAccountAlreadyExists

	case errors.Is(err, db.ErrAccountIdentityCollision):
		publicErr = ErrAccountIdentityCollision

	case errors.Is(err, db.ErrAccountOperationUnsupported),
		isAddrMgrErr(err, waddrmgr.ErrWatchingOnly):

		publicErr = ErrAccountOperationUnsupported

	// Store validation can reject unsupported declared-path branch types.
	case errors.Is(err, db.ErrInvalidParam):
		publicErr = ErrInvalidParam

	// Valid imports can exhaust the same account sequence as NewAccount.
	case errors.Is(err, db.ErrMaxAccountNumberReached),
		isAddrMgrErr(err, waddrmgr.ErrAccountNumTooHigh):

		publicErr = ErrAccountDerivationExhausted

	case isAccountMissing(err):
		publicErr = ErrAccountNotFound

	case isAddrMgrErr(err, waddrmgr.ErrLocked):
		publicErr = ErrStateForbidden
	}

	return publicAccountErr(err, publicErr)
}

// validateAccountName reuses the legacy naming rules but exposes only the
// wallet validation identity, leaving the legacy ManagerError behind.
func validateAccountName(name string) error {
	return publicAccountErr(waddrmgr.ValidateAccountName(name), ErrInvalidParam)
}

// buildAccountDeriveFn returns the callback the Store runs inside its
// account-creation write. A SQL wallet derives in the key vault from its
// unlocked HD root, which needs no Store read, so Wallet never holds root or
// account private keys. kvdb wallets keep their legacy derivation.
func (w *Wallet) buildAccountDeriveFn(
	ctx context.Context) (db.AccountDerivationFunc, error) {

	if w.addrStore != nil {
		return w.buildKVDBAccountDeriveFn(ctx)
	}

	// handleNewAccount refuses watch-only wallets before building this
	// callback, and a SQL wallet's watch-only mode cannot change, so the
	// mode the Store transaction reports needs no second check.
	return func(_ context.Context, scope db.KeyScope, accountNumber uint32,
		_ bool) (*db.DerivedAccountData, error) {

		return w.keyVault.DeriveAccount(
			waddrmgr.KeyScope(scope), accountNumber,
		)
	}, nil
}

// buildKVDBAccountDeriveFn preloads encrypted root bytes without reentering the
// Store's write transaction. Its callback decrypts only after transactional
// scope checks pass. A missing root stays deferred so neutered-root kvdb
// wallets can derive from their scoped coin-type key inside walletdb. Remove
// it with kvdb support.
func (w *Wallet) buildKVDBAccountDeriveFn(
	ctx context.Context) (db.AccountDerivationFunc, error) {

	if w.IsWatchOnly() {
		return func(_ context.Context, _ db.KeyScope, _ uint32,
			_ bool) (*db.DerivedAccountData, error) {

			return nil, errWatchOnlyAccountDerivation
		}, nil
	}

	encrypted, err := w.store.GetEncryptedHDSeed(ctx, w.id)
	switch {
	case err == nil:

	case errors.Is(err, db.ErrSecretNotFound):
		return func(_ context.Context, _ db.KeyScope, _ uint32,
			_ bool) (*db.DerivedAccountData, error) {

			return nil, fmt.Errorf("load encrypted master HD priv: %w",
				err)
		}, nil

	default:
		return nil, fmt.Errorf("load encrypted master HD priv: %w", err)
	}

	// Capture ciphertext only: a scope established by another writer can
	// conflict after admission, and its transaction must refuse before crypto.
	return func(ctx context.Context, scope db.KeyScope, accountNumber uint32,
		walletIsWatchOnly bool) (*db.DerivedAccountData, error) {

		plaintext, err := w.unsafeVault.Decrypt(waddrmgr.CKTPrivate, encrypted)
		if err != nil {
			return nil, fmt.Errorf("decrypt master HD priv: %w", err)
		}

		masterKey, err := hdkeychain.NewKeyFromString(string(plaintext))
		zero.Bytes(plaintext)

		if err != nil {
			return nil, fmt.Errorf("parse master HD priv: %w", err)
		}

		fingerprint, err := masterKeyFingerprint(masterKey)
		if err != nil {
			return nil, fmt.Errorf("master key fingerprint: %w", err)
		}

		return newAccountDeriveFn(masterKey, w.keyVault, fingerprint)(
			ctx, scope, accountNumber, walletIsWatchOnly,
		)
	}, nil
}

// NewAccountParams selects the next or an exact account to create. The zero
// NoChainSync value preserves automatic chain synchronization.
type NewAccountParams struct {
	// Scope identifies the purpose and coin type used for derivation.
	Scope waddrmgr.KeyScope

	// AddrSchema specifies both account-key branch types. A new custom scope
	// requires it and AccountNumber; an existing scope requires a match.
	// Nil reuses persisted schema or a canonical scope's default. Invalid or
	// conflicting schemas return ErrInvalidParam before secret preparation.
	AddrSchema *waddrmgr.ScopeAddrSchema

	// Name must be valid and unique within Scope.
	Name string

	// AccountNumber requests this exact root-derived account, leaving
	// lower holes available. Nil selects the next account in an existing or
	// canonical SQL scope; KVDB sequential creation requires an existing scope.
	AccountNumber *AccountNumber

	// NoChainSync requests exclusion from automatic chain synchronization
	// on SQL. KVDB ignores it and reports false. True requires an exact
	// AccountNumber; sequential requests return ErrAccountOperationUnsupported.
	NoChainSync bool
}

// BatchAccount selects one exact root-derived account to create or reuse
// inside NewBatchAccounts.
type BatchAccount struct {
	// Name must be valid and unique within the batch scope.
	Name string

	// AccountNumber selects the exact root-derived account number.
	AccountNumber AccountNumber
}

// NewBatchAccountsParams configures atomic single-scope exact derived
// account creation via NewBatchAccounts.
type NewBatchAccountsParams struct {
	// Scope identifies the purpose and coin type used for derivation.
	Scope waddrmgr.KeyScope

	// AddrSchema specifies both account-key branch types. A new custom scope
	// requires it; an existing scope requires a match when non-nil.
	AddrSchema *waddrmgr.ScopeAddrSchema

	// Accounts lists the exact derived accounts to create or verify.
	Accounts []BatchAccount

	// NoChainSync requests exclusion from automatic chain synchronization
	// on SQL. KVDB ignores it and reports false.
	NoChainSync bool
}

// AccountManager provides a high-level interface for managing wallet
// accounts.
//
// # Account Derivation
//
// The wallet uses a hierarchical deterministic (HD) key generation scheme based
// on BIP-44. Addresses are derived from a path with the following structure:
//
//	m / purpose' / coin_type' / account' / change / address_index
//
// The AccountManager abstracts this complexity by mapping a human-readable
// name to the cryptographic `account'` index within a given KeyScope.
//
// # Key Scopes
//
// The `purpose'` and `coin_type'` fields of the derivation path are defined by
// a waddrmgr.KeyScope. This allows the wallet to manage different kinds of
// accounts (and address types) simultaneously. The wallet initializes a set of
// default scopes upon creation:
//   - KeyScopeBIP0044: For legacy P2PKH addresses.
//   - KeyScopeBIP0049Plus: For P2WPKH addresses nested in P2SH (NP2WKH).
//   - KeyScopeBIP0084: For native SegWit v0 P2WPKH addresses.
//   - KeyScopeBIP0086: For native Taproot v1 P2TR addresses.
//
// # Account Names and Reserved Accounts
//
// An account name is a human-readable identifier that is unique *within its
// KeyScope*. The wallet initializes two special, reserved accounts:
//   - "default": The first user-created account (account number 0). This
//     account is created for each of the default key scopes and CAN be renamed.
//   - "imported": A special account that holds all individually imported keys.
//     This account is global and CANNOT be renamed.
//
// Errors expose wallet-owned identities, with caller cancellation preserved
// and internal failures retained only as diagnostic text.
type AccountManager interface {
	// NewAccount creates the next or requested exact root-derived account. The
	// provided name must be unique within that key scope. A new custom scope
	// requires AddrSchema and AccountNumber. NoChainSync=true excludes only
	// exact SQL accounts; KVDB ignores it and reports false. Sequential true
	// requests return ErrAccountOperationUnsupported.
	// ErrIndeterminateCommit means persistence may have succeeded; callers
	// must inspect stored state before retrying, never blindly repeat it.
	NewAccount(ctx context.Context, params NewAccountParams) (*AccountInfo,
		error)

	// NewBatchAccounts atomically creates any missing derived accounts within
	// one key scope and returns the full batch in request order. A new custom
	// scope requires AddrSchema; existing scopes must match any provided
	// AddrSchema. On SQL, an existing account matches only when it is derived
	// with the same name and NoChainSync policy and stays untouched; otherwise
	// the entire batch fails with ErrAccountAlreadyExists. KVDB ignores
	// NoChainSync and reports false. ConfirmedBalance and UnconfirmedBalance
	// are not loaded and are always zero for both newly created and reused
	// accounts. ErrIndeterminateCommit means persistence may have succeeded;
	// callers must inspect stored state before retrying.
	NewBatchAccounts(ctx context.Context,
		params NewBatchAccountsParams) ([]AccountInfo, error)

	// ListAccounts returns a list of all accounts managed by the wallet.
	ListAccounts(ctx context.Context) ([]AccountInfo, error)

	// ListAccountsByScope returns a list of all accounts for a given key
	// scope.
	ListAccountsByScope(ctx context.Context, scope waddrmgr.KeyScope) (
		[]AccountInfo, error)

	// ListAccountsByName searches for accounts with the given name across
	// all key scopes. Because names are not globally unique, this may
	// return multiple results.
	ListAccountsByName(ctx context.Context, name string) (
		[]AccountInfo, error)

	// GetAccount returns the snapshot for a specific account identified by
	// selector (key scope plus either account name or account number). An
	// invalid selector returns ErrInvalidParam wrapping
	// ErrInvalidAccountSelector, and either kind of miss (including
	// querying a numberless imported account by number) returns
	// ErrAccountNotFound.
	GetAccount(ctx context.Context, selector AccountSelector) (
		*AccountInfo, error)

	// RenameAccount renames an existing account. To uniquely identify the
	// account, the key scope must be provided. The new name must be unique
	// within that same key scope. The reserved "imported" account cannot
	// be renamed.
	RenameAccount(ctx context.Context, scope waddrmgr.KeyScope,
		oldName string, newName string) error

	// ImportAccount imports an account from an extended public key.
	// Invalid or private keys return ErrInvalidAccountKey. The key scope is
	// inferred from its version and AddrType when account.Scope is nil.
	// A declared scope retains the number from the XPub's hardened child;
	// callers must compare any separately expected number before importing.
	// NoChainSync excludes automatic chain synchronization on SQL; kvdb ignores
	// it and reports false. The account name must be unique within its scope.
	// If dryRun is true, validation does not persist the import. Imported
	// accounts stay watch-only; no signing material is imported.
	// Failures return no account; ErrIndeterminateCommit means persistence
	// may have succeeded.
	ImportAccount(ctx context.Context, account ImportAccountParams,
		dryRun bool) (*AccountInfo, error)
}

// A compile time check to ensure that Wallet implements the interface.
var _ AccountManager = (*Wallet)(nil)

// canonicalStoreAccountInfo returns an internal Store snapshot whose derived
// account fingerprint comes from the Wallet cache. Legacy Store snapshots can
// contain an absent, zero, or stale fingerprint, while w.masterFingerprint is
// loaded from the wallet's master HD public key and is canonical.
func (w *Wallet) canonicalStoreAccountInfo(
	storeInfo db.AccountInfo) db.AccountInfo {

	if storeInfo.IsImported {
		return storeInfo
	}

	fingerprint := w.masterFingerprint
	storeInfo.MasterKeyFingerprint = &fingerprint

	return storeInfo
}

// accountInfoFromStore converts one Store account snapshot into the public
// wallet-owned result. Every pointer and byte slice in the result is copied so
// callers cannot mutate Store-owned data or another independently converted
// result. Internal conversion failures must pass through the public error
// boundary before being returned to an AccountManager caller.
func (w *Wallet) accountInfoFromStore(
	storeInfo *db.AccountInfo) (*AccountInfo, error) {

	if storeInfo == nil {
		return nil, errors.New("store account info is nil")
	}

	canonicalStoreInfo := w.canonicalStoreAccountInfo(*storeInfo)
	storeInfo = &canonicalStoreInfo

	externalAddrType, err := addresstype.ToWallet(
		storeInfo.AddrSchema.ExternalAddrType, false,
	)
	if err != nil {
		return nil, fmt.Errorf("external account address schema: %w", err)
	}

	internalAddrType, err := addresstype.ToWallet(
		storeInfo.AddrSchema.InternalAddrType, false,
	)
	if err != nil {
		return nil, fmt.Errorf("internal account address schema: %w", err)
	}

	var accountNumber *AccountNumber
	if storeInfo.AccountNumber != nil {
		number := AccountNumber(*storeInfo.AccountNumber)
		accountNumber = &number
	}

	var masterFingerprint *MasterFingerprint
	if storeInfo.MasterKeyFingerprint != nil {
		fingerprint := MasterFingerprint(*storeInfo.MasterKeyFingerprint)
		masterFingerprint = &fingerprint
	}

	keyScope := waddrmgr.KeyScope(storeInfo.KeyScope)

	// Format derived non-watch-only BIP-49 and BIP-84 account xpubs with
	// canonical SLIP-0132 version bytes so SQL matches waddrmgr output.
	publicKey := bytes.Clone(storeInfo.PublicKey)
	if !storeInfo.IsImported && !storeInfo.IsWatchOnly {
		publicKey, err = formatDerivedAccountPubKey(
			storeInfo.PublicKey, keyScope, w.cfg.ChainParams,
		)
		if err != nil {
			return nil, fmt.Errorf("format account public key: %w", err)
		}
	}

	// Report the stored sync policy independently of signing custody.
	return &AccountInfo{
		AccountNumber:      accountNumber,
		AccountName:        storeInfo.AccountName,
		IsImported:         storeInfo.IsImported,
		ExternalKeyCount:   storeInfo.ExternalKeyCount,
		InternalKeyCount:   storeInfo.InternalKeyCount,
		ImportedKeyCount:   storeInfo.ImportedKeyCount,
		ConfirmedBalance:   storeInfo.ConfirmedBalance,
		UnconfirmedBalance: storeInfo.UnconfirmedBalance,
		IsWatchOnly:        storeInfo.IsWatchOnly,
		NoChainSync:        storeInfo.NoChainSync,
		CreatedAt:          storeInfo.CreatedAt,
		KeyScope:           keyScope,
		AddrSchema: waddrmgr.ScopeAddrSchema{
			ExternalAddrType: externalAddrType,
			InternalAddrType: internalAddrType,
		},
		PublicKey:            publicKey,
		MasterKeyFingerprint: masterFingerprint,
	}, nil
}

// accountInfosFromStore converts internal Store snapshots into wallet-owned
// public results while preserving a nil slice.
func (w *Wallet) accountInfosFromStore(
	infos []db.AccountInfo) ([]AccountInfo, error) {

	if infos == nil {
		return nil, nil
	}

	results := make([]AccountInfo, len(infos))
	for i := range infos {
		result, err := w.accountInfoFromStore(&infos[i])
		if err != nil {
			return nil, err
		}

		results[i] = *result
	}

	return results, nil
}

// formatDerivedAccountPubKey converts a derived non-watch-only BIP-49 or
// BIP-84 extended public key to its canonical SLIP-0132 version prefix using
// waddrmgr.ScopeHDVersion. All other scopes return a plain cloned copy without
// parsing.
func formatDerivedAccountPubKey(pubKey []byte, scope waddrmgr.KeyScope,
	chainParams *chaincfg.Params) ([]byte, error) {

	// Only BIP-49 and BIP-84 diverge from the default xpub/tpub version;
	// leaving BIP-44, BIP-86, and custom scopes untouched avoids
	// unnecessary parsing.
	if scope != waddrmgr.KeyScopeBIP0049Plus &&
		scope != waddrmgr.KeyScopeBIP0084 {

		return bytes.Clone(pubKey), nil
	}

	version, err := waddrmgr.ScopeHDVersion(scope, chainParams)
	if err != nil {
		return nil, err
	}

	extKey, err := hdkeychain.NewKeyFromString(string(pubKey))
	if err != nil {
		return nil, fmt.Errorf("parse extended public key: %w", err)
	}

	var versionBytes [4]byte
	binary.BigEndian.PutUint32(versionBytes[:], uint32(version))

	cloned, err := extKey.CloneWithVersion(versionBytes[:])
	if err != nil {
		return nil, fmt.Errorf("clone key with version: %w", err)
	}

	return []byte(cloned.String()), nil
}

// newAccountReq carries derived-account inputs and a buffered result across
// the Wallet's terminal admission boundary.
type newAccountReq struct {
	reqCtx

	// params carries the caller inputs through the existing admission path.
	params db.CreateDerivedAccountParams
	resp   chan accountResp
}

// newBatchAccountsReq carries batch derived-account inputs and a buffered
// result across the Wallet's terminal admission boundary.
type newBatchAccountsReq struct {
	reqCtx

	// params carries validated caller inputs through the admission path.
	params db.CreateDerivedAccountsParams
	resp   chan listAccountsResp
}

// requireAccountNameAvailable skips balance work because only name occupancy
// matters. An absent scope leaves the name available for its first account.
func (w *Wallet) requireAccountNameAvailable(ctx context.Context,
	scope waddrmgr.KeyScope, name string) error {

	_, err := w.cache.GetAccount(ctx, db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       db.KeyScope(scope),
		Name:        &name,
		SkipBalance: true,
	})
	if err == nil {
		// Identify the target to distinguish conflicts across scopes.
		return fmt.Errorf("%w: %q in scope %d/%d",
			ErrAccountAlreadyExists, name, scope.Purpose, scope.Coin)
	}

	if isAccountMissing(err) {
		return nil
	}

	return err
}

// NewAccount creates the next or requested exact root-derived account and
// returns its persisted info. The name and number must be unused in the scope.
// A new custom scope requires AddrSchema and an exact AccountNumber.
// Exact selection leaves lower holes free; existing schemas must match.
// SQL honors NoChainSync=true only for exact selection; KVDB ignores the flag
// and reports false. Sequential exclusion returns
// ErrAccountOperationUnsupported before preparing secrets.
// KVDB native scope creation retains its default account zero, reusing it
// when zero is the account requested by the same creation operation.
// Overlapping XPub identities return ErrAccountIdentityCollision.
// Failures return no account; ErrIndeterminateCommit means persistence may
// have succeeded. Once admitted, the call waits for the Store outcome even
// after cancellation; the Store still receives the caller context.
func (w *Wallet) NewAccount(ctx context.Context,
	params NewAccountParams) (*AccountInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	err = validateAccountName(params.Name)
	if err != nil {
		return nil, err
	}

	// Snapshot selection before validation so admission carries the same
	// account number through derivation and persistence.
	if params.AccountNumber != nil {
		number := *params.AccountNumber
		params.AccountNumber = &number
	}

	// Validate the same complete path that the admitted Store write consumes,
	// before checking signing readiness or loading any root material.
	dbParams := db.CreateDerivedAccountParams{
		WalletID:      w.id,
		Scope:         db.KeyScope(params.Scope),
		Name:          params.Name,
		AccountNumber: (*uint32)(params.AccountNumber),
		NoChainSync:   params.NoChainSync,
	}

	err = validateNewAccountSchema(&dbParams, params.AddrSchema)
	if err != nil {
		return nil, err
	}

	// Spendable derivation requires an unlocked wallet; watch-only wallets
	// instead report their mode refusal after checking name availability.
	if !w.IsWatchOnly() {
		err = w.state.canSign()
		if err != nil {
			return nil, err
		}
	}

	req := newAccountReq{
		reqCtx: reqCtx{ctx: ctx},
		params: dbParams,
		resp:   make(chan accountResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	// An admitted write may commit despite cancellation. Await its outcome
	// so cancellation cannot hide the Store's indeterminate-commit identity.
	resp := <-req.resp

	return resp.info, newAccountErr(resp.err)
}

// handleNewAccount performs derivation and persistence only after mainLoop
// admits the request; handleReq owns its shutdown completion.
func (w *Wallet) handleNewAccount(req newAccountReq) {
	// Admission makes Stop drain the persisted-scope read together with the
	// write. Reject scope conflicts before preparing secrets or mutating Store.
	err := w.validateDerivedScope(
		req.ctx, req.params.Scope, req.params.AddrSchema,
		req.params.AccountNumber != nil,
	)
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	// An occupied name takes precedence over mode or derivation refusals.
	err = w.requireAccountNameAvailable(
		req.ctx, waddrmgr.KeyScope(req.params.Scope), req.params.Name,
	)
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	if w.IsWatchOnly() {
		req.resp <- accountResp{err: errWatchOnlyAccountDerivation}

		return
	}

	// When an account does not watch for on-chain synchronization, its
	// account number must be specified; sequential allocation is unsupported.
	if req.params.AccountNumber == nil && req.params.NoChainSync {
		req.resp <- accountResp{
			err: fmt.Errorf("no-chain-sync account creation: %w",
				ErrAccountOperationUnsupported),
		}

		return
	}

	deriveFn, err := w.buildAccountDeriveFn(req.ctx)
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	info, err := w.store.CreateDerivedAccount(req.ctx, req.params, deriveFn)
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	account, err := w.accountInfoFromStore(info)
	req.resp <- accountResp{
		info: account,
		err:  err,
	}
}

// NewBatchAccounts atomically creates any missing exact derived accounts in
// params.Scope and returns the complete batch in request order. A new custom
// scope requires AddrSchema, and any non-nil AddrSchema on an existing scope
// must match it. On SQL, an existing account matches only when it is derived
// with the same name and NoChainSync policy and stays untouched; otherwise
// the entire batch fails with ErrAccountAlreadyExists. KVDB ignores
// NoChainSync and reports false. ConfirmedBalance and UnconfirmedBalance
// are not loaded and are always zero for both newly created and reused
// accounts. Once admitted, the call waits for the Store outcome even after
// cancellation; ErrIndeterminateCommit means persistence may have succeeded.
func (w *Wallet) NewBatchAccounts(ctx context.Context,
	params NewBatchAccountsParams) ([]AccountInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	dbParams, err := validateNewBatchAccounts(w.id, params)
	if err != nil {
		return nil, err
	}

	// Spendable derivation requires an unlocked wallet; watch-only wallets
	// instead report their mode refusal after scope validation.
	if !w.IsWatchOnly() {
		err = w.state.canSign()
		if err != nil {
			return nil, err
		}
	}

	req := newBatchAccountsReq{
		reqCtx: reqCtx{ctx: ctx},
		params: dbParams,
		resp:   make(chan listAccountsResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	// An admitted write may commit despite cancellation. Await its outcome
	// so cancellation cannot hide the Store's indeterminate-commit identity.
	resp := <-req.resp

	return resp.infos, newAccountErr(resp.err)
}

// handleNewBatchAccounts performs derivation and batch persistence only after
// mainLoop admits the request; handleReq owns its shutdown completion.
func (w *Wallet) handleNewBatchAccounts(req newBatchAccountsReq) {
	// Admission makes Stop drain the persisted-scope read together with the
	// write. Reject scope conflicts before preparing secrets or mutating Store.
	err := w.validateDerivedScope(
		req.ctx, req.params.Scope, req.params.AddrSchema, true,
	)
	if err != nil {
		req.resp <- listAccountsResp{err: err}

		return
	}

	if w.IsWatchOnly() {
		req.resp <- listAccountsResp{err: errWatchOnlyAccountDerivation}

		return
	}

	deriveFn, err := w.buildAccountDeriveFn(req.ctx)
	if err != nil {
		req.resp <- listAccountsResp{err: err}

		return
	}

	infos, err := w.store.CreateDerivedAccounts(
		req.ctx, req.params, deriveFn,
	)
	if err != nil {
		req.resp <- listAccountsResp{err: err}

		return
	}

	accounts, err := w.accountInfosFromStore(infos)
	req.resp <- listAccountsResp{
		infos: accounts,
		err:   err,
	}
}

// validateNewBatchAccounts validates account names, branch schemas, and exact
// batch derivation inputs before Wallet admission, snapshotting caller data.
func validateNewBatchAccounts(walletID uint32,
	params NewBatchAccountsParams) (db.CreateDerivedAccountsParams, error) {

	accounts := make([]db.BatchDerivedAccount, len(params.Accounts))
	for i, acct := range params.Accounts {
		accounts[i] = db.BatchDerivedAccount{
			Name:          acct.Name,
			AccountNumber: uint32(acct.AccountNumber),
		}
	}

	converted, err := convertAccountSchema(params.AddrSchema)
	if err != nil {
		return db.CreateDerivedAccountsParams{}, err
	}

	dbParams := db.CreateDerivedAccountsParams{
		WalletID:    walletID,
		Scope:       db.KeyScope(params.Scope),
		AddrSchema:  converted,
		Accounts:    accounts,
		NoChainSync: params.NoChainSync,
	}

	// Reuse Store batch validation so public and persistence boundaries
	// share empty-batch, duplicate, path, and branch-schema checks.
	err = dbParams.Validate()
	if err != nil {
		return db.CreateDerivedAccountsParams{}, fmt.Errorf(
			"%w: %s", ErrInvalidParam, err.Error(),
		)
	}

	return dbParams, nil
}

// convertAccountSchema rejects script-path Taproot branch schemas and converts
// the optional schema pointer to the internal db representation.
func convertAccountSchema(
	schema *waddrmgr.ScopeAddrSchema) (*db.ScopeAddrSchema, error) {

	// The legacy conversion folds script-path taproot into its key-path
	// counterpart. Reject it before that information is lost; Store
	// validation rejects the remaining non-account branch types afterward.
	if schema != nil && (schema.ExternalAddrType == waddrmgr.TaprootScript ||
		schema.InternalAddrType == waddrmgr.TaprootScript) {

		return nil, fmt.Errorf("script-path account schema: %w",
			ErrInvalidParam)
	}

	converted, err := dbScopeAddrSchema(schema)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidParam, err.Error())
	}

	return converted, nil
}

// validateNewAccountSchema checks branch types and the complete path without
// Store access, so NewAccount can reject malformed input before admission.
func validateNewAccountSchema(params *db.CreateDerivedAccountParams,
	schema *waddrmgr.ScopeAddrSchema) error {

	converted, err := convertAccountSchema(schema)
	if err != nil {
		return err
	}

	params.AddrSchema = converted

	// Reject the complete hardened path before any secret preparation; reuse
	// Store validation so the public and persistence boundaries agree.
	err = params.Validate()
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidParam, err.Error())
	}

	return nil
}

// validateDerivedScope checks persisted scope metadata rather than account
// overrides and requires enough information to establish a new custom scope.
func (w *Wallet) validateDerivedScope(ctx context.Context, scope db.KeyScope,
	reqSchema *db.ScopeAddrSchema, exact bool) error {

	// Omission preserves lazy canonical creation without an extra read.
	defaultSchema, canonical := db.ScopeAddrMap[scope]
	if canonical && reqSchema == nil {
		return nil
	}

	schema, err := w.store.GetKeyScopeSchema(ctx, w.id, scope)
	switch {
	case errors.Is(err, db.ErrKeyScopeNotFound):
		if !canonical {
			if reqSchema == nil || !exact {
				return fmt.Errorf("new scope needs schema and number: %w",
					db.ErrInvalidParam)
			}

			return nil
		}

		// Receiving APIs map address types to canonical scopes. A newly
		// created scope must retain that mapping; an existing scope below
		// remains governed by its persisted schema, including overrides.
		schema = defaultSchema

	case err != nil:
		return err
	}

	if reqSchema != nil && *reqSchema != schema {
		return fmt.Errorf("conflicting scope schema: %w", db.ErrInvalidParam)
	}

	return nil
}

// propertiesToAccountInfo wraps a waddrmgr.AccountProperties + total balance
// into the internal Store snapshot shape converted at the Wallet boundary.
// The legacy waddrmgr path does not separate confirmed/unconfirmed balances,
// so the supplied total is reported on ConfirmedBalance; UnconfirmedBalance
// stays zero. For derived accounts, wallet-level watch-only and
// master-fingerprint state takes precedence over lock-state-dependent
// waddrmgr account properties.
func propertiesToAccountInfo(props *waddrmgr.AccountProperties,
	total btcutil.Amount, isImported bool, walletWatchOnly bool,
	masterFingerprint uint32) db.AccountInfo {

	var pubKey []byte
	if props.AccountPubKey != nil {
		pubKey = []byte(props.AccountPubKey.String())
	}

	var accountNumber *uint32
	if !isImported {
		accountNumber = &props.AccountNumber
	}

	isWatchOnly := walletWatchOnly

	fingerprint := props.MasterKeyFingerprint
	if masterFingerprint != 0 {
		fingerprint = masterFingerprint
	}

	if isImported {
		isWatchOnly = walletWatchOnly || props.IsWatchOnly

		// Imported accounts are not derived from the wallet seed, so their
		// waddrmgr fingerprint takes precedence over the cached seed value.
		fingerprint = props.MasterKeyFingerprint
	}

	var fingerprintResult *uint32
	// AccountPubKey distinguishes an imported XPub, whose fingerprint is
	// present, from the keyless imported-address pseudo-account.
	if !isImported || props.AccountPubKey != nil {
		fingerprintResult = &fingerprint
	}

	scope := db.KeyScope(props.KeyScope)
	addrSchema := db.ScopeAddrMap[scope]

	if props.AddrSchema != nil {
		override, err := db.ScopeAddrSchemaFromWaddrmgr(*props.AddrSchema)
		if err != nil {
			log.Errorf("propertiesToAccountInfo: skipping invalid "+
				"AddrSchema override (%v); falling back to scope "+
				"default", err)
		} else {
			addrSchema = override
		}
	}

	return db.AccountInfo{
		AccountNumber:        accountNumber,
		AccountName:          props.AccountName,
		IsImported:           isImported,
		ExternalKeyCount:     props.ExternalKeyCount,
		InternalKeyCount:     props.InternalKeyCount,
		ImportedKeyCount:     props.ImportedKeyCount,
		IsWatchOnly:          isWatchOnly,
		KeyScope:             scope,
		AddrSchema:           addrSchema,
		PublicKey:            pubKey,
		MasterKeyFingerprint: fingerprintResult,
		ConfirmedBalance:     total,
	}
}

// listAccountsResp lets a list handler finish even if caller cancellation
// causes the public method to stop receiving its result.
type listAccountsResp struct {
	infos []AccountInfo
	err   error
}

// listAccountsReq carries one fully formed Store query so every public list
// variant shares the same admitted handler without losing its filter.
type listAccountsReq struct {
	reqCtx

	query db.ListAccountsQuery
	resp  chan listAccountsResp
}

// ListAccounts returns every account across all key scopes with its balance.
func (w *Wallet) ListAccounts(ctx context.Context) ([]AccountInfo, error) {
	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	req := listAccountsReq{
		reqCtx: reqCtx{ctx: ctx},
		query: db.ListAccountsQuery{
			WalletID: w.id,
		},
		resp: make(chan listAccountsResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := waitForReq(ctx, req.resp)
	if err != nil {
		return nil, err
	}

	return resp.infos, publicAccountErr(resp.err, nil)
}

// listAccountInfos converts cache.ListAccounts snapshots into wallet-owned
// results while preserving a nil Store slice.
func (w *Wallet) listAccountInfos(ctx context.Context,
	query db.ListAccountsQuery) ([]AccountInfo, error) {

	infos, err := w.cache.ListAccounts(ctx, query)
	if err != nil {
		return nil, err
	}

	return w.accountInfosFromStore(infos)
}

// handleListAccounts performs the Store read for any admitted list variant;
// handleReq owns the matching shutdown accounting.
func (w *Wallet) handleListAccounts(req listAccountsReq) {
	infos, err := w.listAccountInfos(req.ctx, req.query)
	req.resp <- listAccountsResp{
		infos: infos,
		err:   err,
	}
}

// ListAccountsByScope returns all accounts for the given key scope.
func (w *Wallet) ListAccountsByScope(ctx context.Context,
	scope waddrmgr.KeyScope) ([]AccountInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	dbScope := db.KeyScope(scope)

	req := listAccountsReq{
		reqCtx: reqCtx{ctx: ctx},
		query: db.ListAccountsQuery{
			WalletID: w.id,
			Scope:    &dbScope,
		},
		resp: make(chan listAccountsResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := waitForReq(ctx, req.resp)
	if err != nil {
		return nil, err
	}

	return resp.infos, publicAccountErr(resp.err, nil)
}

// ListAccountsByName returns every account matching name across all scopes.
func (w *Wallet) ListAccountsByName(ctx context.Context,
	name string) ([]AccountInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	req := listAccountsReq{
		reqCtx: reqCtx{ctx: ctx},
		query: db.ListAccountsQuery{
			WalletID: w.id,
			Name:     &name,
		},
		resp: make(chan listAccountsResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := waitForReq(ctx, req.resp)
	if err != nil {
		return nil, err
	}

	return resp.infos, publicAccountErr(resp.err, nil)
}

// accountResp carries one account snapshot or the lookup error so an accepted
// handler can always finish even when its caller stops waiting.
type accountResp struct {
	info *AccountInfo
	err  error
}

// getAccountReq owns the immutable lookup inputs and buffered response path
// that cross the Wallet's request boundary.
type getAccountReq struct {
	reqCtx

	selector AccountSelector
	resp     chan accountResp
}

// GetAccount returns the account snapshot identified by selector (key scope
// plus either account name or account number), including its running balance
// fetched in a single Store read. An invalid selector returns ErrInvalidParam
// wrapping ErrInvalidAccountSelector before checking wallet lifecycle state,
// and missing accounts (including numberless imported accounts queried by
// number) return ErrAccountNotFound.
func (w *Wallet) GetAccount(ctx context.Context,
	selector AccountSelector) (*AccountInfo, error) {

	// Reject malformed selectors before touching lifecycle state or Store.
	err := selector.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidParam, err)
	}

	err = w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	req := getAccountReq{
		reqCtx:   reqCtx{ctx: ctx},
		selector: selector,
		resp:     make(chan accountResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := waitForReq(ctx, req.resp)
	if err != nil {
		return nil, err
	}

	// A missing scope also means the requested account is absent.
	var publicErr error
	if isAccountMissing(resp.err) {
		publicErr = ErrAccountNotFound
	}

	return resp.info, publicAccountErr(resp.err, publicErr)
}

// handleGetAccount executes an accepted lookup with its caller context and
// sends exactly one buffered response so shutdown never depends on a receiver.
func (w *Wallet) handleGetAccount(req getAccountReq) {
	info, err := w.cache.GetAccount(req.ctx, db.GetAccountQuery{
		WalletID:      w.id,
		Scope:         db.KeyScope(req.selector.keyScope),
		Name:          req.selector.accountName,
		AccountNumber: (*uint32)(req.selector.accountNumber),
	})
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	account, err := w.accountInfoFromStore(info)
	req.resp <- accountResp{
		info: account,
		err:  err,
	}
}

// renameAccountReq carries immutable rename inputs and a buffered error result
// so handler completion never depends on the caller remaining present.
type renameAccountReq struct {
	reqCtx

	scope   waddrmgr.KeyScope
	oldName string
	newName string
	resp    chan error
}

// RenameAccount renames an existing account. The new name must be unique within
// the same key scope, including the account's own name. The reserved
// "imported" account cannot be renamed.
func (w *Wallet) RenameAccount(ctx context.Context,
	scope waddrmgr.KeyScope, oldName, newName string) error {

	err := w.state.validateStarted()
	if err != nil {
		return err
	}

	// A ready receiver must not admit an already-canceled request.
	err = ctx.Err()
	if err != nil {
		return err
	}

	err = validateAccountName(oldName)
	if err != nil {
		return err
	}

	err = validateAccountName(newName)
	if err != nil {
		return err
	}

	req := renameAccountReq{
		reqCtx:  reqCtx{ctx: ctx},
		scope:   scope,
		oldName: oldName,
		newName: newName,
		resp:    make(chan error, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return err
	}

	respErr, err := waitForReq(ctx, req.resp)
	if err != nil {
		return err
	}

	return renameAccountErr(respErr)
}

// handleRenameAccount validates and applies an admitted rename while
// handleReq retains responsibility for releasing the Wallet WaitGroup.
func (w *Wallet) handleRenameAccount(req renameAccountReq) {
	err := w.requireAccountNameAvailable(req.ctx, req.scope, req.newName)
	if err != nil {
		req.resp <- err

		return
	}

	err = w.store.RenameAccount(req.ctx, db.RenameAccountParams{
		WalletID: w.id,
		Scope:    db.KeyScope(req.scope),
		OldName:  req.oldName,
		NewName:  req.newName,
	})
	req.resp <- err
}

// importAccountReq carries every import option through Wallet admission while
// retaining the existing private implementation for pre-start Manager use.
type importAccountReq struct {
	reqCtx

	account ImportAccountParams
	dryRun  bool
	resp    chan accountResp
}

// ImportAccount imports an extended public account key. A nil Scope selects
// the scope from its version and AddrType. A declared Scope retains the
// number from the XPub's hardened child. Callers must compare any separately
// expected number before importing. Names must be unique in their scope.
// Invalid or private keys return ErrInvalidAccountKey. Declared imports retain
// their known number on SQL and kvdb backends.
// An occupied name returns ErrAccountAlreadyExists before identity checks;
// otherwise shared XPub payloads with overlapping corresponding branch schemas
// return ErrAccountIdentityCollision, including on dry runs.
//
// Imported accounts remain watch-only alongside local signing accounts.
// Their addresses and outputs are tracked without a local signing path.
// NoChainSync excludes automatic chain synchronization on SQL; its default is
// false. Kvdb ignores the flag and reports false.
//
// dryRun=true validates the import through the store and rolls the transaction
// back; no account row is persisted.
//
// Failures return no account; ErrIndeterminateCommit means persistence may
// have succeeded.
//
// The time complexity of this method is dominated by the database lookup
// to ensure the account name is unique within the scope.
func (w *Wallet) ImportAccount(ctx context.Context,
	account ImportAccountParams, dryRun bool) (*AccountInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	accountKeySnapshot, err := snapshotExtendedPubKey(
		account.XPub, true, w.cfg.ChainParams,
	)
	if err != nil {
		return nil, err
	}

	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	// Own all pointer inputs before admission so a canceled caller cannot
	// change the key path, fingerprint or branch schema seen by the handler.
	account.XPub = accountKeySnapshot
	if account.Scope != nil {
		scope := *account.Scope
		account.Scope = &scope
	}

	if account.AddrSchema != nil {
		schema := *account.AddrSchema
		account.AddrSchema = &schema
	}

	if account.MasterKeyFingerprint != nil {
		fingerprint := *account.MasterKeyFingerprint
		account.MasterKeyFingerprint = &fingerprint
	}

	req := importAccountReq{
		reqCtx:  reqCtx{ctx: ctx},
		account: account,
		dryRun:  dryRun,
		resp:    make(chan accountResp, 1),
	}

	err = w.sendReq(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := waitForReq(ctx, req.resp)
	if err != nil {
		return nil, err
	}

	return resp.info, resp.err
}

// handleImportAccount validates and persists an admitted import while keeping
// public error translation separate from pre-start Manager imports.
func (w *Wallet) handleImportAccount(req importAccountReq) {
	err := validateAccountName(req.account.Name)
	if err != nil {
		req.resp <- accountResp{err: err}

		return
	}

	// Resolve the declared or inferred scope before checking its account name,
	// so the request is built before that name can be looked up.
	params, err := importAccountParams(
		req.account, w.id, w.cfg.ChainParams, req.dryRun,
		w.addrStore == nil,
	)
	if err != nil {
		if errors.Is(err, ErrInvalidAccountKey) {
			req.resp <- accountResp{err: err}
			return
		}

		req.resp <- accountResp{
			err: publicAccountErr(err, ErrInvalidParam),
		}

		return
	}

	err = w.requireAccountNameAvailable(
		req.ctx, waddrmgr.KeyScope(params.Scope), req.account.Name,
	)
	if err != nil {
		req.resp <- accountResp{err: importAccountErr(err)}

		return
	}

	info, err := w.persistImportedAccount(req.ctx, params)
	req.resp <- accountResp{
		info: info,
		err:  importAccountErr(err),
	}
}

// importAccountInternal is the internal implementation of ImportAccount,
// allowing Manager.Create to bypass admission and retain internal error
// identities; only the public entry point applies the wallet error contract.
func (w *Wallet) importAccountInternal(ctx context.Context,
	account ImportAccountParams, dryRun bool) (*AccountInfo, error) {

	params, err := importAccountParams(
		account, w.id, w.cfg.ChainParams, dryRun, w.addrStore == nil,
	)
	if err != nil {
		return nil, err
	}

	return w.persistImportedAccount(ctx, params)
}

// importAccountParams validates the same account input for public imports and
// Manager preflight. SQL retains the XPub depth-3 account number even when
// Scope is inferred; deprecated KVDB omits inferred numbers and enforces
// MaxAccountNumber on declared numbers.
func importAccountParams(account ImportAccountParams, walletID uint32,
	chainParams *chaincfg.Params, dryRun, preserveInferredNumber bool) (
	db.CreateImportedAccountParams, error) {

	var params db.CreateImportedAccountParams

	err := validateExtendedPubKey(account.XPub, true, chainParams)
	if err != nil {
		return params, err
	}

	// Copy supplied metadata into the Store's optional value, keeping
	// omission distinct from a valid all-zero four-byte fingerprint.
	var masterFingerprint *uint32
	if account.MasterKeyFingerprint != nil {
		value := uint32(*account.MasterKeyFingerprint)
		masterFingerprint = &value
	}

	scope, addrSchema, err := resolveImportAccountScopeAndSchema(account)
	if err != nil {
		return params, err
	}

	// Retain the depth-3 BIP44 account index for declared scopes and for SQL
	// inferred scopes; deprecated KVDB omits inferred numbers to match legacy
	// slot semantics.
	if account.Scope != nil || preserveInferredNumber {
		number := account.XPub.ChildIndex() - hdkeychain.HardenedKeyStart
		params.AccountNumber = &number
	}

	result := db.CreateImportedAccountParams{
		WalletID:          walletID,
		Name:              account.Name,
		Scope:             db.KeyScope(scope),
		AccountNumber:     params.AccountNumber,
		MasterFingerprint: masterFingerprint,
		PublicKey:         []byte(account.XPub.String()),
		DryRun:            dryRun,
		AddrSchema:        addrSchema,
		NoChainSync:       account.NoChainSync,
	}

	err = result.Validate()
	if err != nil {
		return params, fmt.Errorf("%w: %s", ErrInvalidParam, err.Error())
	}

	if !preserveInferredNumber && result.AccountNumber != nil &&
		*result.AccountNumber > db.MaxAccountNumber {

		return params, fmt.Errorf("exact account number: %w",
			ErrInvalidParam)
	}

	return result, nil
}

// resolveImportAccountScopeAndSchema determines the key scope and converts the
// validated address schema for an imported account request.
func resolveImportAccountScopeAndSchema(account ImportAccountParams) (
	waddrmgr.KeyScope, *db.ScopeAddrSchema, error) {

	var (
		scope waddrmgr.KeyScope
		err   error
	)

	schema := account.AddrSchema
	if account.Scope == nil {
		if schema != nil {
			return scope, nil, fmt.Errorf("schema requires scope: "+
				"%w", ErrInvalidParam)
		}

		scope, schema, err = keyScopeFromPubKey(
			account.XPub, &account.AddrType,
		)
	} else {
		scope = *account.Scope
	}

	if err != nil {
		return scope, nil, err
	}

	// A reused scope may carry an earlier strict import's schema. Resolve
	// this import's canonical default before persistence so it cannot inherit
	// that override. Keep the key-selected scope; script types do not define
	// the XPub's derivation identity.
	if schema == nil {
		canonical, ok := waddrmgr.ScopeAddrMap[scope]
		if !ok {
			return scope, nil, fmt.Errorf("custom scope needs "+
				"schema: %w", ErrInvalidParam)
		}

		schema = &canonical
	}

	addrSchema, err := convertAccountSchema(schema)
	if err != nil {
		return scope, nil, err
	}

	return scope, addrSchema, nil
}

// persistImportedAccount shares persistence and result conversion with
// Manager initialization, leaving error translation to the public caller.
func (w *Wallet) persistImportedAccount(ctx context.Context,
	params db.CreateImportedAccountParams) (*AccountInfo, error) {

	info, err := w.store.CreateImportedAccount(ctx, params)
	if err != nil {
		return nil, err
	}

	return w.accountInfoFromStore(info)
}

// dbScopeAddrSchema converts a waddrmgr per-account address schema override
// into the account-store contract type.
//
// The waddrmgr and db AddressType enums share names but not ordinals (e.g.
// waddrmgr.PubKeyHash is 0 while db.RawPubKey is 0), so a direct cast would
// silently corrupt the stored schema. The explicit wallet->store mapping is
// used instead, matching propertiesToAccountInfo's derived-account schema
// conversion.
func dbScopeAddrSchema(
	schema *waddrmgr.ScopeAddrSchema) (*db.ScopeAddrSchema, error) {

	if schema == nil {
		// A nil schema means the account opts into the scope's default
		// address schema; nil value with a nil error is the intended
		// "no override" signal, not a missing-value bug.
		//nolint:nilnil
		return nil, nil
	}

	converted, err := db.ScopeAddrSchemaFromWaddrmgr(*schema)
	if err != nil {
		return nil, err
	}

	return &converted, nil
}

// snapshotExtendedPubKey validates caller-owned key material before copying
// it into a request. Validation prevents private key serialization, while the
// reparse ensures an admitted handler never retains a mutable caller pointer
// after cancellation returns.
func snapshotExtendedPubKey(pubKey *hdkeychain.ExtendedKey,
	isAccountKey bool, chainParams *chaincfg.Params) (
	*hdkeychain.ExtendedKey, error) {

	err := validateExtendedPubKey(pubKey, isAccountKey, chainParams)
	if err != nil {
		return nil, err
	}

	snapshot, err := hdkeychain.NewKeyFromString(pubKey.String())
	if err != nil {
		return nil, fmt.Errorf("%w: copy extended public key: %s",
			ErrInvalidAccountKey, err.Error())
	}

	return snapshot, nil
}

// validateExtendedPubKey ensures a sane derived public key is provided.
func validateExtendedPubKey(pubKey *hdkeychain.ExtendedKey,
	isAccountKey bool, chainParams *chaincfg.Params) error {

	// A nil key cannot be validated and would otherwise panic on the
	// IsPrivate call below.
	if pubKey == nil {
		return fmt.Errorf("%w: account key cannot be nil",
			ErrInvalidAccountKey)
	}

	// Private keys are not allowed.
	if pubKey.IsPrivate() {
		return fmt.Errorf("%w: private keys cannot be imported",
			ErrInvalidAccountKey)
	}

	// A zeroed or otherwise malformed key has no four-byte network version.
	// Reject it before isPubKeyForNet decodes the version as a uint32.
	if len(pubKey.Version()) != binary.Size(waddrmgr.HDVersion(0)) {
		return fmt.Errorf("%w: invalid extended public key version",
			ErrInvalidAccountKey)
	}

	// The public key must have a version corresponding to the current
	// chain.
	if !isPubKeyForNet(pubKey, chainParams) {
		return fmt.Errorf("%w: expected extended public key for current "+
			"network %v", ErrInvalidAccountKey, chainParams.Name)
	}

	// Verify the extended public key's depth and child index based on
	// whether it's an account key or not.
	if isAccountKey {
		if pubKey.Depth() != accountPubKeyDepth {
			return fmt.Errorf("%w: must be of the form "+
				"m/purpose'/coin_type'/account'", ErrInvalidAccountKey)
		}

		if pubKey.ChildIndex() < hdkeychain.HardenedKeyStart {
			return fmt.Errorf("%w: must be hardened", ErrInvalidAccountKey)
		}

		return nil
	}

	if pubKey.Depth() != pubKeyDepth {
		return fmt.Errorf("%w: must be of the form "+
			"m/purpose'/coin_type'/account'/change/address_index",
			ErrInvalidAccountKey)
	}

	if pubKey.ChildIndex() >= hdkeychain.HardenedKeyStart {
		return fmt.Errorf("%w: must not be hardened", ErrInvalidAccountKey)
	}

	return nil
}

// isPubKeyForNet determines if the given public key is for the current network
// the wallet is operating under.
//
// Ignore exhaustive linter as the `wire.SigNet` is covered by `SigNetWire`.
//
//nolint:exhaustive,cyclop
func isPubKeyForNet(pubKey *hdkeychain.ExtendedKey,
	chainParams *chaincfg.Params) bool {

	version := waddrmgr.HDVersion(binary.BigEndian.Uint32(pubKey.Version()))
	switch chainParams.Net {
	case wire.MainNet:
		return version == waddrmgr.HDVersionMainNetBIP0044 ||
			version == waddrmgr.HDVersionMainNetBIP0049 ||
			version == waddrmgr.HDVersionMainNetBIP0084

	case wire.TestNet, wire.TestNet3, wire.TestNet4,
		netparams.SigNetWire(chainParams):

		return version == waddrmgr.HDVersionTestNetBIP0044 ||
			version == waddrmgr.HDVersionTestNetBIP0049 ||
			version == waddrmgr.HDVersionTestNetBIP0084

	// For simnet, we'll also allow the mainnet versions since simnet
	// doesn't have defined versions for some of our key scopes, and the
	// mainnet versions are usually used as the default regardless of the
	// network/key scope.
	case wire.SimNet:
		return version == waddrmgr.HDVersionSimNetBIP0044 ||
			version == waddrmgr.HDVersionMainNetBIP0049 ||
			version == waddrmgr.HDVersionMainNetBIP0084

	default:
		return false
	}
}

// extractAddrFromPKScript extracts an address from a public key script. If the
// script cannot be parsed or does not contain any addresses, it returns nil.
//
// The address.Address is an interface that abstracts over different address
// types. Returning the interface is idiomatic in this context.
//
//nolint:ireturn
func extractAddrFromPKScript(pkScript []byte,
	chainParams *chaincfg.Params) address.Address {

	_, addrs, _, err := txscript.ExtractPkScriptAddrs(
		pkScript, chainParams,
	)
	if err != nil {
		// We'll log the error and return nil to prevent a single
		// un-parsable script from failing a larger operation.
		log.Errorf("Unable to parse pkscript: %v", err)
		return nil
	}

	// This can happen for scripts that don't resolve to a standard address,
	// such as OP_RETURN outputs. We can safely ignore these.
	if len(addrs) == 0 {
		return nil
	}

	// TODO(yy): For bare multisig outputs, ExtractPkScriptAddrs can
	// return more than one address. Currently, we are only considering
	// the first address, which could lead to incorrect balance
	// attribution. However, since bare multisig is rare and modern
	// wallets almost exclusively use P2SH or P2WSH for multisig (which
	// are correctly handled as a single address), this is a low-priority
	// issue.
	return addrs[0]
}
