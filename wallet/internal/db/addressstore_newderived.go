package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
)

var (
	// errNilAddressDerivationFunc is returned when derived address creation is
	// called without a derivation callback.
	errNilAddressDerivationFunc = errors.New(
		"address derivation callback is nil",
	)

	// errNilDerivedAddressData is returned when the derivation callback reports
	// success but does not return any derived address data.
	errNilDerivedAddressData = errors.New("derived address data is nil")
)

// DerivedAddressAccount is the normalized view of the owning account that the
// shared NewDerivedAddress workflow needs. Each backend loads its account row
// and maps it onto this struct, so the workflow stays free of backend row
// types and generics.
type DerivedAddressAccount struct {
	// NoChainSync lets receiving admission use the account already loaded
	// for allocation, before consuming a child or invoking derivation.
	NoChainSync bool

	// AccountID is the backend account row ID.
	AccountID int64

	// AccountNumber is the known BIP44 account number; numberless imported
	// accounts leave it NULL.
	AccountNumber sql.NullInt64

	// AccountName is the human-readable account name.
	AccountName string

	// MasterFingerprint is the root fingerprint stored on the account.
	MasterFingerprint sql.NullInt64

	// Purpose is the BIP43 purpose component of the owning scope.
	Purpose int64

	// CoinType is the BIP44 coin type component of the owning scope.
	CoinType int64

	// IsDerived reports whether the owning account is wallet-derived.
	IsDerived bool

	// WalletWatchOnly reports whether the parent wallet is watch-only.
	WalletWatchOnly bool

	// AddrSchema is the account's effective address schema, honoring any
	// per-account override persisted at account creation.
	AddrSchema ScopeAddrSchema

	// PubKey is the account-level extended public key.
	PubKey []byte
}

// CreateDerivedAddressRequest carries the backend-independent inputs for
// inserting a derived address row and its derivation path.
type CreateDerivedAddressRequest struct {
	WalletID     int64
	AccountID    int64
	AddrType     AddressType
	Branch       uint32
	Index        uint32
	ScriptPubKey []byte
	PubKey       []byte
}

// CreateDerivedAddressRow contains the backend-independent fields the shared
// NewDerivedAddress workflow needs from the inserted address row.
type CreateDerivedAddressRow struct {
	ID        int64
	CreatedAt time.Time
}

// DerivedAddressCandidateOps provides the index-stepping and script-ownership
// checks shared by derived address allocation and read-only previews.
type DerivedAddressCandidateOps interface {
	// NextIndex returns the next address index for the account and
	// advances the counter (persistently for allocation, in memory for
	// previews). change selects the internal (change) branch counter;
	// otherwise the external counter is used.
	NextIndex(ctx context.Context, accountID int64, change bool) (
		int64, error)

	// AddressOwned reports whether the wallet already owns a script.
	// Persistent batch allocation uses this transaction-bound check, and
	// previews use it to skip owned scripts without replacing existing
	// address metadata.
	AddressOwned(ctx context.Context, walletID int64,
		scriptPubKey []byte) (bool, error)
}

// NewDerivedAddressOps is the backend adapter the shared NewDerivedAddress
// and NewDerivedAddresses workflows use.
//
// The single-address workflow is intentionally ordered:
//   - reject a nil derivation callback before any backend step runs
//   - load the owning account, mapping a miss to ErrAccountNotFound
//   - resolve the optional BIP44 account number, enforcing the
//     derived/imported account shape invariant
//   - select the branch and address type from the account schema, allocate
//     the next index (with an overflow check), and derive the address
//   - insert the address row and its derivation path
//   - assemble the AddressInfo and attach the owning account metadata
//
// The batch workflow uses the same preflight checks, then collects the full
// requested count before inserting any rows. Unavailable children are skipped
// while advancing the counter. If the normal-child range ends before the batch
// is complete, no rows are inserted, but every attempted index is consumed,
// including valid candidates. The caller commits that progress before reporting
// exhaustion.
//
// The adapter methods map directly to those stages so the shared helper keeps
// the sequencing and invariants while each backend keeps its sqlc query types,
// index counters, and row conversions local.
type NewDerivedAddressOps interface {
	DerivedAddressCandidateOps

	// GetAccount loads the owning account, normalized to a
	// DerivedAddressAccount. It returns ErrAccountNotFound when no matching
	// account exists.
	GetAccount(ctx context.Context,
		key AccountLookupKey) (DerivedAddressAccount, error)

	// CreateDerivedAddress inserts the derived address row and its derivation
	// path, returning the backend-independent identity fields.
	CreateDerivedAddress(ctx context.Context,
		req CreateDerivedAddressRequest) (CreateDerivedAddressRow, error)
}

// derivedAddressAccount checks ownership and receiving policy before consuming
// children. Both single and batch requests use this account-shape validation.
func derivedAddressAccount(ctx context.Context, params NewDerivedAddressParams,
	ops NewDerivedAddressOps) (DerivedAddressAccount, *uint32, error) {

	key := AccountKeyFromParams(params)

	account, err := ops.GetAccount(ctx, key)
	if err != nil {
		if errors.Is(err, ErrAccountNotFound) {
			return account, nil, fmt.Errorf("account %q in scope %d/%d: %w",
				key.AccountName, key.Purpose, key.CoinType, ErrAccountNotFound)
		}

		return account, nil, fmt.Errorf("get account: %w", err)
	}

	// A receiving request needs chain tracking. Enforce it using the account
	// already loaded, while leaving internal allocation free of this promise.
	if params.RequireChainSync && account.NoChainSync {
		return account, nil, fmt.Errorf(
			"%w: account %q has chain synchronization disabled",
			ErrAccountOperationUnsupported, key.AccountName,
		)
	}

	// Derivation always uses the account XPub. Preserve a known number for
	// returned path metadata, including caller-supplied account keys.
	accountNumValue, errAccount := DerivedAddressAccountNumber(
		account.AccountNumber, account.IsDerived,
	)

	accountNumber, err := resolveAccountNumber(
		account.IsDerived, accountNumValue, errAccount,
	)
	if err != nil {
		return account, nil, err
	}

	return account, accountNumber, nil
}

// NewDerivedAddressesWithOps derives a complete batch within the caller's write
// transaction. Exhausted reports all attempted indexes to commit without rows,
// including valid candidates from the incomplete batch; other errors require
// rollback. The caller must discard all results on a commit error and must
// never retry an ambiguous commit.
func NewDerivedAddressesWithOps(ctx context.Context,
	params NewDerivedAddressParams, count uint32, ops NewDerivedAddressOps,
	deriveFn AddressDerivationFunc) ([]AddressInfo, bool, error) {

	if deriveFn == nil {
		return nil, false, errNilAddressDerivationFunc
	}

	account, number, err := derivedAddressAccount(ctx, params, ops)
	if err != nil {
		return nil, false, err
	}

	return newDerivedAddressesForAccount(
		ctx, params, count, account, number, ops, deriveFn,
	)
}

// newDerivedAddressesForAccount allocates a complete batch for an account the
// caller already resolved and admitted in the same write transaction, so
// reuse-aware allocation does not load the account twice.
func newDerivedAddressesForAccount(ctx context.Context,
	params NewDerivedAddressParams, count uint32,
	account DerivedAddressAccount, number *uint32, ops NewDerivedAddressOps,
	deriveFn AddressDerivationFunc) ([]AddressInfo, bool, error) {

	candidates, exhausted, err := derivedAddressCandidates(
		ctx, params, count, account, number, ops, deriveFn,
	)
	if err != nil || exhausted {
		return nil, exhausted, err
	}

	// Report external custody immediately, before a later address read can
	// reconstruct it from account provenance.
	// Use count-one insertion and metadata assembly for every candidate.
	// Any insert failure rolls back all rows and counter advances together.
	addresses := make([]AddressInfo, 0, count)
	for _, candidate := range candidates {
		info, err := insertDerivedAddress(
			ctx, candidate, number,
			account.WalletWatchOnly || !account.IsDerived, ops,
		)
		if err != nil {
			return nil, false, err
		}

		err = ApplyAddressAccountMetadata(
			info, account.AccountNumber, account.AccountName,
			account.MasterFingerprint, account.Purpose, account.CoinType,
			!account.IsDerived,
		)
		if err != nil {
			return nil, false, err
		}

		addresses = append(addresses, *info)
	}

	return addresses, false, nil
}

// previewCandidateOps adapts an in-memory index cursor and optional ownership
// probe to DerivedAddressCandidateOps for read-only address previews.
type previewCandidateOps struct {
	nextIndex  int64
	checkOwned func(ctx context.Context, scriptPubKey []byte) (bool, error)
}

// NextIndex returns the current preview index and advances the cursor.
func (o *previewCandidateOps) NextIndex(_ context.Context, _ int64,
	_ bool) (int64, error) {

	idx := o.nextIndex
	o.nextIndex++

	return idx, nil
}

// AddressOwned reports whether scriptPubKey is already owned by the wallet.
func (o *previewCandidateOps) AddressOwned(ctx context.Context, _ int64,
	scriptPubKey []byte) (bool, error) {

	if o.checkOwned == nil {
		return false, nil
	}

	return o.checkOwned(ctx, scriptPubKey)
}

// PreviewDerivedAddress derives the next eligible address candidate starting
// from startIndex without persisting any rows, reusing the same
// candidate-selection rules as NewDerivedAddressesWithOps.
func PreviewDerivedAddress(ctx context.Context, params NewDerivedAddressParams,
	account DerivedAddressAccount, number *uint32, startIndex uint32,
	checkOwned func(ctx context.Context, scriptPubKey []byte) (bool, error),
	deriveFn AddressDerivationFunc) (CreateDerivedAddressRequest, error) {

	if deriveFn == nil {
		return CreateDerivedAddressRequest{}, errNilAddressDerivationFunc
	}

	ops := &previewCandidateOps{
		nextIndex:  int64(startIndex),
		checkOwned: checkOwned,
	}

	candidates, exhausted, err := derivedAddressCandidates(
		ctx, params, 1, account, number, ops, deriveFn,
	)
	if err != nil {
		return CreateDerivedAddressRequest{}, err
	}

	if exhausted {
		return CreateDerivedAddressRequest{}, ErrMaxAddressIndexReached
	}

	return candidates[0], nil
}

// derivedAddressCandidates collects children before inserting any address rows.
// Separating this loop makes exhausted progress distinct from a partial batch
// and retains the existing derivation callback and counter-locking mechanism.
func derivedAddressCandidates(ctx context.Context,
	params NewDerivedAddressParams, count uint32, account DerivedAddressAccount,
	number *uint32, ops DerivedAddressCandidateOps,
	deriveFn AddressDerivationFunc) (
	[]CreateDerivedAddressRequest, bool, error) {

	// The callback sees even invalid leaf indexes. Remember the last attempt
	// to stop at the normal-child boundary without incrementing past it.
	var lastIndex uint32

	derive := func(ctx context.Context,
		input AddressDerivationParams) (*DerivedAddressData, error) {

		lastIndex = input.Index
		if lastIndex >= hdkeychain.HardenedKeyStart {
			return nil, ErrMaxAddressIndexReached
		}

		return deriveFn(ctx, input)
	}

	// Hold candidates until the requested count exists. Exhaustion must not
	// persist a prefix; all attempted indexes, including valid ones, stay
	// consumed so the counter cannot reuse unavailable children.
	candidates := make([]CreateDerivedAddressRequest, 0, count)
	for len(candidates) < int(count) {
		addrType, branch, index, script, pubKey, err := derivedAddressInput(
			ctx, params, account, number, ops, derive,
		)
		switch {
		case err == nil:
			owned, err := ops.AddressOwned(
				ctx, int64(params.WalletID), script,
			)
			if err != nil {
				return nil, false, fmt.Errorf(
					"check address ownership: %w", err,
				)
			}

			// The allocated index remains consumed when an existing row owns
			// the script, preserving that row's metadata and secret material.
			if owned {
				break
			}

			candidates = append(candidates, CreateDerivedAddressRequest{
				WalletID:     int64(params.WalletID),
				AccountID:    account.AccountID,
				AddrType:     addrType,
				Branch:       branch,
				Index:        index,
				ScriptPubKey: script,
				PubKey:       pubKey,
			})

		case errors.Is(err, ErrAddressChildUnavailable):
			// The counter advances even though this child is not returned.
		default:
			return nil, false, err
		}

		if lastIndex == hdkeychain.HardenedKeyStart-1 {
			break
		}
	}

	return candidates, len(candidates) < int(count), nil
}

// insertDerivedAddress stores a derived child and assembles its result.
// Keeping insertion separate lets a batch finish deriving before writing rows,
// while retaining the same identity conversions as count-one allocation.
func insertDerivedAddress(ctx context.Context, req CreateDerivedAddressRequest,
	accountNumber *uint32, watchOnly bool,
	ops NewDerivedAddressOps) (*AddressInfo, error) {

	row, err := ops.CreateDerivedAddress(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("create address: %w", err)
	}

	id, err := convertAddressID(row.ID)
	if err != nil {
		return nil, err
	}

	convertedAcctID, err := optionalAccountID(req.AccountID)
	if err != nil {
		return nil, err
	}

	return &AddressInfo{
		ID:                id,
		AccountID:         convertedAcctID,
		AccountNumber:     accountNumber,
		AddrType:          req.AddrType,
		CreatedAt:         row.CreatedAt,
		HasDerivationPath: true,
		Branch:            req.Branch,
		Index:             req.Index,
		ScriptPubKey:      req.ScriptPubKey,
		PubKey:            req.PubKey,
		IsWatchOnly:       watchOnly,
	}, nil
}

// derivedAddressInput selects the branch/address type from the account's
// effective schema, allocates the next index with an overflow check, and
// invokes the derivation callback. The account's schema must already account
// for any per-account override; this function does not consult the scope
// default itself.
func derivedAddressInput(ctx context.Context,
	params NewDerivedAddressParams, account DerivedAddressAccount,
	accountNumber *uint32, ops DerivedAddressCandidateOps,
	deriveFn AddressDerivationFunc) (AddressType, uint32, uint32,
	[]byte, []byte, error) {

	var (
		branch   uint32
		addrType AddressType
	)

	if params.Change {
		branch = 1
		addrType = account.AddrSchema.InternalAddrType
	} else {
		addrType = account.AddrSchema.ExternalAddrType
	}

	indexValue, err := ops.NextIndex(ctx, account.AccountID, params.Change)
	if err != nil {
		return 0, 0, 0, nil, nil,
			fmt.Errorf("get next address index: %w", err)
	}

	if indexValue > math.MaxUint32 {
		return 0, 0, 0, nil, nil, ErrMaxAddressIndexReached
	}

	index, err := Int64ToUint32(indexValue)
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("address index: %w", err)
	}

	deriveParams := AddressDerivationParams{
		Scope:                params.Scope,
		DerivedAccountNumber: accountNumber,
		Branch:               branch,
		Index:                index,
		AddrType:             addrType,
		AccountPubKey:        account.PubKey,
	}

	deriveParams.AccountID, err = optionalAccountID(account.AccountID)
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}

	derivedData, err := deriveFn(ctx, deriveParams)
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("derive address: %w", err)
	}

	if derivedData == nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("derive address: %w",
			errNilDerivedAddressData)
	}

	return addrType, branch, index, derivedData.ScriptPubKey,
		derivedData.PubKey, nil
}

// resolveAccountNumber maps the account-number lookup result to the optional
// BIP44 account number, requiring one only for wallet-derived accounts.
func resolveAccountNumber(accountIsDerived bool, accountNumValue uint32,
	errAccount error) (*uint32, error) {

	var accountNumber *uint32

	switch {
	case errAccount == nil:
		accountNumber = &accountNumValue

	case errors.Is(errAccount, ErrNilDBAccountNumber):
		if accountIsDerived {
			return nil, fmt.Errorf("%w: derived account missing "+
				"account number", errAccountShapeCorruption)
		}

	default:
		return nil, fmt.Errorf("account number: %w", errAccount)
	}

	return accountNumber, nil
}
