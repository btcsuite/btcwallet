package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

var (
	// errInvalidLockID indicates that a lease row contained bytes that cannot
	// be represented as a fixed-size LockID.
	errInvalidLockID = errors.New("invalid lock id length")

	// ErrOutputAlreadyLeased reports that a UTXO lease request conflicted with
	// another active lock on the same output.
	ErrOutputAlreadyLeased = errors.New("output already leased")

	// ErrOutputUnlockNotAllowed reports that a UTXO Release request used a lock
	// ID different from the active lease.
	ErrOutputUnlockNotAllowed = errors.New("output unlock not allowed")

	// ErrLeaseOutputNoRow indicates that the backend lease write found no
	// leasable current UTXO row for the requested outpoint.
	ErrLeaseOutputNoRow = errors.New("lease output no row")

	// ErrReleaseOutputUtxoNotFound indicates that ReleaseOutput could not
	// resolve the requested outpoint to a current wallet-owned UTXO row.
	ErrReleaseOutputUtxoNotFound = errors.New(
		"Release output utxo not found",
	)

	// ErrReleaseOutputNoActiveLease indicates that the target UTXO no longer
	// has an active lease row by the time ReleaseOutput checks the fallback
	// path.
	ErrReleaseOutputNoActiveLease = errors.New(
		"Release output no active lease",
	)
)

// DecodeSyncedHeight converts a nullable SQL synced_height column to an int32
// tip height, mapping SQL NULL and heights above math.MaxInt32 to -1 to match
// Wallet.SyncedTo(). The wallet_blocks foreign key guarantees height >= 0.
func DecodeSyncedHeight(valid bool, height int64) int32 {
	if !valid || height > math.MaxInt32 {
		return -1
	}

	return int32(height)
}

// buildOutPoint converts database tx-hash and output-index fields into a
// wire.OutPoint without heap-allocating an intermediate chainhash.Hash.
func buildOutPoint(hash []byte, outputIndex uint32) (wire.OutPoint, error) {
	var txHash chainhash.Hash

	err := txHash.SetBytes(hash)
	if err != nil {
		return wire.OutPoint{}, fmt.Errorf("utxo hash: %w", err)
	}

	return wire.OutPoint{Hash: txHash, Index: outputIndex}, nil
}

// KeyScopeFromIDs builds a KeyScope from the raw purpose / coin_type columns
// selected from key_scopes, validating the int64 -> uint32 narrowing.
func KeyScopeFromIDs(purpose, coinType int64) (KeyScope, error) {
	p, err := Int64ToUint32(purpose)
	if err != nil {
		return KeyScope{}, fmt.Errorf("scope purpose: %w", err)
	}

	c, err := Int64ToUint32(coinType)
	if err != nil {
		return KeyScope{}, fmt.Errorf("scope coin type: %w", err)
	}

	return KeyScope{Purpose: p, Coin: c}, nil
}

// KeyScopeFromNullIDs builds a KeyScope from nullable purpose / coin_type
// columns. It returns hasScope=false when both columns are NULL, which is the
// expected shape for raw imported addresses.
func KeyScopeFromNullIDs(purpose,
	coinType sql.NullInt64) (KeyScope, bool, error) {

	switch {
	case !purpose.Valid && !coinType.Valid:
		return KeyScope{}, false, nil

	case purpose.Valid != coinType.Valid:
		return KeyScope{}, false, fmt.Errorf("%w: incomplete key scope",
			errAddressShapeCorruption)
	}

	scope, err := KeyScopeFromIDs(purpose.Int64, coinType.Int64)
	if err != nil {
		return KeyScope{}, false, err
	}

	return scope, true, nil
}

// UtxoAddressShape captures address/account shape metadata selected by UTXO
// read queries.
type UtxoAddressShape struct {
	// IsDerived reports whether the credited address should have a
	// derived_addresses child row.
	IsDerived bool

	// DerivedAddressID is set when the credited address has a derived_addresses
	// child row.
	DerivedAddressID sql.NullInt64

	// AccountID is set when the credited address has derived account ownership
	// metadata.
	AccountID sql.NullInt64

	// AccountIsDerived reports the owning account's structural shape when
	// account
	// metadata is present.
	AccountIsDerived sql.NullBool

	// AccountNumber is set when the owning account is wallet-derived.
	AccountNumber sql.NullInt64
}

// SpendabilityOverride returns the custody override for a validated UTXO shape.
// Call ValidateUtxoAddressShape first. A nil result leaves spendability to the
// Wallet's existing root-mode default; false marks an imported account child
// that has no local signing path even when the Wallet itself can sign.
func (s UtxoAddressShape) SpendabilityOverride() *bool {
	// Validation distinguishes raw imports from HD children and guarantees
	// account provenance for children, so local and raw outputs keep nil.
	if !s.IsDerived || s.AccountIsDerived.Bool {
		return nil
	}

	spendable := false

	return &spendable
}

// validateImportedUtxoShape verifies that a raw imported address carries no
// derived path row or account metadata.
func validateImportedUtxoShape(shape UtxoAddressShape) error {
	if shape.DerivedAddressID.Valid {
		return fmt.Errorf("%w: raw imported address has path row",
			errAddressShapeCorruption)
	}

	if shape.AccountID.Valid || shape.AccountIsDerived.Valid ||
		shape.AccountNumber.Valid {

		return fmt.Errorf("%w: raw imported address has account metadata",
			errAddressShapeCorruption)
	}

	return nil
}

// ValidateUtxoAddressShape checks that UTXO address/account joins reflect a
// valid persisted address shape.
func ValidateUtxoAddressShape(shape UtxoAddressShape) error {
	if !shape.IsDerived {
		return validateImportedUtxoShape(shape)
	}

	if !shape.DerivedAddressID.Valid {
		return fmt.Errorf("%w: derived address missing path row",
			errAddressShapeCorruption)
	}

	if !shape.AccountID.Valid || !shape.AccountIsDerived.Valid {
		return fmt.Errorf("%w: derived address missing account metadata",
			errAddressShapeCorruption)
	}

	// Ownership joins retain the account's path independently of its origin.
	return validateAccountShape(
		shape.AccountIsDerived.Bool, shape.AccountNumber,
	)
}

// BuildUtxoInfo converts the normalized base SQL result fields into the public
// UtxoInfo shape by value so callers decoding slices avoid per-row heap
// allocations. The cache reader supplies the committed tip and evaluates the
// lease deadline when returning the output.
func BuildUtxoInfo(hash []byte, outputIndex uint32, amount int64,
	pkScript []byte, received time.Time, isCoinbase bool,
	blockHeight *uint32) (UtxoInfo, error) {

	outPoint, err := buildOutPoint(hash, outputIndex)
	if err != nil {
		return UtxoInfo{}, err
	}

	height := UnminedHeight
	if blockHeight != nil {
		height = *blockHeight
	}

	return UtxoInfo{
		OutPoint:     outPoint,
		Amount:       btcutil.Amount(amount),
		PkScript:     pkScript,
		Received:     received.UTC(),
		FromCoinBase: isCoinbase,
		Height:       height,
	}, nil
}

// WatchOutputFromRow converts a ListOutputsToWatch result row into the public
// UtxoInfo shape. Only OutPoint and PkScript are populated, mirroring the
// legacy wtxmgr OutputsToWatch contract where those are the only fields a
// rescan reads; the remaining fields keep their zero values so SQL backends
// stay byte-for-byte identical to the kvdb watch-output view.
//
// The watch script is read from the funding transaction's own output
// (TxOut[outputIndex].PkScript) rather than from the credited address row.
// A bare-multisig output the wallet partly owns is recorded against a member
// address whose own script differs from the multisig output script, so the
// address script would watch the wrong thing; the on-chain output script is
// what a rescan must match, matching the kvdb credit walk.
func WatchOutputFromRow(hash []byte, outputIndex int64,
	rawTx []byte) (*UtxoInfo, error) {

	index, err := Int64ToUint32(outputIndex)
	if err != nil {
		return nil, fmt.Errorf("watch output index: %w", err)
	}

	outPoint, err := buildOutPoint(hash, index)
	if err != nil {
		return nil, err
	}

	tx, err := deserializeMsgTx(rawTx)
	if err != nil {
		return nil, fmt.Errorf("watch output %v: %w", outPoint, err)
	}

	// Compare in uint64 so the bounds check stays correct for output
	// indexes above math.MaxInt32: an int(index) conversion can overflow to
	// a negative value on 32-bit platforms and wrongly pass the check. len
	// is never negative, so widening it to uint64 is lossless.
	if uint64(index) >= uint64(len(tx.TxOut)) {
		return nil, fmt.Errorf("%w: watch output index %d out of range "+
			"for tx %s with %d outputs", ErrInvalidParam, index,
			outPoint.Hash, len(tx.TxOut))
	}

	return &UtxoInfo{
		OutPoint: outPoint,
		PkScript: tx.TxOut[index].PkScript,
	}, nil
}

// WatchedOutputFromRow converts one LoadWatchSet output row into a
// WatchedOutput. Wallet credit rows carry rawTx so the on-chain output script
// is read from the funding transaction; foreign input rows carry nil rawTx and
// leave PkScript nil.
func WatchedOutputFromRow(hash []byte, outputIndex int64,
	rawTx []byte) (WatchedOutput, error) {

	if len(rawTx) > 0 {
		output, err := WatchOutputFromRow(hash, outputIndex, rawTx)
		if err != nil {
			return WatchedOutput{}, err
		}

		return WatchedOutput{
			OutPoint: output.OutPoint,
			PkScript: output.PkScript,
		}, nil
	}

	index, err := Int64ToUint32(outputIndex)
	if err != nil {
		return WatchedOutput{}, fmt.Errorf("watch output index: %w", err)
	}

	outPoint, err := buildOutPoint(hash, index)
	if err != nil {
		return WatchedOutput{}, err
	}

	return WatchedOutput{OutPoint: outPoint}, nil
}

// DecodeWatchRow converts one ListOutputsToWatch row into the public UtxoInfo
// shape. A negative inputIndex marks a wallet credit, read by
// WatchOutputFromRow. Otherwise the row describes an input of an unmined
// transaction identified by spenderID, and spenders caches each decoded
// spending transaction so a spender with several foreign inputs is decoded
// once per read.
func DecodeWatchRow(spenders map[int64]*wire.MsgTx, hash []byte,
	outputIndex int64, rawTx []byte, inputIndex int64,
	spenderID int64) (*UtxoInfo, error) {

	if inputIndex < 0 {
		return WatchOutputFromRow(hash, outputIndex, rawTx)
	}

	index, err := Int64ToUint32(inputIndex)
	if err != nil {
		return nil, fmt.Errorf("watch input index: %w", err)
	}

	tx, ok := spenders[spenderID]
	if !ok {
		tx, err = deserializeMsgTx(rawTx)
		if err != nil {
			return nil, fmt.Errorf("watch input %d: %w", index, err)
		}

		spenders[spenderID] = tx
	}

	if uint64(index) >= uint64(len(tx.TxIn)) {
		return nil, fmt.Errorf("%w: watch input index %d out of range "+
			"for tx %s with %d inputs", ErrInvalidParam, index,
			tx.TxHash(), len(tx.TxIn))
	}

	info := WatchInput(tx.TxIn[index])

	return &info, nil
}

// WatchInput returns the recovery watch entry for the output that txIn spends.
// The parent of a foreign input is not stored, so the output script is derived
// from the input's signature script or witness. The derivation covers
// compressed-key P2PKH, P2SH, P2WPKH and P2WSH spends. A spend that
// txscript.ComputePkScript rejects leaves PkScript nil, while an
// uncompressed-key P2PKH spend and a P2TR spend yield a script that does not
// match their output. A recovery scan still matches the outpoint in every
// block it reads, but compact filter matching needs the correct script to
// fetch the block.
func WatchInput(txIn *wire.TxIn) UtxoInfo {
	info := UtxoInfo{OutPoint: txIn.PreviousOutPoint}

	pkScript, err := txscript.ComputePkScript(
		txIn.SignatureScript, txIn.Witness,
	)
	if err == nil {
		info.PkScript = pkScript.Script()
	}

	return info
}

// BuildLeasedOutput converts SQL lease-row fields into the public LeasedOutput
// type. A zero expiration marks a lease without expiry.
func BuildLeasedOutput(hash []byte, outputIndex uint32, lockID []byte,
	expiration time.Time) (*LeasedOutput, error) {

	outPoint, err := buildOutPoint(hash, outputIndex)
	if err != nil {
		return nil, err
	}

	if len(lockID) != len(LockID{}) {
		return nil, fmt.Errorf("lock id: %w", errInvalidLockID)
	}

	var id LockID
	copy(id[:], lockID)

	return newLeasedOutput(outPoint, id, expiration), nil
}

// newLeasedOutput builds the public lease view. A zero expiration marks a
// lease without expiry.
func newLeasedOutput(outPoint wire.OutPoint, id LockID,
	expiration time.Time) *LeasedOutput {

	return &LeasedOutput{
		OutPoint:   outPoint,
		LockID:     id,
		Expiration: expiration.UTC(),
		NoExpiry:   expiration.IsZero(),
	}
}

// LeaseOutputOps is the backend adapter the shared LeaseOutput workflow uses.
//
// The shared lease algorithm is intentionally ordered:
//   - validate the public lease request up front
//   - attempt the atomic lease write or renewal next
//   - if the write reports no row, distinguish a missing UTXO from an active
//     conflicting lease
//   - return the public leased-output view only after the write succeeds
//
// The adapter methods map directly to those stages so the shared helper keeps
// the policy and sequencing while each backend keeps only query details.
type LeaseOutputOps interface {
	// Acquire attempts to write or renew the lease and returns the stored
	// expiration timestamp when the write succeeds. A zero expiresAt requests
	// a lease without expiry, and a zero result reports one.
	Acquire(ctx context.Context, params LeaseOutputParams, nowUTC time.Time,
		expiresAt time.Time) (time.Time, error)

	// HasUtxo reports whether the requested outpoint still exists as a current
	// wallet-owned UTXO.
	HasUtxo(ctx context.Context, params LeaseOutputParams) (bool, error)
}

// LeaseOutputWithOps runs the backend-independent LeaseOutput workflow once the
// caller has opened a backend-specific SQL transaction.
//
// The helper owns the lease sequencing so every backend answers the same two
// questions in the same order: did the lease write succeed, and if not, was the
// target output missing or merely already leased by a different lock?
func LeaseOutputWithOps(ctx context.Context, params LeaseOutputParams,
	ops LeaseOutputOps) (*LeasedOutput, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	nowUTC := time.Now().UTC()

	return leaseOutputAt(ctx, params, ops, nowUTC)
}

// LeaseOutputsWithOps runs the backend-independent LeaseOutputs workflow once
// the caller has opened a backend-specific SQL transaction.
//
// Every outpoint goes through the same per-output sequencing as
// LeaseOutputWithOps, anchored to one shared timestamp so the whole set gets
// the same expiration. The helper stops at the first failure and returns it;
// the caller's transaction must then roll back, which is what keeps a failed
// call from leaving any partial set behind.
//
// Rows are acquired in canonical outpoint order, not request order, so two
// concurrent transactions over overlapping sets always lock their shared rows
// in the same sequence and cannot deadlock on each other. The returned leases
// still follow the request order.
func LeaseOutputsWithOps(ctx context.Context, params LeaseOutputsParams,
	ops LeaseOutputOps) ([]LeasedOutput, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	nowUTC := time.Now().UTC()

	order := make([]int, len(params.OutPoints))
	for i := range order {
		order[i] = i
	}

	slices.SortFunc(order, func(a, b int) int {
		return compareOutPoints(params.OutPoints[a], params.OutPoints[b])
	})

	leases := make([]LeasedOutput, len(params.OutPoints))
	for _, i := range order {
		lease, err := leaseOutputAt(ctx, LeaseOutputParams{
			WalletID: params.WalletID,
			ID:       params.ID,
			OutPoint: params.OutPoints[i],
			Duration: params.Duration,
			NoExpiry: params.NoExpiry,
		}, ops, nowUTC)
		if err != nil {
			return nil, err
		}

		leases[i] = *lease
	}

	return leases, nil
}

// compareOutPoints orders outpoints by transaction hash bytes and then by
// output index, giving every set-lease transaction one shared lock order.
func compareOutPoints(a, b wire.OutPoint) int {
	cmp := bytes.Compare(a.Hash[:], b.Hash[:])
	if cmp != 0 {
		return cmp
	}

	switch {
	case a.Index < b.Index:
		return -1

	case a.Index > b.Index:
		return 1
	}

	return 0
}

// leaseOutputAt acquires or renews one lease relative to the supplied
// timestamp. Sharing it between the single and set workflows keeps their
// write-then-classify ordering identical.
func leaseOutputAt(ctx context.Context, params LeaseOutputParams,
	ops LeaseOutputOps, nowUTC time.Time) (*LeasedOutput, error) {

	var expiresAt time.Time
	if !params.NoExpiry {
		expiresAt = nowUTC.Add(params.Duration)
	}

	// Report the stored expiration, since a renewal keeps a lease without
	// expiry.
	expiration, err := ops.Acquire(ctx, params, nowUTC, expiresAt)
	if err == nil {
		return newLeasedOutput(
			params.OutPoint, LockID(params.ID), expiration,
		), nil
	}

	if !errors.Is(err, ErrLeaseOutputNoRow) {
		return nil, fmt.Errorf("acquire utxo lease: %w", err)
	}

	// A no-row Acquire means the write path found no leasable row.
	// Distinguish a missing UTXO from an already-active lease before
	// returning a public error.
	exists, err := ops.HasUtxo(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("lookup utxo before lease conflict: %w", err)
	}

	if !exists {
		return nil, fmt.Errorf("utxo %s: %w", params.OutPoint,
			ErrUtxoNotFound)
	}

	return nil, fmt.Errorf("utxo %s: %w", params.OutPoint,
		ErrOutputAlreadyLeased)
}

// ReleaseOutputOps is the backend adapter the shared ReleaseOutput workflow
// uses.
//
// The shared Release algorithm is intentionally ordered:
//   - resolve the wallet-owned outpoint to a stable UTXO row first
//   - attempt the lease delete by lock ID second
//   - if no row is deleted, check the active lease state for that UTXO
//   - treat a missing active lease as a no-op
//   - map a different active lock to ErrOutputUnlockNotAllowed
//
// The adapter methods map directly to those stages so the shared helper keeps
// the Release policy and sequencing while each backend keeps only query
// details.
type ReleaseOutputOps interface {
	// LookupUtxoID resolves the current wallet-owned outpoint to its stable
	// UTXO row ID.
	LookupUtxoID(ctx context.Context, params ReleaseOutputParams) (int64, error)

	// Release attempts to delete the lease row for the provided UTXO ID and
	// lock ID, returning the number of deleted rows.
	Release(ctx context.Context, walletID uint32, utxoID int64,
		lockID [32]byte) (int64, error)

	// ActiveLockID returns the currently active lock ID for the provided UTXO
	// ID.
	ActiveLockID(ctx context.Context, walletID uint32, utxoID int64,
		nowUTC time.Time) ([]byte, error)
}

// ReleaseOutputWithOps runs the backend-independent ReleaseOutput workflow once
// the caller has opened a backend-specific SQL transaction.
//
// The helper resolves the stable UTXO row first, attempts the lock-specific
// delete second, and only falls back to the active-lock lookup when no row was
// deleted. That keeps a released-or-expired lease as a no-op while still
// surfacing conflicting active locks consistently across backends.
func ReleaseOutputWithOps(ctx context.Context, params ReleaseOutputParams,
	ops ReleaseOutputOps) error {

	nowUTC := time.Now().UTC()

	utxoID, err := ops.LookupUtxoID(ctx, params)
	if err != nil {
		if errors.Is(err, ErrReleaseOutputUtxoNotFound) {
			return fmt.Errorf("utxo %s: %w", params.OutPoint,
				ErrUtxoNotFound)
		}

		return fmt.Errorf("lookup utxo for release: %w", err)
	}

	rows, err := ops.Release(ctx, params.WalletID, utxoID, params.ID)
	if err != nil {
		return fmt.Errorf("release utxo lease: %w", err)
	}

	if rows != 0 {
		return nil
	}

	// No row was deleted, so either the lease already expired or was released,
	// or a different active lock still owns this UTXO.
	activeLockID, err := ops.ActiveLockID(
		ctx, params.WalletID, utxoID, nowUTC,
	)
	if err != nil {
		if errors.Is(err, ErrReleaseOutputNoActiveLease) {
			return nil
		}

		return fmt.Errorf("lookup active utxo lease: %w", err)
	}

	if !bytes.Equal(activeLockID, params.ID[:]) {
		return fmt.Errorf("utxo %s: %w", params.OutPoint,
			ErrOutputUnlockNotAllowed)
	}

	return nil
}
