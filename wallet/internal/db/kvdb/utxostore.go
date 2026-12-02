// Package kvdb provides a walletdb (kvdb) backed implementation of the
// wallet/internal/db UTXO store interface.
package kvdb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// A compile-time assertion to ensure Store implements the UTXO store.
var _ db.UTXOStore = (*Store)(nil)

// noExpiryLeaseDepth is the wtxmgr release depth that stores a lease without
// expiry. Such a lock ignores its wall-clock expiration and ends with the first
// confirmed spend of its output, matching lnd's no-expiry mapping.
const noExpiryLeaseDepth = 1

var (
	// errNotImplemented is returned for unimplemented kvdb store methods.
	errNotImplemented = errors.New("not implemented")

	// errMissingTxmgrNamespace is returned when the legacy transaction manager
	// bucket is not available in the kvdb wallet database.
	errMissingTxmgrNamespace = errors.New("missing wtxmgr namespace")

	// errUnownedScript is returned when a legacy credit's pkScript cannot
	// be resolved to a wallet-owned account. The iteration skips the row
	// rather than propagating; wallet-owned outputs should always resolve.
	errUnownedScript = errors.New("pkScript not owned by any account")

	// wtxmgrNamespaceKey is the walletdb top-level bucket key used by the
	// transaction manager.
	//
	// NOTE: This must match the namespace used by the wallet package.
	wtxmgrNamespaceKey = []byte("wtxmgr")
)

// notImplemented returns a consistent error for kvdb methods that still need a
// legacy-backed implementation.
func notImplemented(_ context.Context, method string) error {
	return fmt.Errorf("kvdb.Store.%s: %w", method, errNotImplemented)
}

// GetUtxo retrieves one current wallet-owned UTXO through the legacy wtxmgr
// query path.
func (s *Store) GetUtxo(_ context.Context,
	query db.GetUtxoQuery) (*db.UtxoInfo, error) {

	var utxo *db.UtxoInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		got, err := s.getUtxoInView(tx, query.OutPoint)
		if err != nil {
			return err
		}

		utxo = got

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.GetUtxo: %w", err)
	}

	return utxo, nil
}

// getUtxoInView resolves one current wallet-owned UTXO inside an open
// walletdb read transaction. It gates the outpoint through the current
// UTXO set first, then emits the enriched wallet-owned row.
func (s *Store) getUtxoInView(tx walletdb.ReadTx,
	outPoint wire.OutPoint) (*db.UtxoInfo, error) {

	txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
	if txmgrNs == nil {
		return nil, errMissingTxmgrNamespace
	}

	credit, leaseSet, err := s.loadCurrentCredit(txmgrNs, outPoint)
	if err != nil {
		return nil, err
	}

	info, err := s.enrichOwnedCredit(tx, credit, leaseSet)
	if err != nil {
		return nil, err
	}

	// Derive the bit in this same snapshot so a concurrent confirmation cannot
	// mix current credit ownership with an older branch graph.
	conflicted, err := s.unminedConflictSet(txmgrNs, []wtxmgr.Credit{*credit})
	if err != nil {
		return nil, err
	}

	_, info.HasConflictingTx = conflicted[outPoint.Hash]

	return info, nil
}

// loadCurrentCredit fetches one credit by outpoint and gates it through the
// current UTXO set, returning db.ErrUtxoNotFound for unknown or non-current
// (spent-by-unmined) outputs. The active lease set is returned alongside so
// the caller can mark IsLocked without re-reading the lease bucket.
func (s *Store) loadCurrentCredit(txmgrNs walletdb.ReadBucket,
	outPoint wire.OutPoint) (*wtxmgr.Credit, map[wire.OutPoint]struct{},
	error) {

	credit, err := s.txStore.GetUtxo(txmgrNs, outPoint)
	if err != nil {
		if errors.Is(err, wtxmgr.ErrUtxoNotFound) {
			return nil, nil, db.ErrUtxoNotFound
		}

		return nil, nil, fmt.Errorf("get utxo: %w", err)
	}

	current, err := s.currentUTXOSet(txmgrNs)
	if err != nil {
		return nil, nil, err
	}

	if _, ok := current[outPoint]; !ok {
		return nil, nil, db.ErrUtxoNotFound
	}

	leaseSet, err := s.activeLeaseSet(txmgrNs, current)
	if err != nil {
		return nil, nil, err
	}

	return credit, leaseSet, nil
}

// enrichOwnedCredit resolves the owning account for one current credit and
// produces its enriched db.UtxoInfo. A credit whose script does not join to a
// wallet address is reported as not found, matching the SQL backends which
// inner-join UTXO rows against owned addresses rather than surfacing an
// unenriched row.
func (s *Store) enrichOwnedCredit(tx walletdb.ReadTx,
	credit *wtxmgr.Credit,
	leaseSet map[wire.OutPoint]struct{}) (*db.UtxoInfo, error) {

	addrmgrNs := tx.ReadBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return nil, errMissingAddrmgrNamespace
	}

	chainParams := s.addrStore.ChainParams()

	binding, err := s.resolveAccountForCredit(
		addrmgrNs, credit, chainParams,
	)
	if err != nil {
		if errors.Is(err, errUnownedScript) {
			return nil, db.ErrUtxoNotFound
		}

		return nil, err
	}

	return s.enrichCredit(addrmgrNs, credit, binding, leaseSet)
}

// ListUTXOs lists current wallet-owned UTXOs through the legacy wtxmgr query
// path.
func (s *Store) ListUTXOs(_ context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, error) {

	if s.addrStore == nil {
		return nil, fmt.Errorf("kvdb.Store.ListUTXOs: %w",
			errMissingAddrStore)
	}

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	var utxos []db.UtxoInfo

	err = s.db.View(func(tx walletdb.ReadTx) error {
		return s.listUTXOsInView(tx, query, &utxos)
	}, func() {
		// Discard credits already visited in the previous snapshot.
		utxos = utxos[:0]
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.ListUTXOs: %w", err)
	}

	if len(utxos) == 0 {
		return []db.UtxoInfo{}, nil
	}

	return utxos, nil
}

// ListOutputsToWatch lists outputs that recovery scans should monitor through
// the legacy wtxmgr query path.
func (s *Store) ListOutputsToWatch(_ context.Context,
	_ uint32) ([]db.UtxoInfo, error) {

	var utxos []db.UtxoInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
		if txmgrNs == nil {
			return errMissingTxmgrNamespace
		}

		credits, err := s.txStore.OutputsToWatch(txmgrNs)
		if err != nil {
			return fmt.Errorf("outputs to watch: %w", err)
		}

		utxos = make([]db.UtxoInfo, len(credits))
		for i := range credits {
			utxos[i] = *utxoInfoBase(&credits[i])
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.ListOutputsToWatch: %w", err)
	}

	if len(utxos) == 0 {
		return []db.UtxoInfo{}, nil
	}

	return utxos, nil
}

// LeaseOutput locks one known wallet UTXO through the legacy wtxmgr lease
// path. A lease without expiry is stored with release depth one.
func (s *Store) LeaseOutput(_ context.Context,
	params db.LeaseOutputParams) (*db.LeasedOutput, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	var lease db.LeasedOutput

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return errMissingTxmgrNamespace
		}

		current, err := s.currentUTXOSet(ns)
		if err != nil {
			return err
		}

		if _, ok := current[params.OutPoint]; !ok {
			return db.ErrUtxoNotFound
		}

		lock, err := s.lockOutput(
			ns, params.ID, params.OutPoint, params.Duration,
			params.NoExpiry,
		)
		if err != nil {
			return err
		}

		lease = kvdbLeasedOutput(lock)

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.LeaseOutput: %w", err)
	}

	return &lease, nil
}

// LeaseOutputs locks a complete set of known wallet UTXOs under one lock ID
// through the legacy wtxmgr lease path. Leases without expiry are stored with
// release depth one.
//
// All locks are written in one walletdb update. Returning an error from the
// update rolls it back, so a conflict or missing output on any outpoint leaves
// no lease from this call behind.
func (s *Store) LeaseOutputs(_ context.Context,
	params db.LeaseOutputsParams) ([]db.LeasedOutput, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	var leases []db.LeasedOutput

	err = walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return errMissingTxmgrNamespace
		}

		current, err := s.currentUTXOSet(ns)
		if err != nil {
			return err
		}

		leases = make([]db.LeasedOutput, 0, len(params.OutPoints))
		for _, outPoint := range params.OutPoints {
			if _, ok := current[outPoint]; !ok {
				return fmt.Errorf("utxo %s: %w", outPoint,
					db.ErrUtxoNotFound)
			}

			lock, err := s.lockOutput(
				ns, params.ID, outPoint, params.Duration,
				params.NoExpiry,
			)
			if err != nil {
				return err
			}

			leases = append(leases, kvdbLeasedOutput(lock))
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.LeaseOutputs: %w", err)
	}

	return leases, nil
}

// lockOutput writes one wtxmgr lock, returns it as stored, and translates
// legacy lock errors onto the shared Store sentinels. Without noExpiry, wtxmgr
// keeps the release depth of an owner's existing lock, so a renewal keeps a
// lease without expiry.
func (s *Store) lockOutput(ns walletdb.ReadWriteBucket, id [32]byte,
	outPoint wire.OutPoint, duration time.Duration,
	noExpiry bool) (*wtxmgr.LockedOutput, error) {

	var opts []wtxmgr.LockOutputOption
	if noExpiry {
		opts = append(opts, wtxmgr.WithReleaseAfterSpend(
			noExpiryLeaseDepth,
		))
	}

	lock, err := s.txStore.LockOutput(
		ns, wtxmgr.LockID(id), outPoint, duration, opts...,
	)
	if err == nil {
		return lock, nil
	}

	switch {
	case errors.Is(err, wtxmgr.ErrUtxoNotFound),
		errors.Is(err, wtxmgr.ErrUnknownOutput):
		return nil, fmt.Errorf("utxo %s: %w", outPoint,
			db.ErrUtxoNotFound)

	case errors.Is(err, wtxmgr.ErrOutputAlreadyLocked):
		return nil, fmt.Errorf("utxo %s: %w", outPoint,
			db.ErrOutputAlreadyLeased)
	}

	return nil, fmt.Errorf("lock output: %w", err)
}

// kvdbLeasedOutput converts a legacy lock into the shared lease view. A lock
// with a release depth ignores its wall-clock expiration, so it is reported as
// a lease without expiry.
func kvdbLeasedOutput(lock *wtxmgr.LockedOutput) db.LeasedOutput {
	if lock.ReleaseAfterSpendConfs > 0 {
		return db.LeasedOutput{
			OutPoint: lock.Outpoint,
			LockID:   db.LockID(lock.LockID),
			NoExpiry: true,
		}
	}

	return db.LeasedOutput{
		OutPoint:   lock.Outpoint,
		LockID:     db.LockID(lock.LockID),
		Expiration: lock.Expiration.UTC(),
	}
}

// ReleaseOutput releases a previously leased output, aligning the kvdb
// backend with the shared db.UTXOStore release contract (see
// db.ReleaseOutputWithOps).
//
// The outpoint is first gated through the current wallet UTXO set: a missing
// or non-current (spent-by-unmined) outpoint maps to db.ErrUtxoNotFound, the
// same sentinel the SQL backends return. The legacy unlock is then translated
// onto the shared sentinels: a wrong active lock ID becomes
// db.ErrOutputUnlockNotAllowed, while an already-unlocked or expired lease is
// a no-op. The translation mirrors the wtxmgr.Err* -> db.Err* mapping already
// used by GetUtxo and LeaseOutput in this file.
//
// Database Actions:
//   - Performs exactly one write transaction (walletdb.Update).
//   - Writes to the `wtxmgr` namespace.
//
// NOTE: The legacy kvdb backend only supports a single wallet instance, so the
// WalletID field is ignored.
func (s *Store) ReleaseOutput(_ context.Context,
	params db.ReleaseOutputParams) error {

	lockID := wtxmgr.LockID(params.ID)
	op := params.OutPoint

	err := walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return fmt.Errorf(
				"wtxmgr namespace: %w", walletdb.ErrBucketNotFound,
			)
		}

		// Gate the outpoint through the current UTXO set first so a
		// missing or non-current output reports db.ErrUtxoNotFound,
		// matching the SQL backends which resolve the wallet-owned row
		// before attempting the release.
		current, err := s.currentUTXOSet(ns)
		if err != nil {
			return err
		}

		if _, ok := current[op]; !ok {
			return db.ErrUtxoNotFound
		}

		err = s.txStore.UnlockOutput(ns, lockID, op)
		if err != nil {
			switch {
			// wtxmgr only knows the output through the lock bucket,
			// so an unknown output here means it left the current
			// set between the gate above and the unlock; report it
			// as not found for parity with the SQL backends.
			case errors.Is(err, wtxmgr.ErrUnknownOutput),
				errors.Is(err, wtxmgr.ErrUtxoNotFound):
				return db.ErrUtxoNotFound

			case errors.Is(err, wtxmgr.ErrOutputUnlockNotAllowed):
				return db.ErrOutputUnlockNotAllowed
			}

			return fmt.Errorf("unlock output: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("kvdb.Store.ReleaseOutput: %w", err)
	}

	return nil
}

// ListLeasedOutputs lists the currently active legacy output leases.
func (s *Store) ListLeasedOutputs(_ context.Context,
	_ uint32) ([]db.LeasedOutput, error) {

	var leases []db.LeasedOutput

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return errMissingTxmgrNamespace
		}

		locked, err := s.txStore.ListLockedOutputs(ns)
		if err != nil {
			return fmt.Errorf("list locked outputs: %w", err)
		}

		current, err := s.currentUTXOSet(ns)
		if err != nil {
			return err
		}

		leases = make([]db.LeasedOutput, 0, len(locked))
		for _, lease := range locked {
			if _, ok := current[lease.Outpoint]; !ok {
				continue
			}

			leases = append(leases, kvdbLeasedOutput(lease))
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.ListLeasedOutputs: %w", err)
	}

	if len(leases) == 0 {
		return []db.LeasedOutput{}, nil
	}

	return leases, nil
}

// DeleteExpiredLeases removes expired leases through the legacy wtxmgr path.
func (s *Store) DeleteExpiredLeases(_ context.Context, _ uint32) error {
	err := walletdb.Update(s.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return errMissingTxmgrNamespace
		}

		return s.txStore.DeleteExpiredLockedOutputs(ns)
	})
	if err != nil {
		return fmt.Errorf("kvdb.Store.DeleteExpiredLeases: %w", err)
	}

	return nil
}

// Balance sums the wallet's unspent outputs that satisfy the supplied
// filters. The walk iterates every UTXO owned by the address manager
// and applies Scope, Account, MinConfs, MaxConfs, and CoinbaseMaturity
// in turn. Outputs whose script does not extract to a recognized
// address, or that waddrmgr cannot map to an account, are skipped.
func (s *Store) Balance(_ context.Context,
	params db.BalanceParams) (db.BalanceResult, error) {

	err := params.Validate()
	if err != nil {
		return db.BalanceResult{}, err
	}

	var scopeFilter *waddrmgr.KeyScope
	if params.Scope != nil {
		scopeFilter = &waddrmgr.KeyScope{
			Purpose: params.Scope.Purpose,
			Coin:    params.Scope.Coin,
		}
	}

	var result db.BalanceResult

	err = walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		addrmgrNs := tx.ReadBucket(waddrmgr.NamespaceKey)
		if addrmgrNs == nil {
			return nil
		}

		txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)

		total, locked, err := s.walkBalanceUTXOs(
			addrmgrNs, txmgrNs, params, scopeFilter,
		)
		if err != nil {
			return err
		}

		result.Total = total
		result.Locked = locked

		return nil
	})
	if err != nil {
		return db.BalanceResult{}, fmt.Errorf("balance: %w", err)
	}

	return result, nil
}

// walkBalanceUTXOs iterates the wallet's unspent outputs and sums total and
// locked amounts for those that satisfy the BalanceParams filters. The caller
// holds the wallet db read transaction.
func (s *Store) walkBalanceUTXOs(addrmgrNs, txmgrNs walletdb.ReadBucket,
	params db.BalanceParams,
	scopeFilter *waddrmgr.KeyScope) (btcutil.Amount, btcutil.Amount, error) {

	if s.txStore == nil || txmgrNs == nil {
		return 0, 0, nil
	}

	nameAcct, nameFound, err := s.resolveBalanceNameFilter(
		addrmgrNs, params, scopeFilter,
	)
	if err != nil {
		return 0, 0, err
	}

	if !nameFound {
		return 0, 0, nil
	}

	syncBlock := s.addrStore.SyncedTo()
	chainParams := s.addrStore.ChainParams()

	unspent, err := s.txStore.UnspentOutputsIncludingLocked(txmgrNs)
	if err != nil {
		return 0, 0, fmt.Errorf("unspent outputs: %w", err)
	}

	// Only compatible funds can contribute to a safe total or locked subset.
	conflicted, err := s.unminedConflictSet(txmgrNs, unspent)
	if err != nil {
		return 0, 0, err
	}

	var total, locked btcutil.Amount
	for i := range unspent {
		output := &unspent[i]

		accepted, err := s.balanceOutputAccepted(
			addrmgrNs, output, scopeFilter, params, nameAcct,
			syncBlock.Height, chainParams, conflicted,
		)
		if err != nil {
			return 0, 0, err
		}

		if accepted {
			total, locked = addBalanceOutput(total, locked, output)
		}
	}

	return total, locked, nil
}

// balanceOutputAccepted reports whether one unspent output counts toward the
// balance under the BalanceParams filters. It excludes contingent change
// using the caller's conflict snapshot, resolves the owning account,
// applies the Scope/account filters (via balanceFilterAllows) and the
// confirmation filters (via confsAllowed), and returns false for outputs that
// are unowned or filtered out so the caller skips them without error.
func (s *Store) balanceOutputAccepted(addrmgrNs walletdb.ReadBucket,
	output *wtxmgr.Credit, scopeFilter *waddrmgr.KeyScope,
	params db.BalanceParams, nameAcct *uint32, syncHeight int32,
	chainParams *chaincfg.Params,
	conflicted map[chainhash.Hash]struct{}) (bool, error) {

	// Competing branches cannot contribute independent safe funds. Use the
	// same read-transaction snapshot as discovery before inspecting ownership.
	if _, excluded := conflicted[output.Hash]; excluded {
		return false, nil
	}

	owner, account, ok := s.classifyBalanceUTXO(
		addrmgrNs, output, chainParams,
	)
	if !ok {
		return false, nil
	}

	allowed, err := balanceFilterAllows(
		addrmgrNs, scopeFilter, owner, params, nameAcct, account,
	)
	if err != nil {
		return false, err
	}

	if !allowed {
		return false, nil
	}

	return confsAllowed(output, syncHeight, params), nil
}

// addBalanceOutput adds an accepted output to the total balance and, when the
// output is locked, the locked subset.
func addBalanceOutput(total, locked btcutil.Amount,
	output *wtxmgr.Credit) (btcutil.Amount, btcutil.Amount) {

	total += output.Amount
	if output.Locked {
		locked += output.Amount
	}

	return total, locked
}

// resolveBalanceNameFilter resolves BalanceParams.Name into the real waddrmgr
// account number used for the UTXO walk. It returns (nil, true, nil) when no
// Name filter is set, the resolved account number when one is, and
// (nil, false, nil) when the name does not exist so the caller returns a zero
// balance without an error.
//
// The resolved number is returned separately rather than folded into
// params.Account: a Name filter is the public handle that selects an account
// by name regardless of origin (including imported accounts), whereas a
// numeric params.Account filter must never match imported accounts. Keeping
// the two distinct lets balanceFilterAllows apply the imported exclusion only
// to the numeric path.
func (s *Store) resolveBalanceNameFilter(addrmgrNs walletdb.ReadBucket,
	params db.BalanceParams,
	scopeFilter *waddrmgr.KeyScope) (*uint32, bool, error) {

	if params.Name == nil {
		return nil, true, nil
	}

	scopedMgr, err := s.addrStore.FetchScopedKeyManager(*scopeFilter)
	if err != nil {
		return nil, false, fmt.Errorf("fetch scoped manager: %w", err)
	}

	acctNum, err := scopedMgr.LookupAccount(addrmgrNs, *params.Name)
	if err != nil {
		if waddrmgr.IsError(err, waddrmgr.ErrAccountNotFound) {
			return nil, false, nil
		}

		return nil, false, fmt.Errorf("lookup account: %w", err)
	}

	return &acctNum, true, nil
}

// classifyBalanceUTXO maps an unspent output to its owning address and
// wallet account. It returns ok=false when the script does not extract
// to a recognized address or waddrmgr cannot map it to an account; the
// caller should skip such outputs.
func (s *Store) classifyBalanceUTXO(addrmgrNs walletdb.ReadBucket,
	output *wtxmgr.Credit,
	chainParams *chaincfg.Params) (waddrmgr.AccountStore, uint32, bool) {

	binding, err := s.resolveAccountForCredit(
		addrmgrNs, output, chainParams,
	)
	if err != nil {
		return nil, 0, false
	}

	return binding.acctStore, binding.acctNum, true
}

// balanceFilterAllows reports whether an output's owning address and account
// survive the Scope and account filters from BalanceParams. nameAcct is the
// account number resolved from a Name filter, if any; it selects that account
// by exact number regardless of origin. A numeric params.Account filter, by
// contrast, requires a known path number (see numericAccountMatches).
// Account and Name are mutually exclusive, so at most one of the two account
// filters applies.
func balanceFilterAllows(addrmgrNs walletdb.ReadBucket,
	scopeFilter *waddrmgr.KeyScope, owner waddrmgr.AccountStore,
	params db.BalanceParams, nameAcct *uint32, account uint32) (bool, error) {

	if scopeFilter != nil && *scopeFilter != owner.Scope() {
		return false, nil
	}

	// A Name filter resolves to a concrete account number and matches it
	// exactly; imported accounts are reachable this way by design.
	if nameAcct != nil {
		return account == *nameAcct, nil
	}

	if params.Account == nil {
		return true, nil
	}

	return numericAccountMatches(
		addrmgrNs, owner, account, *params.Account,
	)
}

// confsAllowed reports whether an unspent output's confirmation depth
// passes the BalanceParams filters (MinConfs, MaxConfs, and the
// CoinbaseMaturity gate that applies to coinbase outputs).
func confsAllowed(output *wtxmgr.Credit, syncHeight int32,
	params db.BalanceParams) bool {

	confs := calcConfs(output.Height, syncHeight)

	if params.MinConfs != nil && confs < *params.MinConfs {
		return false
	}

	if params.MaxConfs != nil && confs > *params.MaxConfs {
		return false
	}

	if output.FromCoinBase && params.CoinbaseMaturity != nil &&
		confs < *params.CoinbaseMaturity {

		return false
	}

	return true
}

// calcConfs returns the number of confirmations for an output at
// outputHeight given a chain tip of curHeight. Unconfirmed outputs
// (height == -1) return 0; future-dated outputs (height > tip) clamp
// to 0.
func calcConfs(outputHeight, curHeight int32) int32 {
	if outputHeight <= 0 || outputHeight > curHeight {
		return 0
	}

	return curHeight - outputHeight + 1
}

// collectConflictedTxIDs returns direct unmined alternatives and their
// descendants in candidate order. The caller supplies only live unmined rows;
// shared prevouts signal incompatible branches, not a preferred spender.
func collectConflictedTxIDs(candidates []db.UnminedTxRecord) []int64 {
	spenders := make(map[wire.OutPoint]db.UnminedTxRecord)
	roots := make(map[int64]chainhash.Hash)

	// Inputs need no owned parent: alternatives may share an external output
	// while both create wallet change. Keep both roots when a prevout repeats.
	for _, candidate := range candidates {
		for _, input := range candidate.Tx.TxIn {
			prevout := input.PreviousOutPoint

			other, ok := spenders[prevout]
			if ok && other.ID != candidate.ID {
				roots[other.ID] = other.Hash
				roots[candidate.ID] = candidate.Hash
			}

			spenders[prevout] = candidate
		}
	}

	// Reuse the existing descendant walk so conflict eligibility propagates
	// through the same dependency relation as confirmation invalidation.
	rootIDs := make([]int64, 0, len(roots))

	rootHashes := make([]chainhash.Hash, 0, len(roots))
	for id, hash := range roots {
		rootIDs = append(rootIDs, id)
		rootHashes = append(rootHashes, hash)
	}

	for _, id := range db.CollectDescendantTxIDs(
		rootHashes, rootIDs, candidates,
	) {
		roots[id] = chainhash.Hash{}
	}

	conflicted := make([]int64, 0, len(roots))
	for _, candidate := range candidates {
		if _, ok := roots[candidate.ID]; ok {
			conflicted = append(conflicted, candidate.ID)
		}
	}

	return conflicted
}

// unminedConflictSet derives incompatible branches within the current view.
// Confirmed credits are authoritative, so load the unmined graph only when the
// result contains change whose compatibility can affect metadata or safe sums.
func (s *Store) unminedConflictSet(ns walletdb.ReadBucket,
	credits []wtxmgr.Credit) (map[chainhash.Hash]struct{}, error) {

	hasUnmined := false
	for i := range credits {
		if credits[i].Height < 0 {
			hasUnmined = true
			break
		}
	}

	if !hasUnmined {
		return map[chainhash.Hash]struct{}{}, nil
	}

	txs, err := s.txStore.UnminedTxs(ns)
	if err != nil {
		return nil, fmt.Errorf("list unmined conflict graph: %w", err)
	}

	// Local IDs adapt the existing pure descendant walk; native persistence
	// continues to own transaction identities and its multiple-spender index.
	records := make([]db.UnminedTxRecord, len(txs))
	for i, tx := range txs {
		records[i] = db.UnminedTxRecord{
			ID: int64(i) + 1, Hash: tx.TxHash(), Tx: tx,
		}
	}

	conflicted := make(map[chainhash.Hash]struct{})
	for _, id := range collectConflictedTxIDs(records) {
		conflicted[records[id-1].Hash] = struct{}{}
	}

	return conflicted, nil
}

// currentUTXOSet returns the set of current UTXOs, including leased outputs
// but excluding outputs already spent by unmined wallet transactions.
func (s *Store) currentUTXOSet(
	txmgrNs walletdb.ReadBucket) (map[wire.OutPoint]struct{}, error) {

	credits, err := s.txStore.UnspentOutputsIncludingLocked(txmgrNs)
	if err != nil {
		return nil, fmt.Errorf("list current utxos: %w", err)
	}

	current := make(map[wire.OutPoint]struct{}, len(credits))
	for i := range credits {
		current[credits[i].OutPoint] = struct{}{}
	}

	return current, nil
}

// utxoInfoBase maps one legacy wtxmgr credit into the bare db UTXO
// shape, without resolving the wallet-derived enrichment fields. It is
// used by the enrichment path below as the starting point before
// account / address-type / lease metadata is layered on.
func utxoInfoBase(credit *wtxmgr.Credit) *db.UtxoInfo {
	height := db.UnminedHeight
	if credit.Height >= 0 {
		height = nonNegativeInt32ToUint32(credit.Height)
	}

	return &db.UtxoInfo{
		OutPoint:     credit.OutPoint,
		Amount:       credit.Amount,
		PkScript:     credit.PkScript,
		Received:     credit.Received.UTC(),
		FromCoinBase: credit.FromCoinBase,
		Height:       height,
	}
}

// activeLeaseSet returns the set of currently leased outpoints that
// intersect the current UTXO set so callers can mark IsLocked on each
// row without re-reading the lease bucket per UTXO.
func (s *Store) activeLeaseSet(txmgrNs walletdb.ReadBucket,
	current map[wire.OutPoint]struct{}) (
	map[wire.OutPoint]struct{}, error) {

	locked, err := s.txStore.ListLockedOutputs(txmgrNs)
	if err != nil {
		return nil, fmt.Errorf("list locked outputs: %w", err)
	}

	leaseSet := make(map[wire.OutPoint]struct{}, len(locked))
	for _, lease := range locked {
		if _, ok := current[lease.Outpoint]; !ok {
			continue
		}

		leaseSet[lease.Outpoint] = struct{}{}
	}

	return leaseSet, nil
}

// utxoAccountBinding captures the per-row account resolution shared
// between filter checks, enrichment population, and tx-history attribution
// so callers do not re-resolve the same script twice per row.
// spendableKnown is true when multiple persisted owners competed and
// resolveOwnedAddress already evaluated custody under the read lock; a lone
// owner leaves it false so enrichCredit evaluates that owner directly.
type utxoAccountBinding struct {
	acctStore              waddrmgr.AccountStore
	acctNum                uint32
	scope                  db.KeyScope
	managedAddr            waddrmgr.ManagedAddress
	spendableKnown         bool
	anyCompatibleSpendable bool
}

// resolveAccountForCredit maps one legacy credit's pkScript to its
// owning account store, number, and managed address.
func (s *Store) resolveAccountForCredit(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit, chainParams *chaincfg.Params) (
	*utxoAccountBinding, error) {

	return s.resolveAccountForScript(
		addrmgrNs, credit.PkScript, chainParams,
	)
}

// resolveAccountForScript maps a scriptPubKey to its exact-script-preferred
// owning account store, number, and managed address. Unowned scripts surface
// as errUnownedScript so callers can skip or leave them unattributed.
func (s *Store) resolveAccountForScript(addrmgrNs walletdb.ReadBucket,
	pkScript []byte, chainParams *chaincfg.Params) (
	*utxoAccountBinding, error) {

	addrs, err := addressesFromPkScript(pkScript, chainParams)
	if err != nil {
		if errors.Is(err, errNoAddressInPkScript) {
			return nil, errUnownedScript
		}

		return nil, fmt.Errorf("extract address: %w", err)
	}

	for _, addr := range addrs {
		owner, err := resolveOwnedAddress(
			addrmgrNs, s.addrStore, addr, false,
		)
		if err != nil {
			if errors.Is(err, db.ErrAddressNotFound) {
				continue
			}

			return nil, fmt.Errorf("lookup account: %w", err)
		}

		binding := &utxoAccountBinding{
			acctStore:              owner.acctStore,
			acctNum:                owner.acctNum,
			scope:                  db.KeyScope(owner.acctStore.Scope()),
			managedAddr:            owner.managed,
			spendableKnown:         owner.spendableKnown,
			anyCompatibleSpendable: owner.anyCompatibleSpendable,
		}

		return binding, nil
	}

	return nil, errUnownedScript
}

// enrichCredit produces an enriched db.UtxoInfo from one legacy credit
// plus its already-resolved account binding. The lease-set lookup is
// the only step that touches per-UTXO state outside the binding so the
// caller can compute the set once for the whole listing.
func (s *Store) enrichCredit(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit, binding *utxoAccountBinding,
	leaseSet map[wire.OutPoint]struct{}) (*db.UtxoInfo, error) {

	info := utxoInfoBase(credit)

	props, err := binding.acctStore.AccountProperties(
		addrmgrNs, binding.acctNum,
	)
	if err != nil {
		return nil, fmt.Errorf("account properties: %w", err)
	}

	// Reuse the exact-script managed address resolved by
	// resolveAccountForScript so address metadata stays consistent with
	// the selected owning account when hash aliases exist across scopes.
	managedAddr := binding.managedAddr

	storeType, err := addresstype.FromWallet(managedAddr.AddrType())
	if err != nil {
		return nil, fmt.Errorf("address type: %w", err)
	}

	info.AccountName = props.AccountName
	info.AddrType = storeType.Type
	info.HasScript = storeType.HasScript
	info.KeyScope = binding.scope

	// Reuse compatible-owner spendability when multi-owner resolution
	// already evaluated custody under the read lock; otherwise evaluate the
	// lone owner directly.
	spendable := binding.anyCompatibleSpendable
	if !binding.spendableKnown {
		spendable, err = ownerIsSpendable(
			addrmgrNs, s.addrStore.WatchOnly(), binding.acctStore,
			binding.acctNum, managedAddr,
		)
		if err != nil {
			return nil, err
		}
	}

	info.Spendable = &spendable

	if _, ok := leaseSet[credit.OutPoint]; ok {
		info.IsLocked = true
	}

	return info, nil
}

// ownerCustody reports whether an address owner is watch-only at the address
// level and whether it holds local signing custody under the wallet's
// spendability rules (neither address-level watch-only nor an account-level
// imported xpub).
func ownerCustody(ns walletdb.ReadBucket, walletWatchOnly bool,
	acctStore waddrmgr.AccountStore, acctNum uint32,
	managedAddr waddrmgr.ManagedAddress) (bool, bool, error) {

	addrWatchOnly, err := managedAddressIsWatchOnly(
		walletWatchOnly, managedAddr,
	)
	if err != nil {
		return false, false, err
	}

	// The raw-imported pseudo-account can hold imported private-key rows,
	// so let address-level key material decide spendability there. Ordinary
	// imported xpub accounts are account-level watch-only rows and must stay
	// non-spendable when adapted through the new db UTXO contract.
	//
	// Custody comes from the stored account type rather than
	// props.IsWatchOnly, which also reports a derived account as watch-only
	// while the manager is locked.
	accountImported, err := accountIsImported(ns, acctStore, acctNum)
	if err != nil {
		return false, false, err
	}

	accountWatchOnly := accountImported &&
		acctNum != waddrmgr.ImportedAddrAccount

	return addrWatchOnly, !addrWatchOnly && !accountWatchOnly, nil
}

// ownerIsSpendable reports whether an address owner has local signing custody
// under the wallet's spendability rules.
func ownerIsSpendable(ns walletdb.ReadBucket, walletWatchOnly bool,
	acctStore waddrmgr.AccountStore, acctNum uint32,
	managedAddr waddrmgr.ManagedAddress) (bool, error) {

	_, spendable, err := ownerCustody(
		ns, walletWatchOnly, acctStore, acctNum, managedAddr,
	)

	return spendable, err
}

// listUTXOsInView performs the legacy UTXO scan using one walletdb view
// and populates the enriched per-row metadata (AccountName, AddrType,
// HasScript, IsLocked).
func (s *Store) listUTXOsInView(tx walletdb.ReadTx,
	query db.ListUtxosQuery, utxos *[]db.UtxoInfo) error {

	txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
	if txmgrNs == nil {
		return errMissingTxmgrNamespace
	}

	addrmgrNs := tx.ReadBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return errMissingAddrmgrNamespace
	}

	credits, err := s.txStore.UnspentOutputsIncludingLocked(txmgrNs)
	if err != nil {
		return fmt.Errorf("list unspent outputs: %w", err)
	}

	// The credits slice already enumerates the current UTXO set, so build
	// the lease-intersection set directly from it rather than re-scanning
	// the unspent bucket via currentUTXOSet.
	current := make(map[wire.OutPoint]struct{}, len(credits))
	for i := range credits {
		current[credits[i].OutPoint] = struct{}{}
	}

	leaseSet, err := s.activeLeaseSet(txmgrNs, current)
	if err != nil {
		return err
	}

	// Keep incompatible change discoverable while identifying it consistently
	// with balance reads from the same native input facts.
	conflicted, err := s.unminedConflictSet(txmgrNs, credits)
	if err != nil {
		return err
	}

	currentHeight := s.addrStore.SyncedTo().Height
	chainParams := s.addrStore.ChainParams()

	for i := range credits {
		enriched, ok, err := s.buildListedUTXO(
			addrmgrNs, &credits[i], query, leaseSet, currentHeight,
			chainParams,
		)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		_, enriched.HasConflictingTx = conflicted[enriched.OutPoint.Hash]
		*utxos = append(*utxos, *enriched)
	}

	return nil
}

// buildListedUTXO converts one current credit into an enriched db.UtxoInfo,
// applying the confirmation, owned-address, and account filters along the
// way. It returns ok=false for a credit that does not pass a filter so the
// caller can skip it without treating the omission as an error.
func (s *Store) buildListedUTXO(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit, query db.ListUtxosQuery,
	leaseSet map[wire.OutPoint]struct{}, currentHeight int32,
	chainParams *chaincfg.Params) (*db.UtxoInfo, bool, error) {

	if !utxoMatchesConfirmations(credit.Height, currentHeight, query) {
		return nil, false, nil
	}

	binding, err := s.resolveAccountForCredit(
		addrmgrNs, credit, chainParams,
	)
	if err != nil {
		if !errors.Is(err, errUnownedScript) {
			return nil, false, err
		}

		// A credit whose script does not join to a wallet address is
		// dropped, matching the SQL backends which inner-join UTXO rows
		// against owned addresses. Such rows never surface (even with no
		// account filter).
		return nil, false, nil
	}

	accountOK, err := accountMatchesQuery(addrmgrNs, query, binding)
	if err != nil {
		return nil, false, err
	}

	if !accountOK {
		return nil, false, nil
	}

	enriched, err := s.enrichCredit(addrmgrNs, credit, binding, leaseSet)
	if err != nil {
		return nil, false, err
	}

	// The AccountName filter is applied after enrichment because resolving
	// the name requires the account-properties read that enrichCredit does.
	if query.AccountName != nil &&
		enriched.AccountName != *query.AccountName {

		return nil, false, nil
	}

	return enriched, true, nil
}

// utxoMatchesConfirmations applies the optional db.ListUtxosQuery confirmation
// filters using legacy current-height state.
func utxoMatchesConfirmations(txHeight int32, currentHeight int32,
	query db.ListUtxosQuery) bool {

	confs := calcConfs(txHeight, currentHeight)

	if query.MinConfs != nil && confs < *query.MinConfs {
		return false
	}

	if query.MaxConfs != nil && confs > *query.MaxConfs {
		return false
	}

	return true
}

// accountMatchesQuery reports whether the owning account satisfies
// the numeric Account and Scope filters in the query. The
// AccountName filter is applied separately after enrichment because
// resolving the name requires an additional account-properties read.
func accountMatchesQuery(addrmgrNs walletdb.ReadBucket,
	query db.ListUtxosQuery, binding *utxoAccountBinding) (bool, error) {

	if query.Scope != nil && binding.scope != *query.Scope {
		return false, nil
	}

	if query.Account == nil {
		return true, nil
	}

	return numericAccountMatches(
		addrmgrNs, binding.acctStore, binding.acctNum, *query.Account,
	)
}

// accountIsImported reports the owning account's key source. Number presence
// is separate: declared imported accounts can have known path components.
//
// A nil acctStore only occurs for narrow test doubles that pre-date the
// enrichment contract; production AddrStore always resolves a non-nil
// AccountStore. In that case the legacy ImportedAddrAccount
// pseudo-account is the only recognizable imported form.
func accountIsImported(addrmgrNs walletdb.ReadBucket,
	acctStore waddrmgr.AccountStore, acctNum uint32) (bool, error) {

	if acctStore == nil {
		return acctNum == waddrmgr.ImportedAddrAccount, nil
	}

	imported, err := acctStore.IsImportedAccount(addrmgrNs, acctNum)
	if err != nil {
		return false, fmt.Errorf("classify account origin: %w", err)
	}

	return imported, nil
}

// numericAccountMatches applies the known-number contract to either key source.
// Numberless and raw imports remain selectable only by name; a stored declared
// number prevents legacy internal IDs from accidentally becoming path numbers.
func numericAccountMatches(ns walletdb.ReadBucket,
	owner waddrmgr.AccountStore, ownerAcct, wantAcct uint32) (bool, error) {

	imported, err := accountIsImported(ns, owner, ownerAcct)
	if err != nil {
		return false, err
	}

	// The raw pseudo-account has no account key or declared path metadata.
	if imported && ownerAcct != waddrmgr.ImportedAddrAccount {
		_, number, err := readAccountCreatedAt(ns, owner.Scope(), ownerAcct)
		if err != nil {
			return false, fmt.Errorf("read account number: %w", err)
		}

		return number != nil && *number == wantAcct, nil
	}

	return !imported && ownerAcct == wantAcct, nil
}
