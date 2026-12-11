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
	"github.com/btcsuite/btcd/txscript/v2"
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
// walletdb read transaction. It gates the outpoint by spentness within its
// creating transaction, then emits the enriched wallet-owned row.
func (s *Store) getUtxoInView(tx walletdb.ReadTx,
	outPoint wire.OutPoint) (*db.UtxoInfo, error) {

	txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
	if txmgrNs == nil {
		return nil, errMissingTxmgrNamespace
	}

	credit, err := s.loadCurrentCredit(txmgrNs, outPoint)
	if err != nil {
		return nil, err
	}

	info, err := s.enrichOwnedCredit(tx, credit)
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

// GetUtxos resolves several current wallet-owned UTXOs in one walletdb read
// transaction. Each entry matches what GetUtxo returns for its outpoint, and
// is nil where GetUtxo would report db.ErrUtxoNotFound.
func (s *Store) GetUtxos(_ context.Context,
	query db.GetUtxosQuery) ([]*db.UtxoInfo, error) {

	var utxos []*db.UtxoInfo

	err := walletdb.View(s.db, func(tx walletdb.ReadTx) error {
		got, err := s.getUtxosInView(tx, query.OutPoints)
		if err != nil {
			return err
		}

		utxos = got

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kvdb.Store.GetUtxos: %w", err)
	}

	return utxos, nil
}

// getUtxosInView resolves each outpoint as getUtxoInView does, inside one open
// walletdb read transaction. Account names are memoized across the outpoints,
// and the unmined conflict graph is derived once for the whole list rather
// than once per unmined credit.
func (s *Store) getUtxosInView(tx walletdb.ReadTx,
	outPoints []wire.OutPoint) ([]*db.UtxoInfo, error) {

	txmgrNs := tx.ReadBucket(wtxmgrNamespaceKey)
	if txmgrNs == nil {
		return nil, errMissingTxmgrNamespace
	}

	accounts := &committedAccountCache{
		names:         make(map[ownerAccountKey]string),
		importedFlags: make(map[ownerAccountKey]bool),
	}

	utxos := make([]*db.UtxoInfo, len(outPoints))
	credits := make([]wtxmgr.Credit, 0, len(outPoints))

	for i, outPoint := range outPoints {
		info, credit, err := s.loadOwnedUtxo(
			tx, txmgrNs, outPoint, accounts,
		)
		if err != nil {
			return nil, err
		}

		if info == nil {
			continue
		}

		utxos[i] = info

		credits = append(credits, *credit)
	}

	// The conflict graph covers every unmined transaction, so one
	// derivation answers each credit in this snapshot. It stays empty
	// unless some returned credit is unmined.
	conflicted, err := s.unminedConflictSet(txmgrNs, credits)
	if err != nil {
		return nil, err
	}

	for _, info := range utxos {
		if info == nil || info.Height != db.UnminedHeight {
			continue
		}

		_, info.HasConflictingTx = conflicted[info.OutPoint.Hash]
	}

	return utxos, nil
}

// loadOwnedUtxo loads and enriches one current wallet-owned credit without
// its conflict metadata. It returns nil for both results, and no error, where
// GetUtxo would report db.ErrUtxoNotFound.
func (s *Store) loadOwnedUtxo(tx walletdb.ReadTx,
	txmgrNs walletdb.ReadBucket, outPoint wire.OutPoint,
	accounts *committedAccountCache) (*db.UtxoInfo, *wtxmgr.Credit, error) {

	credit, err := s.loadCurrentCredit(txmgrNs, outPoint)
	if errors.Is(err, db.ErrUtxoNotFound) {
		return nil, nil, nil
	}

	if err != nil {
		return nil, nil, err
	}

	info, err := s.enrichOwnedCreditWith(tx, credit, accounts)
	if errors.Is(err, db.ErrUtxoNotFound) {
		return nil, nil, nil
	}

	if err != nil {
		return nil, nil, err
	}

	return info, credit, nil
}

// loadCurrentCredit fetches one credit by outpoint and checks its creating
// transaction's credit records for an unspent entry, returning
// db.ErrUtxoNotFound for unknown or non-current (spent-by-unmined) outputs.
func (s *Store) loadCurrentCredit(txmgrNs walletdb.ReadBucket,
	outPoint wire.OutPoint) (*wtxmgr.Credit, error) {

	credit, err := s.txStore.GetUtxo(txmgrNs, outPoint)
	if err != nil {
		if errors.Is(err, wtxmgr.ErrUtxoNotFound) {
			return nil, db.ErrUtxoNotFound
		}

		return nil, fmt.Errorf("get utxo: %w", err)
	}

	// Only unmined spends against the creating tx can spend an outpoint
	// returned by wtxmgr.GetUtxo without removing its unspent credit entry.
	var block *wtxmgr.Block
	if credit.Height >= 0 {
		block = &credit.Block
	}

	details, err := s.txStore.UniqueTxDetails(
		txmgrNs, &outPoint.Hash, block,
	)
	if err != nil {
		return nil, fmt.Errorf("tx details: %w", err)
	}

	for _, rec := range details.Credits {
		if rec.Index != outPoint.Index {
			continue
		}

		if rec.Spent {
			return nil, db.ErrUtxoNotFound
		}

		return credit, nil
	}

	return nil, db.ErrUtxoNotFound
}

// enrichOwnedCredit resolves the owning account for one current credit and
// produces its enriched db.UtxoInfo. A credit whose script does not join to a
// wallet address is reported as not found, matching the SQL backends which
// inner-join UTXO rows against owned addresses rather than surfacing an
// unenriched row.
func (s *Store) enrichOwnedCredit(tx walletdb.ReadTx,
	credit *wtxmgr.Credit) (*db.UtxoInfo, error) {

	return s.enrichOwnedCreditWith(tx, credit, nil)
}

// enrichOwnedCreditWith is enrichOwnedCredit with an optional per-snapshot
// account cache, so callers that enrich several credits read each owning
// account once.
func (s *Store) enrichOwnedCreditWith(tx walletdb.ReadTx,
	credit *wtxmgr.Credit,
	accounts *committedAccountCache) (*db.UtxoInfo, error) {

	addrmgrNs := tx.ReadBucket(waddrmgr.NamespaceKey)
	if addrmgrNs == nil {
		return nil, errMissingAddrmgrNamespace
	}

	chainParams := s.addrStore.ChainParams()

	owner, class, payload, err := s.resolveAccountAndScript(
		addrmgrNs, credit.PkScript, chainParams, accounts,
	)
	if err != nil {
		if errors.Is(err, errUnownedScript) {
			return nil, db.ErrUtxoNotFound
		}

		return nil, err
	}

	info, err := s.enrichCredit(
		addrmgrNs, credit, owner, class, payload, accounts,
	)
	if err != nil {
		return nil, err
	}

	return &info, nil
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
// the legacy wtxmgr query path, followed by the foreign inputs of the owned
// branch of unmined transactions once per claimant.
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

		inputs, err := s.unminedForeignInputs(txmgrNs, credits)
		if err != nil {
			return err
		}

		utxos = make([]db.UtxoInfo, 0, len(credits)+len(inputs))
		for i := range credits {
			utxos = append(utxos, utxoInfoBase(&credits[i]))
		}

		for _, txIn := range inputs {
			utxos = append(utxos, db.WatchInput(txIn))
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

		accepted := s.balanceOutputAccepted(
			addrmgrNs, output, scopeFilter, params, nameAcct,
			syncBlock.Height, chainParams, conflicted,
		)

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
	conflicted map[chainhash.Hash]struct{}) bool {

	// Competing branches cannot contribute independent safe funds. Use the
	// same read-transaction snapshot as discovery before inspecting ownership.
	if _, excluded := conflicted[output.Hash]; excluded {
		return false
	}

	owner, ok := s.classifyBalanceUTXO(
		addrmgrNs, output, chainParams,
	)
	if !ok {
		return false
	}

	if !balanceFilterAllows(scopeFilter, owner, params, nameAcct) {
		return false
	}

	return confsAllowed(output, syncHeight, params)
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

// classifyBalanceUTXO maps an unspent output to its exact-script-preferred
// resolved owner. It returns ok=false when the script does not extract to a
// recognized address or waddrmgr cannot map it to an owner; the caller should
// skip such outputs.
func (s *Store) classifyBalanceUTXO(addrmgrNs walletdb.ReadBucket,
	output *wtxmgr.Credit,
	chainParams *chaincfg.Params) (resolvedOwner, bool) {

	owner, err := s.resolveAccountForCredit(
		addrmgrNs, output, chainParams,
	)
	if err != nil {
		return resolvedOwner{}, false
	}

	return owner, true
}

// balanceFilterAllows reports whether an output's resolved owner survives the
// Scope and account filters from BalanceParams. nameAcct is the account number
// resolved from a Name filter, if any; it selects that account by exact number
// regardless of origin. A numeric params.Account filter, by contrast, requires
// a known path number (see numericAccountMatches). Account and Name are
// mutually exclusive, so at most one of the two account filters applies.
func balanceFilterAllows(scopeFilter *waddrmgr.KeyScope, owner resolvedOwner,
	params db.BalanceParams, nameAcct *uint32) bool {

	if scopeFilter != nil && *scopeFilter != owner.acctStore.Scope() {
		return false
	}

	// A Name filter resolves to a concrete account number and matches it
	// exactly; imported accounts are reachable this way by design.
	if nameAcct != nil {
		return owner.acctNum == *nameAcct
	}

	if params.Account == nil {
		return true
	}

	return numericAccountMatches(owner, *params.Account)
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
// shape by value, without resolving wallet-derived enrichment fields.
func utxoInfoBase(credit *wtxmgr.Credit) db.UtxoInfo {
	height := db.UnminedHeight
	if credit.Height >= 0 {
		height = nonNegativeInt32ToUint32(credit.Height)
	}

	return db.UtxoInfo{
		OutPoint:     credit.OutPoint,
		Amount:       credit.Amount,
		PkScript:     credit.PkScript,
		Received:     credit.Received.UTC(),
		FromCoinBase: credit.FromCoinBase,
		Height:       height,
	}
}

// resolveAccountForCredit maps one legacy credit's pkScript to its
// exact-script-preferred persisted owner, including managed address, account
// origin, and read-locked spendability.
func (s *Store) resolveAccountForCredit(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit,
	chainParams *chaincfg.Params) (resolvedOwner, error) {

	return s.resolveAccountForScript(
		addrmgrNs, credit.PkScript, chainParams,
	)
}

// resolveAccountForScript maps a scriptPubKey to its exact-script-preferred
// persisted owner. Unowned scripts surface as errUnownedScript so callers can
// skip or leave them unattributed.
func (s *Store) resolveAccountForScript(addrmgrNs walletdb.ReadBucket,
	pkScript []byte,
	chainParams *chaincfg.Params) (resolvedOwner, error) {

	owner, _, _, err := s.resolveAccountAndScript(
		addrmgrNs, pkScript, chainParams, nil,
	)

	return owner, err
}

// resolveAccountAndScript extracts the script class and first destination
// payload once alongside the resolved owner, using accounts if provided.
func (s *Store) resolveAccountAndScript(addrmgrNs walletdb.ReadBucket,
	pkScript []byte, chainParams *chaincfg.Params,
	accounts *committedAccountCache) (resolvedOwner, txscript.ScriptClass,
	[]byte, error) {

	class, addrs, _, err := txscript.ExtractPkScriptAddrs(
		pkScript, chainParams,
	)
	if err != nil {
		return resolvedOwner{}, 0, nil, fmt.Errorf(
			"extract address: %w", err,
		)
	}

	if len(addrs) == 0 {
		return resolvedOwner{}, 0, nil, errUnownedScript
	}

	payload := addrs[0].ScriptAddress()

	// Walk every extracted address so bare-multisig scripts still attribute
	// to the first wallet-owned member when earlier keys are foreign.
	for _, addr := range addrs {
		owner, err := resolveOwnedAddress(
			addrmgrNs, s.addrStore, addr, accounts,
		)
		if err != nil {
			if errors.Is(err, db.ErrAddressNotFound) {
				continue
			}

			return resolvedOwner{}, 0, nil, fmt.Errorf(
				"lookup account: %w", err,
			)
		}

		return owner, class, payload, nil
	}

	return resolvedOwner{}, 0, nil, errUnownedScript
}

// enrichCredit produces an enriched db.UtxoInfo from one legacy credit plus
// its already-resolved owner and pre-extracted output destination.
func (s *Store) enrichCredit(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit, owner resolvedOwner,
	class txscript.ScriptClass, payload []byte,
	accounts *committedAccountCache) (db.UtxoInfo, error) {

	info := utxoInfoBase(credit)

	accountName, err := accounts.name(addrmgrNs, owner)
	if err != nil {
		return db.UtxoInfo{}, fmt.Errorf("account name: %w", err)
	}

	// Reuse the exact-script managed address and read-locked spendability
	// captured under ForEachAddressOwner's read lock.
	storeType, err := addresstype.FromWallet(owner.managed.AddrType())
	if err != nil {
		return db.UtxoInfo{}, fmt.Errorf("address type: %w", err)
	}

	info.AccountName = accountName
	info.AddrType = storeType.Type
	info.HasScript = storeType.HasScript
	info.KeyScope = db.KeyScope(owner.acctStore.Scope())

	spendable := owner.spendable
	info.Spendable = &spendable
	info.IsLocked = credit.Locked

	info.SetOutputAddress(class, payload)

	return info, nil
}

// ownerAccountKey identifies the account that owns a UTXO.
type ownerAccountKey struct {
	scope   waddrmgr.KeyScope
	account uint32
}

// committedAccountCache memoizes per-view account names and import origins so
// listing UTXOs reads each owning account at most once.
type committedAccountCache struct {
	names         map[ownerAccountKey]string
	importedFlags map[ownerAccountKey]bool
}

// imported reports whether acctNum originates from key import, memoized
// per snapshot when c is non-nil.
func (c *committedAccountCache) imported(ns walletdb.ReadBucket,
	acctStore waddrmgr.AccountStore, acctNum uint32) (bool, error) {

	if c == nil {
		return accountIsImported(ns, acctStore, acctNum)
	}

	key := ownerAccountKey{scope: acctStore.Scope(), account: acctNum}
	if imported, ok := c.importedFlags[key]; ok {
		return imported, nil
	}

	imported, err := accountIsImported(ns, acctStore, acctNum)
	if err != nil {
		return false, err
	}

	c.importedFlags[key] = imported

	return imported, nil
}

// name returns the committed account name of owner, memoized per snapshot
// when c is non-nil.
func (c *committedAccountCache) name(ns walletdb.ReadBucket,
	owner resolvedOwner) (string, error) {

	key := ownerAccountKey{
		scope: owner.acctStore.Scope(), account: owner.acctNum,
	}
	if c != nil {
		if name, ok := c.names[key]; ok {
			return name, nil
		}
	}

	props, err := committedAccountProperties(
		ns, owner.acctStore, owner.acctNum,
	)
	if err != nil {
		return "", err
	}

	if c != nil {
		c.names[key] = props.AccountName
	}

	return props.AccountName, nil
}

// listUTXOsInView performs the legacy UTXO scan using one walletdb view
// and populates the enriched per-row metadata.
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

	// Keep incompatible change discoverable while identifying it consistently
	// with balance reads from the same native input facts.
	conflicted, err := s.unminedConflictSet(txmgrNs, credits)
	if err != nil {
		return err
	}

	if len(credits) > 0 && cap(*utxos) < len(credits) {
		*utxos = make([]db.UtxoInfo, 0, len(credits))
	}

	currentHeight := s.addrStore.SyncedTo().Height
	chainParams := s.addrStore.ChainParams()
	accounts := &committedAccountCache{
		names:         make(map[ownerAccountKey]string),
		importedFlags: make(map[ownerAccountKey]bool),
	}

	for i := range credits {
		enriched, ok, err := s.buildListedUTXO(
			addrmgrNs, &credits[i], query, currentHeight,
			chainParams, accounts,
		)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		_, enriched.HasConflictingTx = conflicted[enriched.OutPoint.Hash]
		*utxos = append(*utxos, enriched)
	}

	return nil
}

// buildListedUTXO converts one current credit into an enriched db.UtxoInfo,
// applying the confirmation, owned-address, and account filters along the way.
func (s *Store) buildListedUTXO(addrmgrNs walletdb.ReadBucket,
	credit *wtxmgr.Credit, query db.ListUtxosQuery,
	currentHeight int32, chainParams *chaincfg.Params,
	accounts *committedAccountCache) (db.UtxoInfo, bool, error) {

	if !utxoMatchesConfirmations(credit.Height, currentHeight, query) {
		return db.UtxoInfo{}, false, nil
	}

	owner, class, payload, err := s.resolveAccountAndScript(
		addrmgrNs, credit.PkScript, chainParams, accounts,
	)
	if err != nil {
		if !errors.Is(err, errUnownedScript) {
			return db.UtxoInfo{}, false, err
		}

		return db.UtxoInfo{}, false, nil
	}

	if !accountMatchesQuery(query, owner) {
		return db.UtxoInfo{}, false, nil
	}

	enriched, err := s.enrichCredit(
		addrmgrNs, credit, owner, class, payload, accounts,
	)
	if err != nil {
		return db.UtxoInfo{}, false, err
	}

	// The AccountName filter is applied after enrichment because resolving
	// the name requires the account-name read that enrichCredit does.
	if query.AccountName != nil &&
		enriched.AccountName != *query.AccountName {

		return db.UtxoInfo{}, false, nil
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

// accountMatchesQuery reports whether the resolved owner satisfies the numeric
// Account and Scope filters in the query. The AccountName filter is applied
// separately after enrichment because resolving the name requires an
// additional account-properties read.
func accountMatchesQuery(query db.ListUtxosQuery, owner resolvedOwner) bool {
	if query.Scope != nil &&
		db.KeyScope(owner.acctStore.Scope()) != *query.Scope {

		return false
	}

	if query.Account == nil {
		return true
	}

	return numericAccountMatches(owner, *query.Account)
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

// numericAccountMatches restricts numeric account filters strictly to derived
// accounts, matching SQL's derived-only numeric isolation.
func numericAccountMatches(owner resolvedOwner, wantAcct uint32) bool {
	return !owner.accountImported && owner.acctNum == wantAcct
}

// unminedForeignInputs returns the foreign inputs of the owned branch, once
// per claimant. The branch holds the unmined transactions that create or spend
// one of credits, plus the unmined transactions they descend from. A
// transaction recorded only because it spends a watched foreign input is not
// on the branch, so its own inputs are not watched and a chain of replacements
// cannot grow the set. The legacy store deletes invalidated and replaced
// transactions, so every unmined record is still a live claimant.
func (s *Store) unminedForeignInputs(ns walletdb.ReadBucket,
	credits []wtxmgr.Credit) ([]*wire.TxIn, error) {

	txs, err := s.txStore.UnminedTxs(ns)
	if err != nil {
		return nil, fmt.Errorf("list unmined txs: %w", err)
	}

	owned := make(map[wire.OutPoint]struct{}, len(credits))
	for i := range credits {
		owned[credits[i].OutPoint] = struct{}{}
	}

	branch := ownedBranch(txs, owned)

	var inputs []*wire.TxIn
	for _, tx := range txs {
		if _, ok := branch[tx.TxHash()]; !ok {
			continue
		}

		for _, txIn := range tx.TxIn {
			if _, ok := owned[txIn.PreviousOutPoint]; ok {
				continue
			}

			inputs = append(inputs, txIn)
		}
	}

	return inputs, nil
}

// ownedBranch returns the hashes of the unmined txs that create or spend an
// owned outpoint, plus every unmined tx they descend from.
func ownedBranch(txs []*wire.MsgTx,
	owned map[wire.OutPoint]struct{}) map[chainhash.Hash]struct{} {

	byHash := make(map[chainhash.Hash]*wire.MsgTx, len(txs))
	for _, tx := range txs {
		byHash[tx.TxHash()] = tx
	}

	branch := make(map[chainhash.Hash]struct{})

	var queue []*wire.MsgTx
	for hash, tx := range byHash {
		if ownsOutPoint(hash, tx, owned) {
			branch[hash] = struct{}{}

			queue = append(queue, tx)
		}
	}

	// Walk up through unmined parents. Each tx enters the queue once.
	for len(queue) > 0 {
		tx := queue[len(queue)-1]
		queue = queue[:len(queue)-1]

		for _, txIn := range tx.TxIn {
			parentHash := txIn.PreviousOutPoint.Hash

			parent, ok := byHash[parentHash]
			if !ok {
				continue
			}

			if _, ok := branch[parentHash]; ok {
				continue
			}

			branch[parentHash] = struct{}{}

			queue = append(queue, parent)
		}
	}

	return branch
}

// ownsOutPoint reports whether tx, whose hash is hash, creates or spends an
// owned outpoint.
func ownsOutPoint(hash chainhash.Hash, tx *wire.MsgTx,
	owned map[wire.OutPoint]struct{}) bool {

	for _, txIn := range tx.TxIn {
		if _, ok := owned[txIn.PreviousOutPoint]; ok {
			return true
		}
	}

	for i := range tx.TxOut {
		op := wire.OutPoint{Hash: hash, Index: uint32(i)}
		if _, ok := owned[op]; ok {
			return true
		}
	}

	return false
}
