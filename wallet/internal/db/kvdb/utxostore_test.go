package kvdb

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestReleaseOutputSuccess verifies that kvdb.Store.ReleaseOutput removes an
// existing output lease from the underlying wtxmgr store.
func TestReleaseOutputSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// Arrange: insert a current credit and lease it so there is something
	// to release.
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 1000, 1,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	// Act: release the lease through the kvdb store implementation.
	err = store.ReleaseOutput(
		t.Context(), db.ReleaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
		},
	)
	require.NoError(t, err)

	// Assert: the lock set is now empty.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		require.NotNil(t, ns)

		locked, err := txStore.ListLockedOutputs(ns)
		require.NoError(t, err)
		require.Empty(t, locked)

		return nil
	})
	require.NoError(t, err)
}

// TestReleaseOutputMissingNamespace verifies a helpful error is returned when
// the `wtxmgr` namespace bucket is not present.
func TestReleaseOutputMissingNamespace(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	store := NewStore(dbConn, nil, nil)

	err := store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		WalletID: 0,
		ID:       [32]byte{1},
		OutPoint: wire.OutPoint{Hash: [32]byte{1}, Index: 0},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, walletdb.ErrBucketNotFound)
}

// TestReleaseOutputWrongLockID verifies that releasing a current output with
// a lock ID other than the active one reports db.ErrOutputUnlockNotAllowed,
// matching the shared db.UTXOStore release contract.
func TestReleaseOutputWrongLockID(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// Arrange: insert a current credit and lease it under lock ID 1.
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 2500, 2,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	// Act: attempt to release using a different lock ID.
	err = store.ReleaseOutput(
		t.Context(), db.ReleaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{2},
			OutPoint: outPoint,
		},
	)

	// Assert: the mismatched lock ID is rejected with the db sentinel.
	require.ErrorIs(t, err, db.ErrOutputUnlockNotAllowed)
}

// TestReleaseOutputMissingUtxo verifies that releasing an outpoint that is not
// in the current wallet UTXO set reports db.ErrUtxoNotFound.
func TestReleaseOutputMissingUtxo(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// Act: release an outpoint that was never inserted as a credit.
	err := store.ReleaseOutput(
		t.Context(), db.ReleaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: wire.OutPoint{Hash: [32]byte{9}, Index: 0},
		},
	)

	// Assert: the unknown outpoint maps to the db sentinel.
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestReleaseOutputRejectsSpentByUnminedTx verifies that an output already
// spent by an unmined wallet transaction is no longer current and therefore
// reports db.ErrUtxoNotFound on release, even when it still carries a lease.
func TestReleaseOutputRejectsSpentByUnminedTx(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// Arrange: insert a current credit, lease it, then spend it with an
	// unmined transaction so it drops out of the current UTXO set.
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 1500, 1,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	insertUnminedSpend(t, dbConn, txStore, outPoint)

	// Act: release the now non-current output.
	err = store.ReleaseOutput(
		t.Context(), db.ReleaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
		},
	)

	// Assert: the non-current output maps to the db sentinel.
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestReleaseOutputAlreadyUnlocked verifies that releasing a current output
// that carries no active lease is a no-op rather than an error, matching the
// expired/already-released behavior of the shared release contract.
func TestReleaseOutputAlreadyUnlocked(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	// Arrange: insert a current credit that was never leased.
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 2500, 2,
	)

	// Act: release the unleased output.
	err := store.ReleaseOutput(
		t.Context(), db.ReleaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
		},
	)

	// Assert: an output with no active lease releases as a no-op.
	require.NoError(t, err)
}

// TestDeleteExpiredLeases verifies that expired output leases are removed while
// active leases remain in the legacy wtxmgr store.
func TestDeleteExpiredLeases(t *testing.T) {
	t.Parallel()

	// Arrange: Persist an expired and an active lease. Ordinary inputs keep
	// both credit transactions readable when mined history is reconciled.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	var expired, active wire.OutPoint

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)

		recExpired, err := wtxmgr.NewTxRecordFromMsgTx(
			&wire.MsgTx{
				Version: 1,
				TxIn: []*wire.TxIn{
					{
						PreviousOutPoint: wire.OutPoint{
							Hash: chainhash.Hash{1},
						},
					},
				},
				TxOut: []*wire.TxOut{
					{Value: 1000, PkScript: []byte{0x51}},
				},
			}, time.Now(),
		)
		if err != nil {
			return err
		}

		recActive, err := wtxmgr.NewTxRecordFromMsgTx(
			&wire.MsgTx{
				Version: 1,
				TxIn: []*wire.TxIn{
					{
						PreviousOutPoint: wire.OutPoint{
							Hash: chainhash.Hash{2},
						},
					},
				},
				TxOut: []*wire.TxOut{
					{Value: 2000, PkScript: []byte{0x51}},
				},
			}, time.Now(),
		)
		if err != nil {
			return err
		}

		block := &wtxmgr.BlockMeta{Block: wtxmgr.Block{Height: 1}}

		err = txStore.InsertTx(ns, recExpired, block)
		if err != nil {
			return err
		}

		err = txStore.AddCredit(ns, recExpired, block, 0, false)
		if err != nil {
			return err
		}

		err = txStore.InsertTx(ns, recActive, block)
		if err != nil {
			return err
		}

		err = txStore.AddCredit(ns, recActive, block, 0, false)
		if err != nil {
			return err
		}

		expired = wire.OutPoint{Hash: recExpired.Hash, Index: 0}
		active = wire.OutPoint{Hash: recActive.Hash, Index: 0}

		_, err = txStore.LockOutput(ns, wtxmgr.LockID{1}, expired, -time.Hour)
		if err != nil {
			return err
		}

		_, err = txStore.LockOutput(ns, wtxmgr.LockID{2}, active, time.Hour)

		return err
	})
	require.NoError(t, err)

	// Act: Run lease expiry at the Store boundary after both writes commit.
	err = store.DeleteExpiredLeases(t.Context(), 0)
	require.NoError(t, err)

	// Assert: Reading the persisted locks leaves only the active lease;
	// transaction serialization does not change either lease's expiry.
	err = walletdb.View(dbConn, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(wtxmgrNamespaceKey)
		locked, err := txStore.ListLockedOutputs(ns)
		require.NoError(t, err)
		require.Len(t, locked, 1)
		require.Equal(t, active, locked[0].Outpoint)

		return nil
	})
	require.NoError(t, err)
}

// TestListOutputsToWatchReturnsLockedCredit verifies that recovery watch lists
// include credits even when they are currently leased.
func TestListOutputsToWatchReturnsLockedCredit(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	pkScript := []byte{0x51, 0x21}
	outPoint := insertKnownCredit(t, dbConn, txStore, pkScript, 3000, 4)

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		_, err := txStore.LockOutput(
			ns, wtxmgr.LockID{3}, outPoint, time.Hour,
		)

		return err
	})
	require.NoError(t, err)

	utxos, err := store.ListOutputsToWatch(t.Context(), 0)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, outPoint, utxos[0].OutPoint)
	require.Equal(t, pkScript, utxos[0].PkScript)
}

// TestGetUtxoSuccess verifies that kvdb.Store adapts one wallet-owned legacy
// credit into the db-native UTXO shape.
func TestGetUtxoSuccess(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	outPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1500), 1,
		false,
	)

	utxo, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: 0,
			OutPoint: outPoint,
		},
	)
	require.NoError(t, err)
	require.Equal(t, outPoint, utxo.OutPoint)
	require.Equal(t, btcutil.Amount(1500), utxo.Amount)
	require.NotEmpty(t, utxo.PkScript)
	require.Equal(t, uint32(1), utxo.Height)
	require.Equal(t, waddrmgr.DefaultAccountName, utxo.AccountName)
	require.Equal(t, db.WitnessPubKey, utxo.AddrType)
	require.False(t, utxo.HasScript)
	require.Equal(t, db.KeyScopeBIP0084, utxo.KeyScope)
}

// TestGetUtxoNotFound verifies that kvdb.Store maps the legacy missing-UTXO
// error onto db.ErrUtxoNotFound.
func TestGetUtxoNotFound(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	_, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: 0,
			OutPoint: wire.OutPoint{Hash: [32]byte{9}, Index: 0},
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestGetUtxoRejectsSpentByUnminedTx verifies GetUtxo only returns outputs
// that remain current after unmined wallet spends are considered.
func TestGetUtxoRejectsSpentByUnminedTx(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 1500, 1,
	)
	insertUnminedSpend(t, dbConn, txStore, outPoint)

	_, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: 0,
			OutPoint: outPoint,
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestGetUtxoExpiredLeaseNotLocked verifies that GetUtxo reports an expired
// persisted lease as unlocked even when expired leases have not been pruned.
//
// wtxmgr reads lease expiry from an unexported clock, so the test writes a
// lease with an expiry in the past rather than advancing time.
func TestGetUtxoExpiredLeaseNotLocked(t *testing.T) {
	t.Parallel()

	// Arrange: Create an owned BIP84 credit and persist an expired output
	// lock directly via wtxmgr without calling DeleteExpiredLeases.
	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	outPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1500), 1,
		false,
	)

	err := walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		_, lockErr := txStore.LockOutput(
			ns, wtxmgr.LockID{1}, outPoint, -time.Hour,
		)

		return lockErr
	})
	require.NoError(t, err)

	// Act: Load the UTXO through GetUtxo while the expired lease row is
	// still stored in wtxmgr.
	utxo, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: 0,
			OutPoint: outPoint,
		},
	)

	// Assert: Verify the UTXO is returned and marked unlocked because
	// wtxmgr evaluates lease expiration against the current clock.
	require.NoError(t, err)
	require.NotNil(t, utxo)
	require.False(t, utxo.IsLocked)
}

// TestResolveAccountForCreditChecksAllScriptAddresses verifies bare-multisig
// UTXO enrichment does not stop at the first extracted script member when that
// member is not wallet-owned.
func TestResolveAccountForCreditChecksAllScriptAddresses(t *testing.T) {
	t.Parallel()

	// Arrange: Build a 1-of-2 bare multisig script where only the second
	// member is owned by the address store, and configure its BIP84
	// managed address as the stored P2WPKH form returned after native
	// bare-pubkey lookup normalization.
	members, script := newMultisigScriptMembers(t)

	storedAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(members[1].ScriptAddress()),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	acctStore := &bwmock.AccountStore{}
	acctStore.On(
		"IsImportedAccount", mock.Anything, uint32(7),
	).Return(false, nil).Once()

	managedAddr := &bwmock.ManagedAddress{}
	managedAddr.On("Address").Return(storedAddr).Once()
	managedAddr.On("Imported").Return(false).Once()

	addrStore := &bwmock.AddrStore{}
	addrStore.On("WatchOnly").Return(false).Once()
	addrStore.On(
		"ForEachAddressOwner", mock.Anything, matchAddress(members[0]),
		mock.Anything,
	).Return(nil).Once()
	addrStore.On(
		"ForEachAddressOwner", mock.Anything, matchAddress(members[1]),
		mock.Anything,
	).Run(func(args mock.Arguments) {
		visit, ok := args.Get(2).(func(waddrmgr.AccountStore, uint32,
			waddrmgr.ManagedAddress) error)
		require.True(t, ok)
		require.NoError(t, visit(acctStore, 7, managedAddr))
	}).Return(nil).Once()

	store := NewStore(nil, nil, addrStore)
	credit := &wtxmgr.Credit{PkScript: script}

	// Act: Resolve the owning persisted address for the bare-multisig
	// credit through resolveAccountForCredit.
	owner, err := store.resolveAccountForCredit(
		nil, credit, &chaincfg.RegressionNetParams,
	)

	// Assert: Resolution skipped unowned member 0 and returned member 1's
	// account store, number, managed address, account origin, and local
	// spendability with all mock expectations satisfied.
	require.NoError(t, err)
	require.Same(t, acctStore, owner.acctStore)
	require.Same(t, managedAddr, owner.managed)
	require.Equal(t, uint32(7), owner.acctNum)
	require.False(t, owner.accountImported)
	require.True(t, owner.spendable)

	addrStore.AssertExpectations(t)
	acctStore.AssertExpectations(t)
	managedAddr.AssertExpectations(t)
}

// TestCalcConfsGenesisHeight verifies the shared kvdb confirmation helper
// treats height zero as unconfirmed.
func TestCalcConfsGenesisHeight(t *testing.T) {
	t.Parallel()

	require.Equal(t, int32(0), calcConfs(0, 100))
}

// TestLeaseOutputSuccess verifies that kvdb.Store adapts one legacy lease write
// into the db-native leased-output view.
func TestLeaseOutputSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 2500, 2,
	)

	lease, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)
	require.Equal(t, outPoint, lease.OutPoint)
	require.Equal(t, db.LockID{1}, lease.LockID)
	require.True(t, lease.Expiration.After(time.Now().UTC()))
}

// TestLeaseOutputShortDuration verifies that a one-nanosecond lease returns the
// deadline it wrote. The lock can expire before a read-back could see it, but
// acquiring it must still succeed.
func TestLeaseOutputShortDuration(t *testing.T) {
	t.Parallel()

	// Arrange: Store one known credit and note the time before the lease.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 2500, 2,
	)
	start := time.Now()

	// Act: Lease it for one nanosecond.
	lease, err := store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		ID:       db.LockID{1},
		OutPoint: outPoint,
		Duration: time.Nanosecond,
	})

	// Assert: The lease is timed and returns a deadline no earlier than the
	// call.
	require.NoError(t, err)
	require.Equal(t, outPoint, lease.OutPoint)
	require.Equal(t, db.LockID{1}, lease.LockID)
	require.False(t, lease.NoExpiry)
	require.False(t, lease.Expiration.Before(start))
}

// TestLeaseOutputsShortDuration verifies that a one-nanosecond set lease
// returns every lease it wrote instead of rolling back the set.
func TestLeaseOutputsShortDuration(t *testing.T) {
	t.Parallel()

	// Arrange: Store two known credits and note the time before the lease.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	first := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 2500, 2)
	second := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 3500, 2)
	start := time.Now()

	// Act: Lease both for one nanosecond.
	leases, err := store.LeaseOutputs(t.Context(), db.LeaseOutputsParams{
		ID:        db.LockID{1},
		OutPoints: []wire.OutPoint{second, first},
		Duration:  time.Nanosecond,
	})

	// Assert: Both leases are timed, follow the request order, and return
	// deadlines no earlier than the call.
	require.NoError(t, err)
	require.Len(t, leases, 2)
	require.Equal(t, second, leases[0].OutPoint)
	require.Equal(t, first, leases[1].OutPoint)
	require.False(t, leases[0].NoExpiry)
	require.False(t, leases[1].NoExpiry)
	require.False(t, leases[0].Expiration.Before(start))
	require.False(t, leases[1].Expiration.Before(start))
}

// TestLeaseOutputRejectsSpentByUnminedTx verifies leases cannot be acquired for
// outputs already spent by an unmined wallet transaction.
func TestLeaseOutputRejectsSpentByUnminedTx(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 2500, 2,
	)
	insertUnminedSpend(t, dbConn, txStore, outPoint)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{1},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestLeaseOutputsLeasesCompleteSet verifies that LeaseOutputs leases every
// requested outpoint under one ID, and that ReleaseOutput frees one early.
func TestLeaseOutputsLeasesCompleteSet(t *testing.T) {
	t.Parallel()

	// Arrange: Store two distinct known credits.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	first := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 2500, 2)
	second := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 3000, 2)

	// Act: Lease both outpoints in one call, then release the first.
	leases, err := store.LeaseOutputs(t.Context(), db.LeaseOutputsParams{
		ID:        db.LockID{1},
		OutPoints: []wire.OutPoint{first, second},
		Duration:  time.Hour,
	})
	require.NoError(t, err)

	leasedBefore, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)

	err = store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		ID:       db.LockID{1},
		OutPoint: first,
	})
	require.NoError(t, err)

	leasedAfter, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)

	// Assert: Both outpoints were leased in request order under the ID
	// with a future expiry, and the early release left only the second.
	require.Len(t, leases, 2)
	require.Equal(t, first, leases[0].OutPoint)
	require.Equal(t, second, leases[1].OutPoint)

	for _, lease := range leases {
		require.Equal(t, db.LockID{1}, lease.LockID)
		require.True(t, lease.Expiration.After(time.Now().UTC()))
	}

	require.ElementsMatch(t, []wire.OutPoint{first, second},
		leasedOutPoints(leasedBefore))
	require.Equal(t, []wire.OutPoint{second}, leasedOutPoints(leasedAfter))
}

// TestLeaseOutputsConflictAcquiresNoPartialSet verifies that a conflicting
// lease anywhere in the set leaves no lease from the failed call behind.
func TestLeaseOutputsConflictAcquiresNoPartialSet(t *testing.T) {
	t.Parallel()

	// Arrange: Store two known credits and lease the second under another
	// ID.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	first := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 2500, 2)
	second := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 3000, 2)

	_, err := store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		ID:       db.LockID{2},
		OutPoint: second,
		Duration: time.Hour,
	})
	require.NoError(t, err)

	// Act: Lease the set with the first outpoint ahead of the conflicting
	// one.
	leases, err := store.LeaseOutputs(t.Context(), db.LeaseOutputsParams{
		ID:        db.LockID{1},
		OutPoints: []wire.OutPoint{first, second},
		Duration:  time.Hour,
	})

	// Assert: The call fails with the conflict error and the first
	// outpoint's lease was rolled back, leaving only the other ID's lease.
	require.ErrorIs(t, err, db.ErrOutputAlreadyLeased)
	require.Nil(t, leases)

	leased, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)
	require.Equal(t, []wire.OutPoint{second}, leasedOutPoints(leased))
}

// TestLeaseOutputsMissingUtxoAcquiresNoPartialSet verifies that a missing
// output anywhere in the set leaves no lease from the failed call behind.
func TestLeaseOutputsMissingUtxoAcquiresNoPartialSet(t *testing.T) {
	t.Parallel()

	// Arrange: Store one known credit and pick an unknown outpoint.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	first := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 2500, 2)
	missing := wire.OutPoint{Hash: [32]byte{9}}

	// Act: Lease the set with the first outpoint ahead of the missing
	// one.
	leases, err := store.LeaseOutputs(t.Context(), db.LeaseOutputsParams{
		ID:        db.LockID{1},
		OutPoints: []wire.OutPoint{first, missing},
		Duration:  time.Hour,
	})

	// Assert: The call fails with the not-found error and the first
	// outpoint's lease was rolled back, leaving no leases.
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
	require.Nil(t, leases)

	leased, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)
	require.Empty(t, leased)
}

// TestLeaseOutputsTakesOverExpiredLease verifies that an expired lease held by
// another ID does not block LeaseOutputs, so the set call takes the output
// over.
//
// wtxmgr reads lease expiry from an unexported clock, so the test writes the
// holder's lease with an expiry in the past rather than advancing time.
func TestLeaseOutputsTakesOverExpiredLease(t *testing.T) {
	t.Parallel()

	// Arrange: Store two known credits and lease the second under another
	// ID with an expiry in the past.
	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	first := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 2500, 2)
	second := insertKnownCredit(t, dbConn, txStore, []byte{0x51}, 3000, 2)

	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		_, err := txStore.LockOutput(
			ns, wtxmgr.LockID{2}, second, -time.Hour,
		)

		return err
	})
	require.NoError(t, err)

	// Act: Lease the set under a new ID.
	leases, err := store.LeaseOutputs(t.Context(), db.LeaseOutputsParams{
		ID:        db.LockID{1},
		OutPoints: []wire.OutPoint{first, second},
		Duration:  time.Hour,
	})
	require.NoError(t, err)

	leased, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)

	// Assert: The set call owns both outpoints with a future expiry.
	require.Len(t, leases, 2)
	require.Equal(t, first, leases[0].OutPoint)
	require.Equal(t, second, leases[1].OutPoint)

	for _, lease := range leases {
		require.Equal(t, db.LockID{1}, lease.LockID)
		require.True(t, lease.Expiration.After(time.Now().UTC()))
	}

	require.Len(t, leased, 2)

	for _, lease := range leased {
		require.Equal(t, db.LockID{1}, lease.LockID)
	}

	require.ElementsMatch(t, []wire.OutPoint{first, second},
		leasedOutPoints(leased))
}

// leasedOutPoints returns the outpoints of the given leases.
func leasedOutPoints(leases []db.LeasedOutput) []wire.OutPoint {
	outPoints := make([]wire.OutPoint, 0, len(leases))
	for _, lease := range leases {
		outPoints = append(outPoints, lease.OutPoint)
	}

	return outPoints
}

// TestListLeasedOutputsSuccess verifies that kvdb.Store exposes the active
// legacy lease set through the db-native shape.
func TestListLeasedOutputsSuccess(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)

	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 3000, 3,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{2},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	leases, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)
	require.Len(t, leases, 1)
	require.Equal(t, outPoint, leases[0].OutPoint)
	require.Equal(t, db.LockID{2}, leases[0].LockID)
}

// TestListUTXOsIncludesLockedOutputs verifies kvdb returns current UTXOs even
// when they are actively leased.
func TestListUTXOsIncludesLockedOutputs(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	// Credit two wallet-owned outputs so they resolve to an account and
	// surface through the enriched listing path (unowned scripts are
	// dropped, matching the SQL backends).
	scope := waddrmgr.KeyScopeBIP0084
	lockedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(3000),
		balanceTestTipHeight, false,
	)
	unlockedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(4000),
		balanceTestTipHeight, false,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{3},
			OutPoint: lockedPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	utxos, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: 0,
		},
	)
	require.NoError(t, err)
	require.Len(t, utxos, 2)
	require.ElementsMatch(t, []wire.OutPoint{
		lockedPoint, unlockedPoint,
	}, []wire.OutPoint{
		utxos[0].OutPoint, utxos[1].OutPoint,
	})

	// The leased output reports IsLocked; the other does not. This is the
	// original intent of the test: a leased UTXO still appears in the
	// listing, now distinguished by the enriched IsLocked flag.
	byOutPoint := make(map[wire.OutPoint]db.UtxoInfo, len(utxos))
	for _, u := range utxos {
		byOutPoint[u.OutPoint] = u
	}

	require.True(t, byOutPoint[lockedPoint].IsLocked)
	require.False(t, byOutPoint[unlockedPoint].IsLocked)
}

// TestUTXOEnrichmentFields verifies kvdb UTXO listing populates enriched
// account, script type, and lock metadata.
func TestUTXOEnrichmentFields(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	wantScope := db.KeyScopeBIP0084

	lockedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(20000),
		balanceTestTipHeight, false,
	)
	unlockedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(30000),
		balanceTestTipHeight, false,
	)

	// Lease only one output so IsLocked separates the two rows.
	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			OutPoint: lockedPoint,
			ID:       db.LockID{1},
			Duration: 30 * time.Minute,
		},
	)
	require.NoError(t, err)

	// ListUTXOs returns both rows with the derived-account enrichment.
	utxos, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: 0,
		},
	)
	require.NoError(t, err)
	require.Len(t, utxos, 2)

	byOutPoint := make(map[wire.OutPoint]db.UtxoInfo, len(utxos))
	for _, u := range utxos {
		byOutPoint[u.OutPoint] = u
	}

	locked, ok := byOutPoint[lockedPoint]
	require.True(t, ok, "locked UTXO missing from ListUTXOs")
	require.Equal(t, waddrmgr.DefaultAccountName, locked.AccountName)
	require.Equal(t, db.WitnessPubKey, locked.AddrType)
	require.False(t, locked.HasScript)
	require.True(t, locked.IsLocked)
	require.Equal(t, wantScope, locked.KeyScope)

	unlocked, ok := byOutPoint[unlockedPoint]
	require.True(t, ok, "unlocked UTXO missing from ListUTXOs")
	require.Equal(t, waddrmgr.DefaultAccountName, unlocked.AccountName)
	require.Equal(t, db.WitnessPubKey, unlocked.AddrType)
	require.False(t, unlocked.HasScript)
	require.False(t, unlocked.IsLocked)
	require.Equal(t, wantScope, unlocked.KeyScope)

	// GetUtxo surfaces the same enriched view as ListUTXOs, including the
	// active-lease IsLocked flag and the owning account's KeyScope.
	got, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: 0,
			OutPoint: lockedPoint,
		},
	)
	require.NoError(t, err)
	require.Equal(t, waddrmgr.DefaultAccountName, got.AccountName)
	require.Equal(t, db.WitnessPubKey, got.AddrType)
	require.False(t, got.HasScript)
	require.True(t, got.IsLocked)
	require.Equal(t, wantScope, got.KeyScope)
}

// TestListUTXOsReadsCommittedAccountName verifies that UTXO metadata names
// the account its own snapshot holds. waddrmgr updates its cached account name
// inside the rename transaction and keeps the change when that transaction
// aborts, so reading the cache reported, and filtered by, a name the database
// never held.
func TestListUTXOsReadsCommittedAccountName(t *testing.T) {
	t.Parallel()

	// Arrange: credit the default account, then abort a rename of it so the
	// cached name differs from the committed one.
	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	outPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, waddrmgr.KeyScopeBIP0084, 0,
		btcutil.Amount(1500), 1, false,
	)

	errAbortRename := errors.New("abort rename")
	err := walletdb.Update(store.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgr.NamespaceKey)

		scopedMgr, err := mgr.FetchScopedKeyManager(
			waddrmgr.KeyScopeBIP0084,
		)
		if err != nil {
			return err
		}

		err = scopedMgr.RenameAccount(ns, 0, "renamed")
		if err != nil {
			return err
		}

		return errAbortRename
	})
	require.ErrorIs(t, err, errAbortRename)

	// Act: list the UTXOs filtered by the committed account name.
	name := waddrmgr.DefaultAccountName
	scope := db.KeyScopeBIP0084
	utxos, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID:    0,
			Scope:       &scope,
			AccountName: &name,
		},
	)

	// Assert: the UTXO matches and carries the committed name.
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, outPoint, utxos[0].OutPoint)
	require.Equal(t, waddrmgr.DefaultAccountName, utxos[0].AccountName)
}

// TestListLeasedOutputsDropsSpentLeases verifies kvdb omits active leases once
// the leased outpoint is spent by an unmined wallet transaction.
func TestListLeasedOutputsDropsSpentLeases(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, dbConn)
	store := NewStore(dbConn, txStore, nil)
	outPoint := insertKnownCredit(
		t, dbConn, txStore, []byte{0x51}, 3000, 3,
	)

	_, err := store.LeaseOutput(
		t.Context(), db.LeaseOutputParams{
			WalletID: 0,
			ID:       db.LockID{4},
			OutPoint: outPoint,
			Duration: time.Hour,
		},
	)
	require.NoError(t, err)

	insertUnminedSpend(t, dbConn, txStore, outPoint)

	leases, err := store.ListLeasedOutputs(t.Context(), 0)
	require.NoError(t, err)
	require.Empty(t, leases)
}

// TestListUTXOsFiltersByConfirms verifies that kvdb.Store applies the
// confirmation filters before returning db-native UTXO rows. The
// account / scope / name filters are exercised end-to-end by the
// cross-backend itests under wallet/internal/db/itest, where real
// addrmgr fixtures populate the enrichment fields and the filter
// semantics can be asserted across pg, sqlite, and kvdb together.
func TestListUTXOsFiltersByConfirms(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(4000), 4,
		false,
	)
	creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(5000), 5,
		false,
	)
	creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(6000), 0,
		false,
	)

	minConfs := int32(1)

	utxos, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: 0,
			MinConfs: &minConfs,
		},
	)
	require.NoError(t, err)
	require.Len(t, utxos, 2)
}

// insertKnownCredit inserts one test credit and returns its outpoint.
func insertKnownCredit(t *testing.T, dbConn walletdb.DB, txStore *wtxmgr.Store,
	pkScript []byte, value int64, height int32) wire.OutPoint {

	t.Helper()

	txMsg := &wire.MsgTx{Version: 1}
	txMsg.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: [32]byte{1}},
	})
	txMsg.AddTxOut(&wire.TxOut{Value: value, PkScript: pkScript})

	received := time.Now().UTC()
	rec, err := wtxmgr.NewTxRecordFromMsgTx(txMsg, received)
	require.NoError(t, err)

	var block *wtxmgr.BlockMeta
	if height >= 0 {
		block = &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Height: height},
			Time:  received,
		}
	}

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return walletdb.ErrBucketNotFound
		}

		err := txStore.InsertTx(ns, rec, block)
		if err != nil {
			return fmt.Errorf("insert tx: %w", err)
		}

		err = txStore.AddCredit(ns, rec, block, 0, false)
		if err != nil {
			return fmt.Errorf("add credit: %w", err)
		}

		return nil
	})
	require.NoError(t, err)

	return wire.OutPoint{Hash: rec.Hash, Index: 0}
}

// insertUnminedSpend records an unmined wallet transaction that spends the
// given outpoint.
func insertUnminedSpend(t *testing.T, dbConn walletdb.DB,
	txStore *wtxmgr.Store, outPoint wire.OutPoint) {

	t.Helper()

	spendTx := &wire.MsgTx{Version: 1}
	spendTx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	spendTx.AddTxOut(&wire.TxOut{Value: 1, PkScript: []byte{0x51}})
	spendRec, err := wtxmgr.NewTxRecordFromMsgTx(spendTx, time.Now())
	require.NoError(t, err)

	err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		if ns == nil {
			return walletdb.ErrBucketNotFound
		}

		return txStore.InsertTx(ns, spendRec, nil)
	})
	require.NoError(t, err)
}

// TestBalanceRejectsAccountWithoutScope verifies that Balance enforces
// the BalanceParams contract: an Account filter requires a Scope filter to
// avoid cross-scope account-number collisions.
func TestBalanceRejectsAccountWithoutScope(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	store := NewStore(dbConn, nil, nil)

	acct := uint32(0)
	_, err := store.Balance(t.Context(), db.BalanceParams{
		Account: &acct,
	})
	require.ErrorIs(t, err, db.ErrBalanceParamsAccountWithoutScope)
}

// TestBalanceEmptyWallet verifies that Balance returns zero on a wallet
// with no UTXOs and a nil tx store.
func TestBalanceEmptyWallet(t *testing.T) {
	t.Parallel()

	dbConn, cleanup := newTestDB(t)
	t.Cleanup(cleanup)

	store := NewStore(dbConn, nil, nil)

	result, err := store.Balance(t.Context(), db.BalanceParams{})
	require.NoError(t, err)
	require.Zero(t, result.Total)
}

// TestListUTXOsExcludesImportedFromNumericAccountFilter verifies that kvdb
// matches SQL semantics for the db.ListUtxosQuery.Account filter: a numeric
// Account filter never selects imported UTXOs (those carry the legacy
// ImportedAddrAccount pseudo-account number, which has no numeric counterpart
// on SQL backends), while derived accounts remain selectable by number.
// Imported UTXOs stay reachable through (Scope, AccountName).
func TestListUTXOsExcludesImportedFromNumericAccountFilter(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScopeBIP0084

	// Arrange: one derived-account (account 0) UTXO and one imported-key
	// UTXO under the legacy ImportedAddrAccount pseudo-account.
	derivedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1000),
		balanceTestTipHeight, false,
	)
	importedPoint := creditImportedKeyAtHeight(
		t, store.db, mgr, txStore, scope, btcutil.Amount(2000),
		balanceTestTipHeight,
	)

	// A numeric Account filter set to the imported pseudo-account number
	// must select nothing: imported rows are not numerically addressable,
	// matching SQL's NULL account_number.
	importedAcct := uint32(waddrmgr.ImportedAddrAccount)
	utxos, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: 0,
			Scope:    &dbScope,
			Account:  &importedAcct,
		},
	)
	require.NoError(t, err)
	require.Empty(t, utxos)

	// A numeric Account filter for the derived account returns only the
	// derived UTXO; the imported UTXO is excluded.
	derivedAcct := uint32(0)
	utxos, err = store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: 0,
			Scope:    &dbScope,
			Account:  &derivedAcct,
		},
	)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, derivedPoint, utxos[0].OutPoint)

	// The imported UTXO remains selectable via (Scope, AccountName).
	importedName := waddrmgr.ImportedAddrAccountName
	utxos, err = store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID:    0,
			Scope:       &dbScope,
			AccountName: &importedName,
		},
	)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, importedPoint, utxos[0].OutPoint)
	require.NotNil(t, utxos[0].Spendable)
	require.True(t, *utxos[0].Spendable)
}

// TestListUTXOsExcludesWatchOnlyAccountFromNumericAccountFilter verifies that
// kvdb excludes a numberless imported xpub from the numeric Account filter
// despite its internal account number, while a declared imported number selects
// only its own UTXO; the numberless import remains reachable by name.
func TestListUTXOsExcludesWatchOnlyAccountFromNumericAccountFilter(
	t *testing.T) {

	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084
	dbScope := db.KeyScopeBIP0084

	// Arrange: Credit derived, numberless imported and declared imported
	// accounts with distinct outputs to expose incorrect numeric selection.
	importedName := "imported-xpub-list"
	importedAcct := createImportedXpubAccount(
		t, store, scope, importedName, 0xBE,
	)
	declaredAcct := createImportedXpubAccount(
		t, store, scope, "declared-xpub-list", 0xBF, 7,
	)
	declaredName := "declared-xpub-list"

	derivedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1000),
		balanceTestTipHeight, false,
	)
	importedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, importedAcct,
		btcutil.Amount(2000), balanceTestTipHeight, false,
	)
	declaredPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, declaredAcct,
		btcutil.Amount(3000), balanceTestTipHeight, false,
	)

	// Act: List each numeric selector, the unscoped import by name, and the
	// declared import by both number and name.
	importedUTXOs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: 0,
		Scope:    &dbScope,
		Account:  &importedAcct,
	})
	require.NoError(t, err)

	derivedAcct := uint32(0)
	derivedUTXOs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: 0,
		Scope:    &dbScope,
		Account:  &derivedAcct,
	})
	require.NoError(t, err)

	namedUTXOs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    0,
		Scope:       &dbScope,
		AccountName: &importedName,
	})
	require.NoError(t, err)
	declaredUTXOs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: 0,
		Scope:    &dbScope,
		Account:  &declaredAcct,
	})
	require.NoError(t, err)
	declaredNamedUTXOs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    0,
		Scope:       &dbScope,
		AccountName: &declaredName,
	})
	require.NoError(t, err)

	// Assert: Numeric selection is derived-only across both unscoped and
	// declared imports, while name filters retain watch-only UTXOs.
	require.Empty(t, importedUTXOs)
	require.Len(t, derivedUTXOs, 1)
	require.Equal(t, derivedPoint, derivedUTXOs[0].OutPoint)
	require.Len(t, namedUTXOs, 1)
	require.Equal(t, importedPoint, namedUTXOs[0].OutPoint)
	require.NotNil(t, namedUTXOs[0].Spendable)
	require.False(t, *namedUTXOs[0].Spendable)
	require.Empty(t, declaredUTXOs)
	require.Len(t, declaredNamedUTXOs, 1)
	require.Equal(t, declaredPoint, declaredNamedUTXOs[0].OutPoint)
}

// TestUTXOSpendabilityIgnoresLockState verifies that output custody follows the
// stored account type, so locking the manager neither makes a derived account's
// outputs unspendable nor an imported xpub account's outputs spendable.
func TestUTXOSpendabilityIgnoresLockState(t *testing.T) {
	t.Parallel()

	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	scope := waddrmgr.KeyScopeBIP0084

	// Arrange: credit a derived and an imported xpub account while
	// unlocked, then lock. A locked manager drops the derived account's
	// private key, which is the state that misclassified it.
	importedAcct := createImportedXpubAccount(
		t, store, scope, "imported-xpub-locked", 0xC0,
	)
	derivedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, 0, btcutil.Amount(1000),
		balanceTestTipHeight, false,
	)
	importedPoint := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, scope, importedAcct,
		btcutil.Amount(2000), balanceTestTipHeight, false,
	)
	require.NoError(t, mgr.Lock())

	// Act: read both outputs through the list and point readers, which
	// share the enrichment under test.
	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: 0,
	})
	require.NoError(t, err)

	derived, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: 0,
		OutPoint: derivedPoint,
	})
	require.NoError(t, err)

	// Assert: each output keeps the custody of the account that owns it.
	spendable := make(map[wire.OutPoint]bool, len(utxos))
	for _, utxo := range utxos {
		require.NotNil(t, utxo.Spendable, "%v", utxo.OutPoint)
		spendable[utxo.OutPoint] = *utxo.Spendable
	}

	require.Equal(t, map[wire.OutPoint]bool{
		derivedPoint:  true,
		importedPoint: false,
	}, spendable)
	require.NotNil(t, derived.Spendable)
	require.True(t, *derived.Spendable)
}

// createImportedXpubAccount creates an imported (watch-only) xpub account via
// CreateImportedAccount, which allocates an ordinary kvdb account number
// rather than the legacy ImportedAddrAccount pseudo-account. An optional number
// creates a depth-three key and declares its account path; without it, the
// public account remains numberless. The returned internal number lets fixtures
// credit either kind, and the seed byte keeps successive accounts distinct.
func createImportedXpubAccount(t *testing.T, store *Store,
	scope waddrmgr.KeyScope, name string, seedByte byte,
	number ...uint32) uint32 {

	t.Helper()

	// Retain supplied metadata through the optional Store input.
	fingerprint := uint32(0xDEADBEEF)

	seed := bytes.Repeat([]byte{seedByte}, hdkeychain.RecommendedSeedLen)
	master, err := hdkeychain.NewMaster(seed, &chaincfg.SimNetParams)
	require.NoError(t, err)

	// Declared imports require an account key at the requested hardened path;
	// existing numberless fixtures keep their original key and allocation.
	var accountNumber *uint32
	if len(number) > 0 {
		accountNumber = &number[0]
		for _, child := range []uint32{
			scope.Purpose, scope.Coin, *accountNumber,
		} {
			master, err = master.Derive(
				hdkeychain.HardenedKeyStart + child,
			)
			require.NoError(t, err)
		}
	}

	masterPub, err := master.Neuter()
	require.NoError(t, err)

	dbScope := db.KeyScope{Purpose: scope.Purpose, Coin: scope.Coin}

	_, err = store.CreateImportedAccount(t.Context(),
		db.CreateImportedAccountParams{
			AccountNumber:     accountNumber,
			Scope:             dbScope,
			Name:              name,
			MasterFingerprint: &fingerprint,
			PublicKey:         []byte(masterPub.String()),
		},
	)
	require.NoError(t, err)

	scopedMgr, err := store.addrStore.FetchScopedKeyManager(scope)
	require.NoError(t, err)

	var account uint32

	err = walletdb.View(store.db, func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)

		var inner error

		account, inner = scopedMgr.LookupAccount(ns, name)

		return inner
	})
	require.NoError(t, err)

	// These are HD account fixtures, so their native slot must differ from
	// the raw-import pseudo-account whose exclusion has separate coverage.
	require.NotEqual(t, uint32(waddrmgr.ImportedAddrAccount), account)

	return account
}

// TestUTXOConflictMetadata verifies native discovery retains contingent change
// while wallet and account safe sums exclude incompatible branches.
func TestUTXOConflictMetadata(t *testing.T) {
	t.Parallel()

	// Arrange: Reuse a real owned address and independent confirmed control.
	// Two attempts share a foreign input, and a child spends the first branch.
	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)
	funding := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, waddrmgr.KeyScopeBIP0084, 0,
		btcutil.Amount(1000), 1, false,
	)
	credit, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			OutPoint: funding,
		},
	)
	require.NoError(t, err)

	a := wire.NewMsgTx(wire.TxVersion)
	a.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: [32]byte{99}}, nil, nil))
	a.AddTxOut(wire.NewTxOut(6000, credit.PkScript))
	params := db.CreateTxParams{
		Tx:       a,
		Received: time.Now(),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}
	require.NoError(t, store.CreateTx(t.Context(), params))

	b := a.Copy()
	b.TxOut[0].Value = 5000
	params.Tx = b
	require.NoError(t, store.CreateTx(t.Context(), params))

	child := wire.NewMsgTx(wire.TxVersion)
	child.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: a.TxHash()}, nil, nil))
	child.AddTxOut(wire.NewTxOut(4000, credit.PkScript))
	params.Tx = child
	require.NoError(t, store.CreateTx(t.Context(), params))

	account := uint32(0)

	// Act: Read public discovery and both safe-balance projections from the
	// same unchanged history. The account walk formerly counted 9000 sats of
	// incompatible change as funds.
	outputs, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{})
	require.NoError(t, err)
	chosen, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			OutPoint: wire.OutPoint{Hash: child.TxHash()},
		},
	)
	require.NoError(t, err)
	balance, err := store.Balance(t.Context(), db.BalanceParams{})
	require.NoError(t, err)
	info, err := store.GetAccount(
		t.Context(), db.GetAccountQuery{
			Scope:         db.KeyScopeBIP0084,
			AccountNumber: &account,
		},
	)
	require.NoError(t, err)

	// Assert: Both incompatible leaf credits remain discoverable, including
	// inherited conflict metadata, but only the independent control is safe.
	flags := make(map[wire.OutPoint]bool, len(outputs))
	for i := range outputs {
		flags[outputs[i].OutPoint] = outputs[i].HasConflictingTx
	}

	require.Equal(
		t, map[wire.OutPoint]bool{
			funding:                false,
			{Hash: b.TxHash()}:     true,
			{Hash: child.TxHash()}: true,
		}, flags,
	)
	require.True(t, chosen.HasConflictingTx)
	require.Equal(t, btcutil.Amount(1000), balance.Total)
	require.Equal(t, btcutil.Amount(1000), info.ConfirmedBalance)
	require.Zero(t, info.UnconfirmedBalance)
}

// TestListUTXOsExactOwnerStableAcrossScopes verifies that when a locally
// controlled purpose-1017 derived account and a lower-purpose BIP84 watch-only
// import own the exact same P2WPKH script, repeated UTXO, address, balance,
// and account-total reads stably select the locally spendable owner.
func TestListUTXOsExactOwnerStableAcrossScopes(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a local P2WPKH key under purpose 1017, import the
	// same public key as a watch-only BIP84 WitnessPubKey, and fund it via
	// the existing unmined credit helper.
	store, _, txStore, derived := newPurpose1017DerivedFixture(t)

	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			AddressType:  db.WitnessPubKey,
			ScriptPubKey: derived.ScriptPubKey,
			PubKey:       derived.PubKey,
		},
	)
	require.NoError(t, err)

	const creditAmount = int64(15_000)

	insertKnownCredit(
		t, store.db, txStore, derived.ScriptPubKey, creditAmount, -1,
	)

	winningScope := db.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}
	losingScope := db.KeyScopeBIP0084

	// Repeat reads across 32 iterations to cover Go's unordered scope map.
	const iterations = 32

	for range iterations {
		// Act: Read unspent UTXOs, single/batch address info, scoped
		// balances, and scoped account totals through the KVDB store.
		utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{})
		require.NoError(t, err)

		gotAddr, err := store.GetAddress(
			t.Context(), db.GetAddressQuery{
				ScriptPubKey: derived.ScriptPubKey,
			},
		)
		require.NoError(t, err)

		owned, err := store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{
				ScriptPubKeys: [][]byte{derived.ScriptPubKey},
			},
		)
		require.NoError(t, err)

		winBal, err := store.Balance(t.Context(), db.BalanceParams{
			Scope: &winningScope,
		})
		require.NoError(t, err)

		loseBal, err := store.Balance(t.Context(), db.BalanceParams{
			Scope: &losingScope,
		})
		require.NoError(t, err)

		winAccts, err := store.ListAccounts(
			t.Context(), db.ListAccountsQuery{
				Scope: &winningScope,
			},
		)
		require.NoError(t, err)

		loseAccts, err := store.ListAccounts(
			t.Context(), db.ListAccountsQuery{
				Scope: &losingScope,
			},
		)
		require.NoError(t, err)

		// Assert: Local custody beats the equally exact watch-only row
		// across UTXO, address, balance, and account-listing reads.
		require.Len(t, utxos, 1)
		require.Equal(t, savingsAccountName, utxos[0].AccountName)
		require.Equal(t, winningScope, utxos[0].KeyScope)
		require.NotNil(t, utxos[0].Spendable)
		require.True(t, *utxos[0].Spendable)

		require.Equal(t, savingsAccountName, gotAddr.AccountName)
		require.Equal(t, winningScope, gotAddr.KeyScope)
		require.Equal(t, db.WitnessPubKey, gotAddr.AddrType)
		require.False(t, gotAddr.IsWatchOnly)

		require.Len(t, owned, 1)
		resolved := owned[string(derived.ScriptPubKey)]
		require.NotNil(t, resolved)
		require.Equal(t, savingsAccountName, resolved.AccountName)
		require.Equal(t, winningScope, resolved.KeyScope)
		require.Equal(t, db.WitnessPubKey, resolved.AddrType)
		require.False(t, resolved.IsWatchOnly)

		require.Equal(t, btcutil.Amount(creditAmount), winBal.Total)
		require.Zero(t, loseBal.Total)

		require.Len(t, winAccts, 1)
		require.Equal(t, savingsAccountName, winAccts[0].AccountName)
		require.Equal(
			t, btcutil.Amount(creditAmount),
			winAccts[0].UnconfirmedBalance,
		)
		require.Zero(t, winAccts[0].ConfirmedBalance)

		for _, acct := range loseAccts {
			require.Zero(t, acct.ConfirmedBalance)
			require.Zero(t, acct.UnconfirmedBalance)
		}
	}
}

// TestGetUtxoExactWatchOnlyImportNotSpendable verifies that when an exact
// BIP44 watch-only P2PKH import wins attribution over a P2WPKH alias of the
// same key, GetUtxo, GetAddress, ResolveOwnedAddresses, Balance, and
// ListAccounts agree on per-row watch-only custody and account attribution.
func TestGetUtxoExactWatchOnlyImportNotSpendable(t *testing.T) {
	t.Parallel()

	// Arrange: Derive a local purpose-1017 P2WPKH key, import its public
	// key as a watch-only BIP44 P2PKH address, and fund the P2PKH script.
	store, mgr, txStore, derived := newPurpose1017DerivedFixture(t)

	p2pkhAddr, err := address.NewAddressPubKeyHash(
		address.Hash160(derived.PubKey), mgr.ChainParams(),
	)
	require.NoError(t, err)

	p2pkhScript, err := txscript.PayToAddrScript(p2pkhAddr)
	require.NoError(t, err)

	_, err = store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			AddressType:  db.PubKeyHash,
			ScriptPubKey: p2pkhScript,
			PubKey:       derived.PubKey,
		},
	)
	require.NoError(t, err)

	const creditAmount = int64(12_000)

	outPoint := insertKnownCredit(
		t, store.db, txStore, p2pkhScript, creditAmount, -1,
	)

	winningScope := db.KeyScopeBIP0044
	losingScope := db.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}

	// Repeat reads across 32 iterations to cover Go's unordered scope map.
	const iterations = 32

	for range iterations {
		// Act: Read the credited P2PKH output through GetUtxo,
		// GetAddress, ResolveOwnedAddresses, scoped Balance, and
		// losing-scope ListAccounts.
		utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
			OutPoint: outPoint,
		})
		require.NoError(t, err)

		gotAddr, err := store.GetAddress(
			t.Context(), db.GetAddressQuery{
				ScriptPubKey: p2pkhScript,
			},
		)
		require.NoError(t, err)

		owned, err := store.ResolveOwnedAddresses(
			t.Context(), db.ResolveOwnedAddressesQuery{
				ScriptPubKeys: [][]byte{p2pkhScript},
			},
		)
		require.NoError(t, err)

		winBal, err := store.Balance(t.Context(), db.BalanceParams{
			Scope: &winningScope,
		})
		require.NoError(t, err)

		loseBal, err := store.Balance(t.Context(), db.BalanceParams{
			Scope: &losingScope,
		})
		require.NoError(t, err)

		loseAccts, err := store.ListAccounts(
			t.Context(), db.ListAccountsQuery{
				Scope: &losingScope,
			},
		)
		require.NoError(t, err)

		// Assert: Exact-script attribution selects the BIP44 watch-only
		// import with Spendable == false, IsWatchOnly == true, and zero
		// balance on the losing purpose-1017 derived account.
		require.Equal(
			t, db.DefaultImportedAccountName, utxo.AccountName,
		)
		require.Equal(t, winningScope, utxo.KeyScope)
		require.Equal(t, db.PubKeyHash, utxo.AddrType)
		require.NotNil(t, utxo.Spendable)
		require.False(t, *utxo.Spendable)

		require.Equal(
			t, db.DefaultImportedAccountName, gotAddr.AccountName,
		)
		require.Equal(t, winningScope, gotAddr.KeyScope)
		require.Equal(t, db.PubKeyHash, gotAddr.AddrType)
		require.True(t, gotAddr.IsWatchOnly)

		require.Len(t, owned, 1)
		resolved := owned[string(p2pkhScript)]
		require.NotNil(t, resolved)
		require.Equal(
			t, db.DefaultImportedAccountName, resolved.AccountName,
		)
		require.Equal(t, winningScope, resolved.KeyScope)
		require.Equal(t, db.PubKeyHash, resolved.AddrType)
		require.True(t, resolved.IsWatchOnly)

		require.Equal(t, btcutil.Amount(creditAmount), winBal.Total)
		require.Zero(t, loseBal.Total)

		require.Len(t, loseAccts, 1)
		require.Equal(t, savingsAccountName, loseAccts[0].AccountName)
		require.Zero(t, loseAccts[0].ConfirmedBalance)
		require.Zero(t, loseAccts[0].UnconfirmedBalance)
	}
}

// TestGetUtxoCustodyCapturedUnderReadLock verifies that GetUtxo reuses custody
// captured under ForEachAddressOwner's read lock even when
// ConvertToWatchingOnly clears cached privKeyEncrypted immediately after
// enumeration releases the read lock.
func TestGetUtxoCustodyCapturedUnderReadLock(t *testing.T) {
	t.Parallel()

	// Arrange: Import a real BIP44 private key, fund its P2PKH output via
	// insertKnownCredit, and hook ForEachAddressOwner to convert the
	// manager to watch-only right after read-locked enumeration finishes.
	acctStore, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, acctStore.db)
	pkScript := importTestPrivKey(
		t, acctStore.db, mgr, waddrmgr.KeyScopeBIP0044,
	)
	outPoint := insertKnownCredit(
		t, acctStore.db, txStore, pkScript, 11_000, -1,
	)
	resolver, rwTx := newPostEnumWatchOnlyAddrStore(t, acctStore.db, mgr)
	store := NewStore(acctStore.db, txStore, resolver)

	// Act: Fetch the funded imported UTXO through GetUtxo, then commit the
	// conversion write transaction once the Bolt view has closed.
	utxo, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			OutPoint: outPoint,
		},
	)
	commitErr := rwTx.Commit()

	// Assert: Conversion completed before enrichCredit ran, yet GetUtxo
	// reports Spendable == true from custody captured under the read lock.
	require.NoError(t, err)
	require.NoError(t, commitErr)
	require.True(t, mgr.WatchOnly())
	require.NotNil(t, utxo)
	require.Equal(t, outPoint, utxo.OutPoint)
	require.Equal(t, db.DefaultImportedAccountName, utxo.AccountName)
	require.NotNil(t, utxo.Spendable)
	require.True(t, *utxo.Spendable)
}

// newPurpose1017DerivedFixture creates a KVDB store with one locally
// controlled P2WPKH address under purpose 1017 (higher than BIP84's 84) and
// returns its underlying wtxmgr.Store so callers reuse insertKnownCredit.
func newPurpose1017DerivedFixture(t *testing.T) (*Store, *waddrmgr.Manager,
	*wtxmgr.Store, *db.AddressInfo) {

	t.Helper()

	acctStore, mgr, cleanup := newAccountStoreFixture(t)
	t.Cleanup(cleanup)

	txStore := newTxStore(t, acctStore.db)
	store := NewStore(acctStore.db, txStore, mgr)
	customScope := db.KeyScope{
		Purpose: 1017,
		Coin:    1,
	}
	schema := db.ScopeAddrSchema{
		ExternalAddrType: db.WitnessPubKey,
		InternalAddrType: db.WitnessPubKey,
	}
	acctNum := uint32(0)

	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			Scope:         customScope,
			Name:          savingsAccountName,
			AddrSchema:    &schema,
			AccountNumber: &acctNum,
		}, kvdbDeriveFnFixture(t, mgr),
	)
	require.NoError(t, err)

	derived, err := store.NewDerivedAddress(
		t.Context(), db.NewDerivedAddressParams{
			Scope:       customScope,
			AccountName: savingsAccountName,
		},
	)
	require.NoError(t, err)

	return store, mgr, txStore, derived
}

// TestGetUtxosMatchesGetUtxo verifies that the batched read answers every
// outpoint exactly as GetUtxo does, in query order, including the conflict
// metadata it now derives once per call rather than once per unmined credit.
// Outpoints GetUtxo reports as not found must come back as nil entries.
func TestGetUtxosMatchesGetUtxo(t *testing.T) {
	t.Parallel()

	// Arrange: A confirmed credit, two unmined attempts that share a foreign
	// input, a child that spends the first attempt, and an independent
	// unmined credit that conflicts with nothing.
	store, mgr, txStore, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)
	funding := creditAccountAddressAtHeight(
		t, store.db, mgr, txStore, waddrmgr.KeyScopeBIP0084, 0,
		btcutil.Amount(1000), 1, false,
	)
	credit, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{OutPoint: funding},
	)
	require.NoError(t, err)

	a := wire.NewMsgTx(wire.TxVersion)
	a.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: [32]byte{99}}, nil, nil))
	a.AddTxOut(wire.NewTxOut(6000, credit.PkScript))
	params := db.CreateTxParams{
		Tx:       a,
		Received: time.Now(),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}
	require.NoError(t, store.CreateTx(t.Context(), params))

	b := a.Copy()
	b.TxOut[0].Value = 5000
	params.Tx = b
	require.NoError(t, store.CreateTx(t.Context(), params))

	child := wire.NewMsgTx(wire.TxVersion)
	child.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: a.TxHash()}, nil, nil))
	child.AddTxOut(wire.NewTxOut(4000, credit.PkScript))
	params.Tx = child
	require.NoError(t, store.CreateTx(t.Context(), params))

	independent := wire.NewMsgTx(wire.TxVersion)
	independent.AddTxIn(
		wire.NewTxIn(&wire.OutPoint{Hash: [32]byte{98}}, nil, nil),
	)
	independent.AddTxOut(wire.NewTxOut(3000, credit.PkScript))
	params.Tx = independent
	require.NoError(t, store.CreateTx(t.Context(), params))

	// Lease the confirmed credit so the comparison also covers IsLocked,
	// the verdict explicit coin selection rejects a leased outpoint on.
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		ID:       db.LockID{1},
		OutPoint: funding,
		Duration: time.Minute,
	})
	require.NoError(t, err)

	// The query mixes current, spent and unknown outpoints and repeats one,
	// so the result must follow query order rather than store order.
	query := []wire.OutPoint{
		{Hash: child.TxHash()},
		{Hash: [32]byte{7}},
		funding,
		{Hash: a.TxHash()},
		{Hash: independent.TxHash()},
		{Hash: b.TxHash()},
		funding,
	}

	// Act: Resolve the whole list in one call.
	got, err := store.GetUtxos(
		t.Context(), db.GetUtxosQuery{OutPoints: query},
	)

	// Assert: Each entry equals the point read of its outpoint.
	require.NoError(t, err)
	require.Len(t, got, len(query))

	for i, outPoint := range query {
		want, err := store.GetUtxo(
			t.Context(), db.GetUtxoQuery{OutPoint: outPoint},
		)
		if errors.Is(err, db.ErrUtxoNotFound) {
			require.Nil(t, got[i], "outpoint %v", outPoint)

			continue
		}

		require.NoError(t, err)
		require.Equal(t, want, got[i], "outpoint %v", outPoint)
	}

	// The scenario must exercise every outcome the comparison relies on.
	require.Nil(t, got[1])
	require.Nil(t, got[3])
	require.True(t, got[0].HasConflictingTx)
	require.True(t, got[5].HasConflictingTx)
	require.False(t, got[2].HasConflictingTx)
	require.False(t, got[4].HasConflictingTx)
	require.True(t, got[2].IsLocked)
	require.True(t, got[6].IsLocked)
	require.False(t, got[4].IsLocked)
}

// TestGetUtxosEmpty verifies that an empty query returns an empty result
// rather than an error.
func TestGetUtxosEmpty(t *testing.T) {
	t.Parallel()

	store, _, _, cleanup := newCreditedFixture(t)
	t.Cleanup(cleanup)

	got, err := store.GetUtxos(t.Context(), db.GetUtxosQuery{})
	require.NoError(t, err)
	require.Empty(t, got)
}
