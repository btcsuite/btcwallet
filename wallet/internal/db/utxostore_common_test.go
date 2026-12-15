package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestBuildOutPoint verifies the common hash/index conversion shared by both
// SQL backends when building a valid public outpoint.
//
// Scenario:
// - One normalized outpoint row is read back from the store.
// Setup:
// - Build a valid transaction hash.
// Action:
// - Convert the normalized hash/index pair into a wire.OutPoint.
// Assertions:
// - The public outpoint preserves the original hash and output index.
func TestBuildOutPoint(t *testing.T) {
	t.Parallel()

	// Scenario: One normalized outpoint row is read back from the store.
	// Setup: Build a valid transaction hash.
	hash := chainhash.Hash{1, 2, 3}

	// Act: Build the public outpoint from normalized DB fields.
	outPoint, err := buildOutPoint(hash[:], 7)

	// Assert: The helper preserves the hash and output index.
	require.NoError(t, err)
	require.Equal(t, hash, outPoint.Hash)
	require.Equal(t, uint32(7), outPoint.Index)
}

// TestBuildOutPoint_InvalidHash verifies that buildOutPoint rejects malformed
// hash bytes.
//
// Scenario:
// - A normalized outpoint row carries malformed hash bytes.
// Setup:
// - Use a short hash payload.
// Action:
// - Attempt to convert the malformed row into a wire.OutPoint.
// Assertions:
// - The helper returns an error instead of building a partial outpoint.
func TestBuildOutPoint_InvalidHash(t *testing.T) {
	t.Parallel()

	// Scenario: A normalized outpoint row carries invalid hash bytes.
	// Setup: Use a malformed hash payload.
	malformedHash := []byte{1, 2, 3}

	// Act: Attempt to build the public outpoint.
	_, err := buildOutPoint(malformedHash, 0)

	// Assert: The helper rejects the malformed hash.
	require.Error(t, err)
}

// TestBuildUtxoInfo_Confirmed verifies that BuildUtxoInfo preserves confirmed
// UTXO metadata.
//
// Scenario:
// - One confirmed UTXO row is read back from the store.
// Setup:
// - Build a valid hash and confirmed block height.
// Action:
// - Convert the normalized row into a public UtxoInfo value.
// Assertions:
// - The mined height and outpoint metadata are preserved.
func TestBuildUtxoInfo_Confirmed(t *testing.T) {
	t.Parallel()

	// Scenario: One confirmed UTXO row is read back from the store.
	// Setup: Build a valid hash and confirmed block height.
	hash := chainhash.Hash{9}
	confirmedHeight := uint32(33)

	// Act: Build the public UTXO view for the confirmed row.
	confirmed, err := BuildUtxoInfo(
		hash[:], 1, 1234, []byte{0x51}, time.Unix(111, 0), true,
		&confirmedHeight,
	)

	// Assert: The helper preserves the mined height and outpoint metadata.
	require.NoError(t, err)
	require.Equal(t, confirmedHeight, confirmed.Height)
	require.Equal(t, hash, confirmed.OutPoint.Hash)
	require.Equal(t, uint32(1), confirmed.OutPoint.Index)
}

// TestBuildUtxoInfo_Unconfirmed verifies that BuildUtxoInfo maps unconfirmed
// rows to the public unmined sentinel.
//
// Scenario:
// - One unconfirmed UTXO row is read back from the store.
// Setup:
// - Build a valid hash with no block height.
// Action:
// - Convert the normalized row into a public UtxoInfo value.
// Assertions:
//   - The missing height maps to UnminedHeight and the timestamp is stored in
//     UTC.
func TestBuildUtxoInfo_Unconfirmed(t *testing.T) {
	t.Parallel()

	// Scenario: One unconfirmed UTXO row is read back from the store.
	// Setup: Build a valid hash with no block height.
	hash := chainhash.Hash{9}

	// Act: Build the public UTXO view for the unconfirmed row.
	unconfirmed, err := BuildUtxoInfo(
		hash[:], 2, 5678, []byte{0x52}, time.Unix(222, 0), false, nil,
	)

	// Assert: The helper maps the missing height to UnminedHeight and stores
	// timestamps in UTC.
	require.NoError(t, err)
	require.Equal(t, UnminedHeight, unconfirmed.Height)
	require.Equal(t, time.UTC, unconfirmed.Received.Location())
}

// TestBuildLeasedOutput verifies the common conversion used by both SQL
// backends when surfacing one valid active lease.
//
// Scenario:
// - One active lease row is read back from the store.
// Setup:
// - Build a valid hash and 32-byte lock ID.
// Action:
// - Convert the normalized row into a public LeasedOutput value.
// Assertions:
// - The outpoint, lock ID, and UTC expiration are preserved.
func TestBuildLeasedOutput(t *testing.T) {
	t.Parallel()

	// Scenario: One active lease row is read back from the store.
	// Setup: Build a valid hash and 32-byte lock ID.
	hash := chainhash.Hash{4, 5, 6}
	lockID := make([]byte, 32)
	lockID[0] = 7

	// Act: Build the public leased-output view.
	lease, err := BuildLeasedOutput(
		hash[:], 9, lockID, time.Unix(333, 0).In(time.FixedZone("X", 3600)),
	)

	// Assert: The helper preserves the outpoint, lock ID, and UTC expiration.
	require.NoError(t, err)
	require.Equal(t, hash, lease.OutPoint.Hash)
	require.Equal(t, uint32(9), lease.OutPoint.Index)
	require.Equal(t, byte(7), lease.LockID[0])
	require.Equal(t, time.UTC, lease.Expiration.Location())
	require.False(t, lease.NoExpiry)
}

// TestBuildLeasedOutputNoExpiry verifies that a lease row without expiration
// is reported as a lease without expiry.
func TestBuildLeasedOutputNoExpiry(t *testing.T) {
	t.Parallel()

	// Arrange: Build a valid hash and lock ID.
	hash := chainhash.Hash{4, 5, 6}
	lockID := make([]byte, 32)

	// Act: Build the view from a NULL expiration, scanned as the zero time.
	lease, err := BuildLeasedOutput(hash[:], 9, lockID, time.Time{})

	// Assert: The lease has no expiry and a zero expiration.
	require.NoError(t, err)
	require.True(t, lease.NoExpiry)
	require.True(t, lease.Expiration.IsZero())
}

// TestBuildLeasedOutput_InvalidLockID verifies that BuildLeasedOutput rejects
// malformed lock IDs.
//
// Scenario:
// - A lease row carries an invalid lock ID payload.
// Setup:
// - Build a valid hash with a short lock ID.
// Action:
// - Attempt to convert the malformed row into a public LeasedOutput value.
// Assertions:
// - The helper returns errInvalidLockID.
func TestBuildLeasedOutput_InvalidLockID(t *testing.T) {
	t.Parallel()

	// Scenario: A lease row carries an invalid lock ID payload.
	// Setup: Build a valid hash with a short lock ID.
	hash := chainhash.Hash{4, 5, 6}
	shortLockID := []byte{1, 2, 3}

	// Act: Attempt to build the public leased-output view.
	_, err := BuildLeasedOutput(hash[:], 0, shortLockID, time.Now())

	// Assert: The helper returns the invalid-lock-ID sentinel.
	require.ErrorIs(t, err, errInvalidLockID)
}

// TestLeaseOutputWithOps verifies that the shared LeaseOutput helper returns
// the leased outpoint when the backend Acquire step succeeds.
func TestLeaseOutputWithOps(t *testing.T) {
	t.Parallel()

	// Arrange: Build one valid lease request and one successful stub adapter.
	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		Duration: time.Minute,
	}
	acquireExpiration := time.Unix(333, 0).In(time.FixedZone("X", 3600))
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	nowMatcher := mock.AnythingOfType("time.Time")
	ops.On("Acquire", mock.Anything, params, nowMatcher, nowMatcher).Return(
		acquireExpiration, nil).Once()

	// Act: Run the shared LeaseOutput flow.
	lease, err := LeaseOutputWithOps(context.Background(), params, ops)

	// Assert: The helper returns the leased outpoint and UTC expiration.
	require.NoError(t, err)
	require.Equal(t, params.OutPoint, lease.OutPoint)
	require.Equal(t, LockID(params.ID), lease.LockID)
	require.Equal(t, time.UTC, lease.Expiration.Location())
}

// TestLeaseOutputWithOpsRejectsNonPositiveDuration verifies that the shared
// LeaseOutput helper rejects an already-expired lease request up front.
func TestLeaseOutputWithOpsRejectsNonPositiveDuration(t *testing.T) {
	t.Parallel()

	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		Duration: 0,
	}
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	_, err := LeaseOutputWithOps(context.Background(), params, ops)
	require.ErrorIs(t, err, ErrInvalidParam)
	ops.AssertNotCalled(t, "Acquire", mock.Anything, mock.Anything,
		mock.Anything, mock.Anything)
}

// TestLeaseOutputWithOpsNoExpiry verifies that the shared LeaseOutput helper
// requests a zero expiration for a lease without expiry and reports the stored
// expiration.
func TestLeaseOutputWithOpsNoExpiry(t *testing.T) {
	t.Parallel()

	// Arrange: Request a lease without expiry.
	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		NoExpiry: true,
	}
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	nowMatcher := mock.AnythingOfType("time.Time")
	ops.On("Acquire", mock.Anything, params, nowMatcher, time.Time{}).Return(
		time.Time{}, nil).Once()

	// Act: Run the shared LeaseOutput flow.
	lease, err := LeaseOutputWithOps(context.Background(), params, ops)

	// Assert: The lease has no expiry.
	require.NoError(t, err)
	require.True(t, lease.NoExpiry)
	require.True(t, lease.Expiration.IsZero())
}

// TestLeaseOutputWithOpsRejectsNoExpiryDuration verifies that the shared
// LeaseOutput helper rejects a lease without expiry that also has a duration.
func TestLeaseOutputWithOpsRejectsNoExpiryDuration(t *testing.T) {
	t.Parallel()

	// Arrange: Request a lease without expiry that also has a duration.
	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		Duration: time.Minute,
		NoExpiry: true,
	}
	ops := &mockLeaseOutputOps{}

	// Act: Run the shared LeaseOutput flow.
	_, err := LeaseOutputWithOps(context.Background(), params, ops)

	// Assert: The request is rejected before any write.
	require.ErrorIs(t, err, ErrInvalidParam)
	ops.AssertNotCalled(t, "Acquire", mock.Anything, mock.Anything,
		mock.Anything, mock.Anything)
}

// TestLeaseOutputWithOpsMissingUtxo verifies that the shared LeaseOutput helper
// maps a no-row Acquire and missing outpoint lookup to ErrUtxoNotFound.
func TestLeaseOutputWithOpsMissingUtxo(t *testing.T) {
	t.Parallel()

	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		Duration: time.Minute,
	}
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	nowMatcher := mock.AnythingOfType("time.Time")
	ops.On("Acquire", mock.Anything, params, nowMatcher, nowMatcher).Return(
		time.Time{}, ErrLeaseOutputNoRow).Once()

	ops.On("HasUtxo", mock.Anything, params).Return(false, nil).Once()

	_, err := LeaseOutputWithOps(context.Background(), params, ops)
	require.ErrorIs(t, err, ErrUtxoNotFound)
}

// TestLeaseOutputWithOpsAlreadyLeased verifies that the shared LeaseOutput
// helper maps a no-row Acquire and existing outpoint to ErrOutputAlreadyLeased.
func TestLeaseOutputWithOpsAlreadyLeased(t *testing.T) {
	t.Parallel()

	params := LeaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       LockID{7},
		Duration: time.Minute,
	}
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	nowMatcher := mock.AnythingOfType("time.Time")
	ops.On("Acquire", mock.Anything, params, nowMatcher, nowMatcher).Return(
		time.Time{}, ErrLeaseOutputNoRow).Once()

	ops.On("HasUtxo", mock.Anything, params).Return(true, nil).Once()

	_, err := LeaseOutputWithOps(context.Background(), params, ops)
	require.ErrorIs(t, err, ErrOutputAlreadyLeased)
}

// TestLeaseOutputsWithOps verifies that the shared LeaseOutputs helper leases
// every outpoint under one ID anchored to one timestamp, acquires rows in
// canonical outpoint order so overlapping concurrent sets cannot deadlock, and
// still returns the leases in request order.
func TestLeaseOutputsWithOps(t *testing.T) {
	t.Parallel()

	// Arrange: Build a request whose order differs from canonical order in
	// both the hash and the index, and record the outpoint, now, and expiry
	// each Acquire receives.
	low := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 9}
	first := testLeaseOutPoint()
	second := wire.OutPoint{Hash: first.Hash, Index: first.Index + 1}
	params := LeaseOutputsParams{
		WalletID:  5,
		ID:        LockID{7},
		OutPoints: []wire.OutPoint{second, low, first},
		Duration:  time.Minute,
	}
	ops := &mockLeaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	var (
		acquired       []wire.OutPoint
		nows, expiries []time.Time
	)

	record := func(args mock.Arguments) {
		single, ok := args.Get(1).(LeaseOutputParams)
		require.True(t, ok)

		now, ok := args.Get(2).(time.Time)
		require.True(t, ok)

		expiresAt, ok := args.Get(3).(time.Time)
		require.True(t, ok)

		acquired = append(acquired, single.OutPoint)
		nows = append(nows, now)
		expiries = append(expiries, expiresAt)
	}

	nowMatcher := mock.AnythingOfType("time.Time")
	for _, outPoint := range params.OutPoints {
		single := LeaseOutputParams{
			WalletID: params.WalletID,
			ID:       params.ID,
			OutPoint: outPoint,
			Duration: params.Duration,
		}
		ops.On("Acquire", mock.Anything, single, nowMatcher, nowMatcher).
			Run(record).Return(time.Unix(333, 0), nil).Once()
	}

	// Act: Run the shared LeaseOutputs flow.
	leases, err := LeaseOutputsWithOps(context.Background(), params, ops)

	// Assert: Rows were written in canonical order, the leases come back
	// in request order under the shared ID, and every write used the same
	// now and the same expiry.
	require.NoError(t, err)
	require.Equal(t, []wire.OutPoint{low, first, second}, acquired)
	require.Len(t, leases, 3)
	require.Equal(t, second, leases[0].OutPoint)
	require.Equal(t, low, leases[1].OutPoint)
	require.Equal(t, first, leases[2].OutPoint)

	for _, lease := range leases {
		require.Equal(t, LockID{7}, lease.LockID)
	}

	require.Equal(t, nows[0], nows[1])
	require.Equal(t, nows[0], nows[2])
	require.Equal(t, expiries[0], expiries[2])
	require.Equal(t, nows[0].Add(time.Minute), expiries[0])
}

// TestLeaseOutputsWithOpsStopsAtFirstFailure verifies that the shared
// LeaseOutputs helper classifies the first failing outpoint and attempts no
// later write, leaving rollback of earlier writes to the caller's transaction.
func TestLeaseOutputsWithOpsStopsAtFirstFailure(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		hasUtxo   bool
		expectErr error
	}{
		{
			name:      "conflicting lease",
			hasUtxo:   true,
			expectErr: ErrOutputAlreadyLeased,
		},
		{
			name:      "missing utxo",
			hasUtxo:   false,
			expectErr: ErrUtxoNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Lease three outpoints where the first write
			// succeeds and the second finds no leasable row. The
			// third outpoint has no expectation, so writing it
			// would fail the mock.
			first := testLeaseOutPoint()
			second := wire.OutPoint{
				Hash: first.Hash, Index: first.Index + 1,
			}
			third := wire.OutPoint{
				Hash: first.Hash, Index: first.Index + 2,
			}
			params := LeaseOutputsParams{
				WalletID:  5,
				ID:        LockID{7},
				OutPoints: []wire.OutPoint{first, second, third},
				Duration:  time.Minute,
			}
			single := func(op wire.OutPoint) LeaseOutputParams {
				return LeaseOutputParams{
					WalletID: params.WalletID,
					ID:       params.ID,
					OutPoint: op,
					Duration: params.Duration,
				}
			}
			ops := &mockLeaseOutputOps{}
			t.Cleanup(func() {
				ops.AssertExpectations(t)
			})

			nowMatcher := mock.AnythingOfType("time.Time")
			ops.On("Acquire", mock.Anything, single(first), nowMatcher,
				nowMatcher).Return(time.Unix(333, 0), nil).Once()
			ops.On("Acquire", mock.Anything, single(second),
				nowMatcher, nowMatcher).Return(
				time.Time{}, ErrLeaseOutputNoRow).Once()
			ops.On("HasUtxo", mock.Anything, single(second)).Return(
				tc.hasUtxo, nil).Once()

			// Act: Run the shared LeaseOutputs flow.
			leases, err := LeaseOutputsWithOps(
				context.Background(), params, ops,
			)

			// Assert: The second outpoint's classification is
			// returned with no leases, and the third is never
			// written.
			require.ErrorIs(t, err, tc.expectErr)
			require.Nil(t, leases)
		})
	}
}

// TestLeaseOutputsParamsValidate verifies that set requests no backend can
// honor are rejected before any write.
func TestLeaseOutputsParamsValidate(t *testing.T) {
	t.Parallel()

	outPoint := testLeaseOutPoint()
	testCases := []struct {
		name   string
		params LeaseOutputsParams
	}{
		{
			name: "non-positive duration",
			params: LeaseOutputsParams{
				OutPoints: []wire.OutPoint{outPoint},
			},
		},
		{
			name: "no expiry with duration",
			params: LeaseOutputsParams{
				OutPoints: []wire.OutPoint{outPoint},
				Duration:  time.Minute,
				NoExpiry:  true,
			},
		},
		{
			name: "empty set",
			params: LeaseOutputsParams{
				Duration: time.Minute,
			},
		},
		{
			name: "duplicate outpoint",
			params: LeaseOutputsParams{
				OutPoints: []wire.OutPoint{outPoint, outPoint},
				Duration:  time.Minute,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Use an adapter with no expectations so any
			// write attempt fails the mock.
			ops := &mockLeaseOutputOps{}

			// Act: Validate directly and through the shared flow.
			validateErr := tc.params.Validate()
			_, flowErr := LeaseOutputsWithOps(
				context.Background(), tc.params, ops,
			)

			// Assert: Both reject the request as an invalid param.
			require.ErrorIs(t, validateErr, ErrInvalidParam)
			require.ErrorIs(t, flowErr, ErrInvalidParam)
			ops.AssertExpectations(t)
		})
	}
}

// TestReleaseOutputWithOps verifies that the shared ReleaseOutput helper
// returns nil when the backend delete removes the matching lease row.
func TestReleaseOutputWithOps(t *testing.T) {
	t.Parallel()

	// Arrange: Build one valid Release request and one successful stub adapter.
	params := ReleaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       [32]byte{9},
	}
	ops := &mockReleaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("LookupUtxoID", mock.Anything, params).Return(int64(11), nil).Once()

	ops.On("Release", mock.Anything, uint32(5), int64(11), [32]byte{9}).Return(
		int64(1), nil).Once()

	// Act: Run the shared ReleaseOutput flow.
	err := ReleaseOutputWithOps(context.Background(), params, ops)

	// Assert: The helper stops after the successful delete path.
	require.NoError(t, err)
}

// TestReleaseOutputWithOpsMissingUtxo verifies that the shared ReleaseOutput
// helper maps a missing current outpoint to ErrUtxoNotFound.
func TestReleaseOutputWithOpsMissingUtxo(t *testing.T) {
	t.Parallel()

	params := ReleaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       [32]byte{9},
	}
	ops := &mockReleaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("LookupUtxoID", mock.Anything, params).Return(
		int64(0), ErrReleaseOutputUtxoNotFound).Once()

	err := ReleaseOutputWithOps(context.Background(), params, ops)
	require.ErrorIs(t, err, ErrUtxoNotFound)
}

// TestReleaseOutputWithOpsWrongLock verifies that the shared ReleaseOutput
// helper maps a different active lock to ErrOutputUnlockNotAllowed.
func TestReleaseOutputWithOpsWrongLock(t *testing.T) {
	t.Parallel()

	params := ReleaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       [32]byte{9},
	}
	ops := &mockReleaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	releaseTimeMatcher := mock.AnythingOfType("time.Time")

	ops.On("LookupUtxoID", mock.Anything, params).Return(int64(11), nil).Once()

	ops.On("Release", mock.Anything, uint32(5), int64(11), [32]byte{9}).Return(
		int64(0), nil).Once()

	ops.On("ActiveLockID", mock.Anything, uint32(5), int64(11),
		releaseTimeMatcher).Return([]byte{1, 2, 3}, nil).Once()

	err := ReleaseOutputWithOps(context.Background(), params, ops)
	require.ErrorIs(t, err, ErrOutputUnlockNotAllowed)
}

// TestReleaseOutputWithOpsMissingActiveLease verifies that the shared
// ReleaseOutput helper treats an already-expired or already-cleared lease as a
// no-op.
func TestReleaseOutputWithOpsMissingActiveLease(t *testing.T) {
	t.Parallel()

	params := ReleaseOutputParams{
		WalletID: 5,
		OutPoint: testLeaseOutPoint(),
		ID:       [32]byte{9},
	}
	ops := &mockReleaseOutputOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	releaseTimeMatcher := mock.AnythingOfType("time.Time")

	ops.On("LookupUtxoID", mock.Anything, params).Return(int64(11), nil).Once()

	ops.On("Release", mock.Anything, uint32(5), int64(11), [32]byte{9}).Return(
		int64(0), nil).Once()

	ops.On("ActiveLockID", mock.Anything, uint32(5), int64(11),
		releaseTimeMatcher).Return(nil, ErrReleaseOutputNoActiveLease).Once()

	err := ReleaseOutputWithOps(context.Background(), params, ops)
	require.NoError(t, err)
}

// mockLeaseOutputOps is a mock implementation of LeaseOutputOps.
type mockLeaseOutputOps struct {
	mock.Mock
}

var _ LeaseOutputOps = (*mockLeaseOutputOps)(nil)

// Acquire implements LeaseOutputOps.
func (m *mockLeaseOutputOps) Acquire(ctx context.Context,
	params LeaseOutputParams, start time.Time,
	expiration time.Time) (time.Time, error) {

	args := m.Called(ctx, params, start, expiration)

	leaseExpiration, ok := args.Get(0).(time.Time)
	if !ok {
		return time.Time{}, errMockType
	}

	return leaseExpiration, args.Error(1)
}

// HasUtxo implements LeaseOutputOps.
func (m *mockLeaseOutputOps) HasUtxo(ctx context.Context,
	params LeaseOutputParams) (bool, error) {

	args := m.Called(ctx, params)

	HasUtxo, ok := args.Get(0).(bool)
	if !ok {
		return false, errMockType
	}

	return HasUtxo, args.Error(1)
}

// mockReleaseOutputOps is a mock implementation of ReleaseOutputOps.
type mockReleaseOutputOps struct {
	mock.Mock
}

var _ ReleaseOutputOps = (*mockReleaseOutputOps)(nil)

// LookupUtxoID implements ReleaseOutputOps.
func (m *mockReleaseOutputOps) LookupUtxoID(ctx context.Context,
	params ReleaseOutputParams) (int64, error) {

	args := m.Called(ctx, params)

	utxoID, ok := args.Get(0).(int64)
	if !ok {
		return 0, errMockType
	}

	return utxoID, args.Error(1)
}

// Release implements ReleaseOutputOps.
func (m *mockReleaseOutputOps) Release(ctx context.Context, walletID uint32,
	utxoID int64, lockID [32]byte) (int64, error) {

	args := m.Called(ctx, walletID, utxoID, lockID)

	releasedRows, ok := args.Get(0).(int64)
	if !ok {
		return 0, errMockType
	}

	return releasedRows, args.Error(1)
}

// ActiveLockID implements ReleaseOutputOps.
func (m *mockReleaseOutputOps) ActiveLockID(ctx context.Context,
	walletID uint32, utxoID int64, now time.Time) ([]byte, error) {

	args := m.Called(ctx, walletID, utxoID, now)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}

	lockID, ok := args.Get(0).([]byte)
	if !ok {
		return nil, errMockType
	}

	return lockID, args.Error(1)
}

// testLeaseOutPoint builds one stable outpoint fixture for shared UTXO lease
// helper tests.
func testLeaseOutPoint() wire.OutPoint {
	return wire.OutPoint{Hash: chainhash.Hash{7}, Index: 1}
}

// TestBuildUtxoInfoMaxAmount verifies that BuildUtxoInfo preserves the largest
// valid satoshi amount.
func TestBuildUtxoInfoMaxAmount(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{10}
	info, err := BuildUtxoInfo(
		hash[:], 3, int64(btcutil.MaxSatoshi), []byte{0x53},
		time.Unix(333, 0), false, nil,
	)

	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(btcutil.MaxSatoshi), info.Amount)
	require.Equal(t, UnminedHeight, info.Height)
}

// TestBuildUtxoInfoInvalidHash verifies that BuildUtxoInfo rejects malformed
// hash bytes.
func TestBuildUtxoInfoInvalidHash(t *testing.T) {
	t.Parallel()

	_, err := BuildUtxoInfo(
		[]byte{1, 2, 3}, 6, 1000, []byte{0x56}, time.Unix(666, 0), false, nil,
	)

	require.Error(t, err)
}

// TestBuildLeasedOutputInvalidHash verifies that BuildLeasedOutput rejects
// malformed hash bytes.
func TestBuildLeasedOutputInvalidHash(t *testing.T) {
	t.Parallel()

	lockID := make([]byte, 32)
	_, err := BuildLeasedOutput([]byte{1, 2, 3}, 7, lockID, time.Unix(777, 0))

	require.Error(t, err)
}

// TestWatchOutputFromRow verifies that WatchOutputFromRow reads the watch
// script from the funding transaction's own output for a valid index.
//
// Scenario:
// - One outputs-to-watch row carries a serialized funding transaction.
// Setup:
// - Build a single-output transaction and serialize it.
// Action:
// - Convert the row into the public watch-output view.
// Assertions:
// - Only the outpoint and the on-chain output script are populated.
func TestWatchOutputFromRow(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{4, 5, 6}
	pkScript := []byte{0x00, 0x14, 0x01, 0x02, 0x03}

	tx := wire.NewMsgTx(2)
	// A non-empty input set keeps the serialized form unambiguous: a tx with
	// zero inputs serializes a leading zero that Deserialize would misread as
	// the SegWit marker.
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 0}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(1000, pkScript))

	var buf bytes.Buffer
	require.NoError(t, tx.Serialize(&buf))

	info, err := WatchOutputFromRow(hash[:], 0, buf.Bytes())
	require.NoError(t, err)
	require.Equal(t, hash, info.OutPoint.Hash)
	require.Equal(t, uint32(0), info.OutPoint.Index)
	require.Equal(t, pkScript, info.PkScript)
}

// TestWatchOutputFromRowIndexAboveMaxInt32 verifies that an output index above
// math.MaxInt32 is rejected with db.ErrInvalidParam rather than overflowing the
// bounds check on 32-bit platforms.
//
// Scenario:
// - An outputs-to-watch row claims an output index above math.MaxInt32.
// Setup:
// - Build a single-output transaction so any large index is out of range.
// Action:
//   - Convert the row, supplying an index that still fits in uint32 (so the
//     int64->uint32 narrowing succeeds) but exceeds math.MaxInt32.
//
// Assertions:
//   - The bounds check rejects the index with ErrInvalidParam, without
//     panicking or wrapping to a negative slice index.
func TestWatchOutputFromRowIndexAboveMaxInt32(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{7, 8, 9}

	tx := wire.NewMsgTx(2)
	// A non-empty input set keeps the serialized form unambiguous: a tx with
	// zero inputs serializes a leading zero that Deserialize would misread as
	// the SegWit marker.
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 0}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(1000, []byte{0x00, 0x14}))

	var buf bytes.Buffer
	require.NoError(t, tx.Serialize(&buf))

	// math.MaxInt32+1 narrows cleanly to a uint32 but, converted to int on a
	// 32-bit platform, would overflow to a negative value and wrongly pass an
	// int(index) < len bounds check.
	_, err := WatchOutputFromRow(hash[:], math.MaxInt32+1, buf.Bytes())
	require.ErrorIs(t, err, ErrInvalidParam)
}

// TestDecodeWatchRowReusesSpender verifies that DecodeWatchRow reads each
// foreign input from its own row and caches a shared spending transaction by
// spender ID so it is decoded once.
func TestDecodeWatchRowReusesSpender(t *testing.T) {
	t.Parallel()

	// Arrange: Build a spender with two P2WPKH inputs carrying a valid DER
	// signature and compressed secp256k1 key, and serialize it twice so the
	// rows hold distinct byte slices as SQL rows do.
	privKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x11}, 32))
	pubKey := privKey.PubKey().SerializeCompressed()
	sig := ecdsa.Sign(privKey, make([]byte, 32)).Serialize()
	sig = append(sig, byte(txscript.SigHashAll))

	spender := wire.NewMsgTx(2)
	for i := range uint32(2) {
		spender.AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{
				Hash:  chainhash.Hash{1},
				Index: i,
			},
			Witness: wire.TxWitness{sig, pubKey},
		})
	}

	spender.AddTxOut(wire.NewTxOut(1000, []byte{0x51}))

	var first, second bytes.Buffer
	require.NoError(t, spender.Serialize(&first))
	require.NoError(t, spender.Serialize(&second))

	const spenderID int64 = 42

	spenders := make(map[int64]*wire.MsgTx)

	// Act: Decode both input rows under the same spender ID, then decode
	// an out-of-range input index.
	infoA, err := DecodeWatchRow(
		spenders, nil, 0, first.Bytes(), 0, spenderID,
	)
	require.NoError(t, err)

	infoB, err := DecodeWatchRow(
		spenders, nil, 0, second.Bytes(), 1, spenderID,
	)
	require.NoError(t, err)

	_, err = DecodeWatchRow(
		spenders, nil, 0, second.Bytes(), 2, spenderID,
	)

	// Assert: Each row returns its own prevout with the derived P2WPKH
	// script, the spender is cached once, and a bad index is rejected.
	require.Equal(t, spender.TxIn[0].PreviousOutPoint, infoA.OutPoint)
	require.Equal(t, spender.TxIn[1].PreviousOutPoint, infoB.OutPoint)
	require.Len(t, infoA.PkScript, 22)
	require.Equal(t, infoA.PkScript, infoB.PkScript)
	require.Len(t, spenders, 1)
	require.ErrorIs(t, err, ErrInvalidParam)
}

// TestUtxoCacheReadsTimedLease checks that a cached lease expires at its
// deadline even when no write removes the lease.
func TestUtxoCacheReadsTimedLease(t *testing.T) {
	t.Parallel()

	// Arrange a committed credit with a timed lease. Both reads use the
	// same view so only the reference time can change its lock status.
	deadline := time.Unix(1710001500, 0)
	query := GetUtxoQuery{WalletID: 1, OutPoint: testLeaseOutPoint()}
	update := CacheUpdate{Rows: []UtxoCacheRow{
		{
			Info:      UtxoInfo{OutPoint: query.OutPoint},
			HasLease:  true,
			ExpiresAt: sql.NullTime{Time: deadline, Valid: true},
		},
	}}
	update.prepareRows()

	cache := Cache{wallets: map[uint32]*walletView{query.WalletID: {}}}
	cache.wallets[query.WalletID].apply(update)

	// Act by reading either side of the expiry boundary without cleanup.
	before, err := cache.GetUtxo(t.Context(), query, deadline.Add(-time.Second))
	require.NoError(t, err)
	atExpiry, err := cache.GetUtxo(t.Context(), query, deadline)
	require.NoError(t, err)

	// Assert that the credit is locked until the instant its lease expires.
	require.True(t, before.IsLocked)
	require.False(t, atExpiry.IsLocked)
}

const (
	// balanceWalletID and balanceAccountID identify the wallet and account
	// row the UTXO cache balance tests total.
	balanceWalletID  = 1
	balanceAccountID = 7
)

// readAccountBalance returns the balance the cache attaches to the test
// account.
func readAccountBalance(t *testing.T, cache *Cache) accountBalance {
	t.Helper()

	infos := []AccountInfo{{rowID: balanceAccountID}}
	cache.wallets[balanceWalletID].attachAccountBalances(infos)

	return accountBalance{
		confirmed:   infos[0].ConfirmedBalance,
		unconfirmed: infos[0].UnconfirmedBalance,
	}
}

// TestUtxoCacheAccountBalancesFollowTip checks that a tip-only write moves a
// credit mined above the old tip into the confirmed balance, while unmined
// conflicting credits and credits without account ownership stay excluded.
func TestUtxoCacheAccountBalancesFollowTip(t *testing.T) {
	t.Parallel()

	// Arrange one account with a credit mined at height 10, an unmined
	// credit, an unmined conflicting credit, and a raw-import credit.
	const (
		walletID  = balanceWalletID
		accountID = balanceAccountID
	)

	account := sql.NullInt64{Int64: accountID, Valid: true}
	outPoint := func(index uint32) wire.OutPoint {
		return wire.OutPoint{Hash: testLeaseOutPoint().Hash, Index: index}
	}
	update := CacheUpdate{
		Rows: []UtxoCacheRow{
			{
				Info: UtxoInfo{
					OutPoint: outPoint(0),
					Amount:   1000,
					Height:   10,
				},
				Confirmed:      true,
				BalanceAccount: account,
			},
			{
				Info: UtxoInfo{
					OutPoint: outPoint(1),
					Amount:   200,
					Height:   UnminedHeight,
				},
				BalanceAccount: account,
			},
			{
				Info: UtxoInfo{
					OutPoint:         outPoint(2),
					Amount:           30,
					Height:           UnminedHeight,
					HasConflictingTx: true,
				},
				BalanceAccount: account,
			},
			{
				Info: UtxoInfo{
					OutPoint: outPoint(3),
					Amount:   4,
					Height:   10,
				},
				Confirmed: true,
			},
		},
		Tip: sql.NullInt64{Int64: 9, Valid: true},
	}
	update.prepareRows()

	view := &walletView{}
	view.apply(update)
	cache := Cache{wallets: map[uint32]*walletView{walletID: view}}

	// Act by reading before and after a tip-only update reaches height 10.
	before := readAccountBalance(t, &cache)

	view.apply(CacheUpdate{Tip: sql.NullInt64{Int64: 10, Valid: true}})

	after := readAccountBalance(t, &cache)

	// Assert that only the mined credit changes class.
	require.Equal(
		t,
		accountBalance{unconfirmed: 1200},
		before,
	)
	require.Equal(
		t,
		accountBalance{confirmed: 1000, unconfirmed: 200},
		after,
	)
}

// TestUtxoCacheAccountBalancesFollowFirstTip checks that a wallet's first
// tip, published by a tip-only write, confirms the credits mined at or below
// it. Without a tip every credit is unconfirmed.
func TestUtxoCacheAccountBalancesFollowFirstTip(t *testing.T) {
	t.Parallel()

	// Arrange one credit mined at height 3 in a wallet without a tip.
	const (
		walletID  = balanceWalletID
		accountID = balanceAccountID
	)

	update := CacheUpdate{
		Rows: []UtxoCacheRow{{
			Info: UtxoInfo{
				OutPoint: testLeaseOutPoint(),
				Amount:   1000,
				Height:   3,
			},
			Confirmed:      true,
			BalanceAccount: sql.NullInt64{Int64: accountID, Valid: true},
		}},
	}
	update.prepareRows()

	view := &walletView{}
	view.apply(update)
	cache := Cache{wallets: map[uint32]*walletView{walletID: view}}

	// Act by reading before and after a tip-only update to height 3.
	before := readAccountBalance(t, &cache)

	view.apply(CacheUpdate{Tip: sql.NullInt64{Int64: 3, Valid: true}})

	after := readAccountBalance(t, &cache)

	// Assert that the first tip confirms the credit.
	require.Equal(
		t,
		accountBalance{unconfirmed: 1000},
		before,
	)
	require.Equal(
		t,
		accountBalance{confirmed: 1000},
		after,
	)
}

// TestUtxoCacheSkipsBalanceScanAboveCredits checks that a tip-only write
// above every confirmed credit keeps the prepared totals, while a tip that
// drops below a confirmed credit moves it back to the unconfirmed balance.
func TestUtxoCacheSkipsBalanceScanAboveCredits(t *testing.T) {
	t.Parallel()

	// Arrange one credit mined at height 10 under a tip at height 10.
	const accountID = balanceAccountID

	update := CacheUpdate{
		Rows: []UtxoCacheRow{{
			Info: UtxoInfo{
				OutPoint: testLeaseOutPoint(),
				Amount:   1000,
				Height:   10,
			},
			Confirmed:      true,
			BalanceAccount: sql.NullInt64{Int64: accountID, Valid: true},
		}},
		Tip: sql.NullInt64{Int64: 10, Valid: true},
	}
	update.prepareRows()

	view := &walletView{}
	view.apply(update)

	// Act: advance the tip past the credit, then mark the totals so a
	// rescan would be visible, advance again, and finally drop the tip.
	view.apply(CacheUpdate{Tip: sql.NullInt64{Int64: 11, Valid: true}})

	marked := accountBalance{confirmed: 1}
	view.balances.byAccount[accountID] = marked
	view.apply(CacheUpdate{Tip: sql.NullInt64{Int64: 12, Valid: true}})
	kept := view.balances.byAccount[accountID]

	view.apply(CacheUpdate{Tip: sql.NullInt64{Int64: 9, Valid: true}})
	dropped := view.balances.byAccount[accountID]

	// Assert: the advance kept the marked totals; the drop recomputed.
	require.Equal(t, marked, kept)
	require.Equal(
		t,
		accountBalance{unconfirmed: 1000},
		dropped,
	)
}

// TestUtxoCacheRowSetAddressBalanceAccount checks which valid ownership
// shapes count toward an account balance: every HD child counts for its
// account, with or without an account number, and a raw import for none.
func TestUtxoCacheRowSetAddressBalanceAccount(t *testing.T) {
	t.Parallel()

	account := sql.NullInt64{Int64: 7, Valid: true}
	path := sql.NullInt64{Int64: 3, Valid: true}
	number := sql.NullInt64{Int64: 0, Valid: true}
	purpose := sql.NullInt64{Int64: 86, Valid: true}
	coin := sql.NullInt64{Int64: 0, Valid: true}

	tests := []struct {
		name     string
		shape    UtxoAddressShape
		purpose  sql.NullInt64
		coinType sql.NullInt64
		want     sql.NullInt64
	}{
		{
			name: "raw import",
		},
		{
			name: "child of root-derived account",
			shape: UtxoAddressShape{
				IsDerived:        true,
				DerivedAddressID: path,
				AccountID:        account,
				AccountIsDerived: sql.NullBool{Bool: true, Valid: true},
				AccountNumber:    number,
			},
			purpose:  purpose,
			coinType: coin,
			want:     account,
		},
		{
			name: "child of numberless imported account",
			shape: UtxoAddressShape{
				IsDerived:        true,
				DerivedAddressID: path,
				AccountID:        account,
				AccountIsDerived: sql.NullBool{Valid: true},
			},
			purpose:  purpose,
			coinType: coin,
			want:     account,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var row UtxoCacheRow

			err := row.SetAddress(
				tc.shape, int64(TaprootPubKey), tc.purpose, tc.coinType,
				false,
			)

			require.NoError(t, err)
			require.Equal(t, tc.want, row.BalanceAccount)
		})
	}
}

// TestUtxoCacheRowSetAddressRejectsCorruptOwnership checks that ownership
// shapes the former SQL balance aggregate skipped are rejected, so a credit
// with such a shape can never reach an account total.
func TestUtxoCacheRowSetAddressRejectsCorruptOwnership(t *testing.T) {
	t.Parallel()

	account := sql.NullInt64{Int64: 7, Valid: true}
	path := sql.NullInt64{Int64: 3, Valid: true}
	purpose := sql.NullInt64{Int64: 86, Valid: true}
	coin := sql.NullInt64{Int64: 0, Valid: true}

	tests := []struct {
		name    string
		shape   UtxoAddressShape
		wantErr error
	}{
		{
			name: "raw import with path row",
			shape: UtxoAddressShape{
				DerivedAddressID: path,
				AccountID:        account,
			},
			wantErr: errAddressShapeCorruption,
		},
		{
			name:    "raw import with account",
			shape:   UtxoAddressShape{AccountID: account},
			wantErr: errAddressShapeCorruption,
		},
		{
			name: "child without path row",
			shape: UtxoAddressShape{
				IsDerived:        true,
				AccountID:        account,
				AccountIsDerived: sql.NullBool{Valid: true},
			},
			wantErr: errAddressShapeCorruption,
		},
		{
			name: "child of root-derived account without number",
			shape: UtxoAddressShape{
				IsDerived:        true,
				DerivedAddressID: path,
				AccountID:        account,
				AccountIsDerived: sql.NullBool{Bool: true, Valid: true},
			},
			wantErr: errAccountShapeCorruption,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var row UtxoCacheRow

			err := row.SetAddress(
				tc.shape, int64(TaprootPubKey), purpose, coin, false,
			)

			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestDecodeSyncedHeight verifies that nullable SQL synced heights map NULL
// and unrepresentable SQLite uint32 checkpoints to -1 while preserving valid
// int32 checkpoints.
func TestDecodeSyncedHeight(t *testing.T) {
	t.Parallel()

	// Arrange: Define table cases covering SQL NULL, genesis, positive tip,
	// and the SQLite uint32 boundary exceeding math.MaxInt32.
	testCases := []struct {
		name     string
		valid    bool
		height   int64
		expected int32
	}{
		{
			name:     "null synced height",
			valid:    false,
			height:   0,
			expected: -1,
		},
		{
			name:     "genesis block height",
			valid:    true,
			height:   0,
			expected: 0,
		},
		{
			name:     "synced positive height",
			valid:    true,
			height:   100,
			expected: 100,
		},
		{
			name:     "above max int32",
			valid:    true,
			height:   int64(uint32(1 << 31)),
			expected: -1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Decode the nullable SQL synced height value.
			actual := DecodeSyncedHeight(tc.valid, tc.height)

			// Assert: Decoded height matches the wallet tip sentinel
			// or int32 checkpoint exactly.
			require.Equal(t, tc.expected, actual)
		})
	}
}

// TestUtxoOutputAddress checks that a prepared destination retains the
// script parser's concrete address type and binds to the reading network.
func TestUtxoOutputAddress(t *testing.T) {
	t.Parallel()

	// Arrange standard payment scripts and a bare multisig whose two
	// distinct compressed keys make selection of its first key observable.
	const x = "79be667ef9dcbbac55a06295ce870b07" +
		"029bfcdb2dce28d959f2815b16f81798"

	key, second := "02"+x, "03"+x
	hash := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 20))
	program := hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	tests := []struct {
		name   string
		script string
	}{
		{
			name:   "pubkey hash",
			script: "76a914" + hash + "88ac",
		},
		{
			name:   "script hash",
			script: "a914" + hash + "87",
		},
		{
			name:   "witness pubkey hash",
			script: "0014" + hash,
		},
		{
			name:   "witness script hash",
			script: "0020" + program,
		},
		{
			name:   "taproot",
			script: "5120" + program,
		},
		{
			name:   "anchor",
			script: hex.EncodeToString(txscript.PayToAnchorScript),
		},
		{
			name:   "public key",
			script: "21" + key + "ac",
		},
		{
			name:   "bare multisig",
			script: "5121" + key + "21" + second + "52ae",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange the reference destination on regtest. Native
			// cache preparation has no access to this network.
			net := &chaincfg.RegressionNetParams
			script, err := hex.DecodeString(tc.script)
			require.NoError(t, err)
			_, want, _, err := txscript.ExtractPkScriptAddrs(
				script, net,
			)
			require.NoError(t, err)
			require.NotEmpty(t, want)

			update := CacheUpdate{Rows: make([]UtxoCacheRow, 1)}
			update.Rows[0].Info.PkScript = script

			// Act through the same prepared view and point read as a
			// native Store before binding its returned bytes to regtest.
			update.prepareRows()

			cache := Cache{wallets: map[uint32]*walletView{0: {}}}
			cache.wallets[0].apply(update)
			info, err := cache.GetUtxo(
				t.Context(), GetUtxoQuery{}, time.Now(),
			)
			require.NoError(t, err)
			got, err := info.OutputAddress(net)
			require.NoError(t, err)

			// Assert the full concrete value, including key format,
			// network and first destination, matches direct extraction.
			require.Equal(t, want[0], got)
		})
	}
}

// watchScriptFixtures holds deterministic keys, signatures, and taproot
// scripts shared across WatchInput unit tests.
type watchScriptFixtures struct {
	pubA             []byte
	pubAFull         []byte
	sig              []byte
	keySig           []byte
	multisig         []byte
	leafA            []byte
	controlBlock     []byte
	scriptPathScript []byte
	annex            []byte
}

// pushDataScript builds a push-only script from items.
func pushDataScript(t *testing.T, items ...[]byte) []byte {
	t.Helper()

	b := txscript.NewScriptBuilder()
	for _, item := range items {
		b.AddData(item)
	}

	script, err := b.Script()
	require.NoError(t, err)

	return script
}

// newWatchScriptFixtures constructs shared key, signature, and script fixtures
// for WatchInput spend-shape tests.
func newWatchScriptFixtures(t *testing.T) watchScriptFixtures {
	t.Helper()

	keyA, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x11}, 32))
	keyB, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x22}, 32))
	pubA := keyA.PubKey().SerializeCompressed()

	rawSig := ecdsa.Sign(keyA, make([]byte, 32)).Serialize()
	sig := slices.Concat(rawSig, []byte{byte(txscript.SigHashAll)})
	// Deterministic msg whose sig starts < 0xc0 and parses as v0 script.
	schnorrMsg := [32]byte{3: 30}
	schnorrSig, err := schnorr.Sign(keyA, schnorrMsg[:])
	require.NoError(t, err)

	multisig, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_2).AddData(pubA).
		AddData(keyB.PubKey().SerializeCompressed()).
		AddOp(txscript.OP_2).AddOp(txscript.OP_CHECKMULTISIG).Script()
	require.NoError(t, err)

	leafPush := pushDataScript(t, schnorr.SerializePubKey(keyA.PubKey()))
	leafA := slices.Concat(leafPush, []byte{txscript.OP_CHECKSIG})
	tree := txscript.AssembleTaprootScriptTree(txscript.NewBaseTapLeaf(leafA))
	rootHash := tree.RootNode.TapHash()
	scriptPathScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(keyB.PubKey(), rootHash[:]),
	)
	require.NoError(t, err)

	block := tree.LeafMerkleProofs[0].ToControlBlock(keyB.PubKey())
	controlBlock, err := block.ToBytes()
	require.NoError(t, err)

	return watchScriptFixtures{
		pubA: pubA, pubAFull: keyA.PubKey().SerializeUncompressed(),
		sig: sig, keySig: schnorrSig.Serialize(), multisig: multisig,
		leafA: leafA, controlBlock: controlBlock,
		scriptPathScript: scriptPathScript,
		annex:            []byte{txscript.TaprootAnnexTag, 0x01},
	}
}

// TestWatchInputDerivesDeterminedScripts verifies that WatchInput derives the
// exact spent output script for every determined standard spend shape.
func TestWatchInputDerivesDeterminedScripts(t *testing.T) {
	t.Parallel()

	// Arrange: Build one spend of each determined output shape and its
	// expected locking script.
	fx := newWatchScriptFixtures(t)
	multisigHash := sha256.Sum256(fx.multisig)
	p2wshPrefix := []byte{txscript.OP_0, txscript.OP_DATA_32}
	p2wpkhPrefix := []byte{txscript.OP_0, txscript.OP_DATA_20}
	nestedRedeem := slices.Concat(p2wpkhPrefix, address.Hash160(fx.pubA))

	nonCurve65 := bytes.Repeat([]byte{txscript.OP_NOP}, 65)
	nonCurve65[0] = txscript.OP_DATA_4
	_, err := btcec.ParsePubKey(nonCurve65)
	require.Error(t, err)
	require.True(t, scriptParses(nonCurve65))

	p2shPrefix := []byte{txscript.OP_HASH160, txscript.OP_DATA_20}
	pkhPre := []byte{txscript.OP_DUP, txscript.OP_HASH160, txscript.OP_DATA_20}
	p2pkhSuffix := []byte{txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG}
	p2shSuffix := []byte{txscript.OP_EQUAL}
	p2pkh := func(pub []byte) []byte {
		return slices.Concat(pkhPre, address.Hash160(pub), p2pkhSuffix)
	}
	p2sh := func(redeem []byte) []byte {
		return slices.Concat(p2shPrefix, address.Hash160(redeem), p2shSuffix)
	}

	tests := []struct {
		name      string
		sigScript []byte
		witness   wire.TxWitness
		want      []byte
	}{
		{
			name:      "p2pkh compressed",
			sigScript: pushDataScript(t, fx.sig, fx.pubA),
			want:      p2pkh(fx.pubA),
		},
		{
			name:      "p2pkh uncompressed",
			sigScript: pushDataScript(t, fx.sig, fx.pubAFull),
			want:      p2pkh(fx.pubAFull),
		},
		{
			name:      "p2sh multisig",
			sigScript: pushDataScript(t, nil, fx.sig, fx.sig, fx.multisig),
			want:      p2sh(fx.multisig),
		},
		{
			name:      "p2sh two push 65 byte non curve script",
			sigScript: pushDataScript(t, fx.sig, nonCurve65),
			want:      p2sh(nonCurve65),
		},
		{
			name:      "p2sh p2wpkh",
			sigScript: pushDataScript(t, nestedRedeem),
			witness:   wire.TxWitness{fx.sig, fx.pubA},
			want:      p2sh(nestedRedeem),
		},
		{
			name:    "p2wpkh",
			witness: wire.TxWitness{fx.sig, fx.pubA},
			want:    nestedRedeem,
		},
		{
			name:    "p2wsh multisig",
			witness: wire.TxWitness{nil, fx.sig, fx.sig, fx.multisig},
			want:    slices.Concat(p2wshPrefix, multisigHash[:]),
		},
		{
			name:    "p2tr script path",
			witness: wire.TxWitness{fx.keySig, fx.leafA, fx.controlBlock},
			want:    fx.scriptPathScript,
		},
		{
			name: "p2tr script path with annex",
			witness: wire.TxWitness{
				fx.keySig, fx.leafA, fx.controlBlock, fx.annex,
			},
			want: fx.scriptPathScript,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build an input carrying the shape's data.
			outPoint := wire.OutPoint{Index: 3}
			in := &wire.TxIn{
				PreviousOutPoint: outPoint, SignatureScript: tc.sigScript,
				Witness: tc.witness,
			}

			// Act: Derive the watch entry for the foreign input.
			info := WatchInput(in)

			// Assert: Verify outpoint and derived output script.
			require.Equal(t, outPoint, info.OutPoint)
			require.Equal(t, tc.want, info.PkScript)
		})
	}
}

// TestWatchInputLeavesUndeterminedScriptsNil verifies that WatchInput returns
// nil PkScript for undetermined, non-standard, and invalid spend shapes so
// compact-filter scans fall back to full block reads.
func TestWatchInputLeavesUndeterminedScriptsNil(t *testing.T) {
	t.Parallel()

	// Arrange: Build undetermined, invalid, and fallback spend inputs.
	fx := newWatchScriptFixtures(t)
	sighash := byte(txscript.SigHashAll | txscript.SigHashAnyOneCanPay)
	keySig65 := slices.Concat(fx.keySig, []byte{sighash})

	// Ensure both key-path sigs reach v0WitnessOutput's 64/65-byte guard.
	require.Less(t, fx.keySig[0], byte(txscript.BaseLeafVersion))
	require.True(t, scriptParses(fx.keySig))
	require.True(t, scriptParses(keySig65))

	buriedPrefix := []byte{txscript.OP_0, txscript.OP_1, 33}
	nop28 := bytes.Repeat([]byte{txscript.OP_NOP}, 28)
	curveHead := []byte{
		txscript.OP_DATA_2, 1, 0, txscript.OP_2DROP, txscript.OP_TRUE,
	}
	curvePoint33 := slices.Concat(curveHead, nop28)
	_, err := btcec.ParsePubKey(curvePoint33)
	require.NoError(t, err)
	require.True(t, scriptParses(curvePoint33))

	badControlBlock := append([]byte{0xc0}, make([]byte, 40)...)
	nonTapscriptControl := bytes.Clone(fx.controlBlock)
	nonTapscriptControl[0] = (nonTapscriptControl[0] & 1) | 0xc2
	badParityControl := bytes.Clone(fx.controlBlock)
	badParityControl[0] ^= 1

	tests := []struct {
		name      string
		sigScript []byte
		witness   wire.TxWitness
	}{
		{
			name:    "p2tr key path",
			witness: wire.TxWitness{fx.keySig},
		},
		{
			name:    "p2tr key path with sighash",
			witness: wire.TxWitness{keySig65},
		},
		{
			name:    "p2tr key path with annex",
			witness: wire.TxWitness{fx.keySig, fx.annex},
		},
		{
			name:    "taproot non tapscript leaf version",
			witness: wire.TxWitness{fx.keySig, fx.leafA, nonTapscriptControl},
		},
		{
			name:      "p2pk",
			sigScript: pushDataScript(t, fx.sig),
		},
		{
			name: "pay to anchor",
		},
		{
			name:    "dst placeholder witness",
			witness: wire.TxWitness{{0x01}},
		},
		{
			name:    "empty witness script",
			witness: wire.TxWitness{{0x01}, {}},
		},
		{
			name:      "unparsable redeem script",
			sigScript: pushDataScript(t, []byte{txscript.OP_PUSHDATA1}),
		},
		{
			name:    "malformed control block",
			witness: wire.TxWitness{fx.leafA, badControlBlock},
		},
		{
			name:    "mismatched control block y parity",
			witness: wire.TxWitness{fx.keySig, fx.leafA, badParityControl},
		},
		{
			name:      "non push sig script",
			sigScript: []byte{txscript.OP_DUP},
		},
		{
			name:      "pubkey behind extra pushes",
			sigScript: slices.Concat(buriedPrefix, fx.pubA),
		},
		{
			name:    "two element p2wsh non der and curve point",
			witness: wire.TxWitness{{0x01}, curvePoint33},
		},
		{
			name: "two element p2wsh trailing bytes after der sig",
			witness: wire.TxWitness{
				{0x30, 6, 2, 1, 1, 2, 1, 1, 0, 1}, curvePoint33,
			},
		},
		{
			name:    "uncompressed key witness",
			witness: wire.TxWitness{fx.sig, fx.pubAFull},
		},
		{
			name:      "empty redeem script",
			sigScript: []byte{txscript.OP_0},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build an input of this undetermined shape.
			outPoint := wire.OutPoint{Index: 5}
			in := &wire.TxIn{
				PreviousOutPoint: outPoint, SignatureScript: tc.sigScript,
				Witness: tc.witness,
			}

			// Act: Derive the watch entry for the input.
			info := WatchInput(in)

			// Assert: Verify outpoint and nil fallback script.
			require.Equal(t, outPoint, info.OutPoint)
			require.Nil(t, info.PkScript)
		})
	}
}
