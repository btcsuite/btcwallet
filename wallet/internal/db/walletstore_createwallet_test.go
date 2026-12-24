package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	// Test errors for CreateWalletWithOps ops testing.
	errTestCreateWallet = errors.New("create wallet")
	errTestInsertSecret = errors.New("insert secret")
	errTestSyncState    = errors.New("sync state")
	errTestImport       = errors.New("import account")
)

// mockCreateWalletOps is a mock implementation of CreateWalletOps.
type mockCreateWalletOps struct {
	mock.Mock
}

// Ensure mockCreateWalletOps implements CreateWalletOps at compile time.
var _ CreateWalletOps = (*mockCreateWalletOps)(nil)

// CreateWallet implements CreateWalletOps.
func (m *mockCreateWalletOps) CreateWallet(ctx context.Context,
	params CreateWalletParams) (int64, error) {

	args := m.Called(ctx, params)

	walletID, ok := args.Get(0).(int64)
	if !ok {
		return 0, mockTypeError("CreateWallet result")
	}

	return walletID, args.Error(1)
}

// InsertWalletSecrets implements CreateWalletOps.
func (m *mockCreateWalletOps) InsertWalletSecrets(ctx context.Context,
	walletID int64, params CreateWalletParams) error {

	args := m.Called(ctx, walletID, params)
	return args.Error(0)
}

// InsertWalletSyncState implements CreateWalletOps.
func (m *mockCreateWalletOps) InsertWalletSyncState(ctx context.Context,
	walletID int64, birthday time.Time) error {

	args := m.Called(ctx, walletID, birthday)
	return args.Error(0)
}

// InsertInitialAccount implements CreateWalletOps.
func (m *mockCreateWalletOps) InsertInitialAccount(ctx context.Context,
	params CreateDerivedAccountParams,
	derive AccountDerivationFunc) error {

	args := m.Called(ctx, params, derive)
	return args.Error(0)
}

// ListWalletAccounts implements CreateWalletOps.
func (m *mockCreateWalletOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]AccountInfo, error) {

	args := m.Called(ctx, walletID)

	accounts, ok := args.Get(0).([]AccountInfo)
	if !ok && args.Get(0) != nil {
		return nil, mockTypeError("ListWalletAccounts result")
	}

	return accounts, args.Error(1)
}

// InsertInitialImportedAccount implements CreateWalletOps.
func (m *mockCreateWalletOps) InsertInitialImportedAccount(
	ctx context.Context,
	params CreateImportedAccountParams) (*AccountInfo, error) {

	args := m.Called(ctx, params)

	info, ok := args.Get(0).(*AccountInfo)
	if !ok && args.Get(0) != nil {
		return nil, mockTypeError("InsertInitialImportedAccount result")
	}

	return info, args.Error(1)
}

// GetWalletByID implements CreateWalletOps.
func (m *mockCreateWalletOps) GetWalletByID(ctx context.Context,
	walletID int64) (*WalletInfo, error) {

	args := m.Called(ctx, walletID)

	info, ok := args.Get(0).(*WalletInfo)
	if !ok && args.Get(0) != nil {
		return nil, mockTypeError("GetWalletByID result")
	}

	return info, args.Error(1)
}

// TestCreateWalletWithOps verifies that the shared helper performs the
// post-validation transactional stages and returns the fetched wallet info.
func TestCreateWalletWithOps(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}
	expectedWalletID := int64(42)
	expectedWallet := &WalletInfo{ID: 42, Name: "primary"}

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	// Arrange: Set up successful backend responses for all three stages.
	// The helper assumes validation has already been performed by the backend.
	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(expectedWalletID, nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, expectedWalletID, params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, expectedWalletID, mock.Anything,
	).Return(nil).Once()
	fetchCall := ops.On("GetWalletByID", mock.Anything, expectedWalletID).
		Return(expectedWallet, nil).Once()

	mock.InOrder(createCall, secretCall, syncCall, fetchCall)

	// Act: Call the shared helper with pre-validated params.
	ctx := t.Context()
	info, err := CreateWalletWithOps(ctx, params, ops)

	// Assert: The helper returns the fetched wallet info.
	require.NoError(t, err)
	require.Equal(t, expectedWallet, info)
}

// TestCreateWalletWithOpsSequencesStagesInOrder verifies that the shared helper
// calls the three transactional stages in the correct order: CreateWallet,
// InsertWalletSecrets, InsertWalletSyncState, then GetWalletByID.
func TestCreateWalletWithOpsSequencesStagesInOrder(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}
	expectedWalletID := int64(42)
	expectedWallet := &WalletInfo{ID: 42, Name: "primary"}

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	// Verify strict call order: CreateWallet -> InsertWalletSecrets ->
	// InsertWalletSyncState -> GetWalletByID. The helper owns this sequencing
	// after validation has already been performed by the backend.
	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(expectedWalletID, nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, expectedWalletID, params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, expectedWalletID, mock.Anything,
	).Return(nil).Once()
	fetchCall := ops.On("GetWalletByID", mock.Anything, expectedWalletID).
		Return(expectedWallet, nil).Once()

	mock.InOrder(createCall, secretCall, syncCall, fetchCall)

	ctx := t.Context()
	info, err := CreateWalletWithOps(ctx, params, ops)

	require.NoError(t, err)
	require.Equal(t, expectedWallet, info)
}

// TestCreateWalletWithOpsPropagatesCreateError verifies that the shared helper
// wraps backend errors with stage context and short-circuits on early failures.
func TestCreateWalletWithOpsPropagatesCreateError(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	ops.On("CreateWallet", mock.Anything, params).Return(
		int64(0), errTestCreateWallet,
	).Once()

	info, err := CreateWalletWithOps(t.Context(), params, ops)

	require.Nil(t, info)
	require.ErrorIs(t, err, errTestCreateWallet)
	require.ErrorContains(t, err, "create wallet")

	// Verify that later stages were not called.
	ops.AssertNotCalled(t, "InsertWalletSecrets")
	ops.AssertNotCalled(t, "InsertWalletSyncState")
	ops.AssertNotCalled(t, "GetWalletByID")
}

// TestCreateWalletWithOpsPropagatesInsertSecretsError verifies that the shared
// helper wraps InsertWalletSecrets errors with stage context and short-circuits
// on failure, preventing later stages from running.
func TestCreateWalletWithOpsPropagatesInsertSecretsError(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}
	expectedWalletID := int64(42)

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	// Arrange: CreateWallet succeeds, but InsertWalletSecrets fails.
	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(expectedWalletID, nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, expectedWalletID, params,
	).Return(errTestInsertSecret).Once()

	mock.InOrder(createCall, secretCall)

	// Act: Call the shared helper.
	ctx := t.Context()
	info, err := CreateWalletWithOps(ctx, params, ops)

	// Assert: Error is wrapped with stage context and later stages are skipped.
	require.Nil(t, info)
	require.ErrorIs(t, err, errTestInsertSecret)
	require.ErrorContains(t, err, "insert wallet secrets")

	// Verify that later stages were not called.
	ops.AssertNotCalled(t, "InsertWalletSyncState")
	ops.AssertNotCalled(t, "GetWalletByID")
}

// TestCreateWalletWithOpsPropagatesInsertSyncStateError verifies that the
// shared helper wraps InsertWalletSyncState errors with stage context and
// short-circuits on failure, preventing the fetch stage from running.
func TestCreateWalletWithOpsPropagatesInsertSyncStateError(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}
	expectedWalletID := int64(42)

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	// Arrange: CreateWallet and InsertWalletSecrets succeed, but
	// InsertWalletSyncState fails.
	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(expectedWalletID, nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, expectedWalletID, params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, expectedWalletID, mock.Anything,
	).Return(errTestSyncState).Once()

	mock.InOrder(createCall, secretCall, syncCall)

	// Act: Call the shared helper.
	ctx := t.Context()
	info, err := CreateWalletWithOps(ctx, params, ops)

	// Assert: Error is wrapped with stage context and fetch is skipped.
	require.Nil(t, info)
	require.ErrorIs(t, err, errTestSyncState)
	require.ErrorContains(t, err, "insert wallet sync state")

	// Verify that the fetch stage was not called.
	ops.AssertNotCalled(t, "GetWalletByID")
}

// TestCreateWalletWithOpsPropagatesGetWalletError verifies that the shared
// helper wraps GetWalletByID errors with stage context and returns nil when
// the fetch stage fails.
func TestCreateWalletWithOpsPropagatesGetWalletError(t *testing.T) {
	t.Parallel()

	params := CreateWalletParams{
		Name:        "primary",
		IsWatchOnly: false,
	}
	expectedWalletID := int64(42)

	ops := &mockCreateWalletOps{}
	t.Cleanup(
		func() {
			ops.AssertExpectations(t)
		},
	)

	// Arrange: All write stages succeed, but GetWalletByID fails.
	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(expectedWalletID, nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, expectedWalletID, params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, expectedWalletID, mock.Anything,
	).Return(nil).Once()
	fetchCall := ops.On("GetWalletByID", mock.Anything, expectedWalletID).
		Return(nil, ErrWalletNotFound).Once()

	mock.InOrder(createCall, secretCall, syncCall, fetchCall)

	// Act: Call the shared helper.
	ctx := t.Context()
	info, err := CreateWalletWithOps(ctx, params, ops)

	// Assert: Error is wrapped with stage context and nil is returned.
	require.Nil(t, info)
	require.ErrorIs(t, err, ErrWalletNotFound)
	require.ErrorContains(t, err, "fetch created wallet")
}

// TestCreateWalletParamsRejectSpendableMissingPrivateSecrets verifies
// that spendable wallet creation requires private wallet secret material.
func TestCreateWalletParamsRejectSpendableMissingPrivateSecrets(
	t *testing.T) {

	t.Parallel()

	base := CreateWalletParams{
		Name:                     "spendable",
		MasterKeyPrivParams:      []byte{1},
		EncryptedCryptoPrivKey:   []byte{2},
		EncryptedCryptoScriptKey: []byte{3},
		EncryptedMasterPrivKey:   []byte{4},
	}
	tests := []struct {
		name        string
		mutate      func(*CreateWalletParams)
		wantErr     error
		wantContain string
	}{
		{
			name: "missing encrypted private crypto key",
			mutate: func(p *CreateWalletParams) {
				p.EncryptedCryptoPrivKey = nil
			},
			wantErr:     ErrMissingField,
			wantContain: "wallet \"spendable\" private crypto key",
		},
		{
			name: "missing encrypted master HD private key",
			mutate: func(p *CreateWalletParams) {
				p.EncryptedMasterPrivKey = nil
			},
			wantErr:     ErrMissingField,
			wantContain: "wallet \"spendable\" master HD private key",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			params := base
			test.mutate(&params)
			err := params.Validate()

			require.ErrorIs(t, err, test.wantErr)
			require.ErrorContains(t, err, test.wantContain)
		})
	}
}

// TestCreateWalletWithOpsInitialAccounts verifies that CreateWalletWithOps
// inserts each initial derived account in order after sync state and before
// fetching the wallet for a validated spendable request.
func TestCreateWalletWithOpsInitialAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Configure a valid spendable request with one initial
	// derived account and expect InsertInitialAccount between sync state
	// and final wallet readback.
	acct := InitialDerivedAccount{
		Scope: KeyScopeBIP0084,
		Derived: &DerivedAccountData{
			PublicKey:           []byte("xpub"),
			EncryptedPrivateKey: []byte("enc"),
		},
	}
	params := CreateWalletParams{
		Name:                     "primary",
		MasterPubKey:             []byte("master-xpub"),
		MasterKeyPrivParams:      []byte{1},
		EncryptedCryptoPrivKey:   []byte{2},
		EncryptedCryptoScriptKey: []byte{3},
		EncryptedMasterPrivKey:   []byte{4},
		InitialAccounts:          []InitialDerivedAccount{acct},
	}
	require.NoError(t, params.Validate())

	expectedWallet := &WalletInfo{
		ID:   42,
		Name: "primary",
	}

	ops := &mockCreateWalletOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	accountZero := uint32(waddrmgr.DefaultAccountNum)
	wantParams := CreateDerivedAccountParams{
		WalletID:      42,
		Scope:         KeyScopeBIP0084,
		Name:          waddrmgr.DefaultAccountName,
		AccountNumber: &accountZero,
	}

	var (
		gotDerived *DerivedAccountData
		deriveErr  error
	)

	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(int64(42), nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, int64(42), params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, int64(42), mock.Anything,
	).Return(nil).Once()
	acctCall := ops.On(
		"InsertInitialAccount", mock.Anything, wantParams,
		mock.Anything,
	).Run(func(args mock.Arguments) {
		derive, ok := args.Get(2).(AccountDerivationFunc)
		if ok {
			gotDerived, deriveErr = derive(
				t.Context(), KeyScopeBIP0084, accountZero,
				false,
			)
		}
	}).Return(nil).Once()
	fetchCall := ops.On("GetWalletByID", mock.Anything, int64(42)).
		Return(expectedWallet, nil).Once()
	mock.InOrder(createCall, secretCall, syncCall, acctCall, fetchCall)

	// Execute the shared genesis write workflow with one initial account.
	info, err := CreateWalletWithOps(t.Context(), params, ops)

	// Verify the workflow returns the created wallet after inserting the
	// initial derived account with default account-zero parameters and the
	// pre-derived material callback.
	require.NoError(t, err)
	require.NoError(t, deriveErr)
	require.Same(t, acct.Derived, gotDerived)
	require.Equal(t, expectedWallet, info)
}

// TestCreateWalletParamsValidateWatchOnlyInitialAccounts verifies that
// CreateWalletParams.Validate rejects pre-derived initial accounts on
// watch-only wallets.
func TestCreateWalletParamsValidateWatchOnlyInitialAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Construct a watch-only creation request carrying a
	// pre-derived initial account.
	params := CreateWalletParams{
		Name:                     "watch-only",
		IsWatchOnly:              true,
		MasterKeyPrivParams:      []byte{1},
		EncryptedCryptoScriptKey: []byte{2},
		InitialAccounts: []InitialDerivedAccount{
			{
				Scope: KeyScopeBIP0084,
				Derived: &DerivedAccountData{
					PublicKey:           []byte("xpub"),
					EncryptedPrivateKey: []byte("enc"),
				},
			},
		},
	}

	// Act: Validate the watch-only creation parameters.
	err := params.Validate()

	// Assert: Watch-only initial derived accounts are rejected with
	// ErrWatchOnlyViolation.
	require.ErrorIs(t, err, ErrWatchOnlyViolation)
}

// shellGenesisParams returns a valid watch-only request with one numberless
// and one numbered initial import.
func shellGenesisParams() CreateWalletParams {
	accountOne := uint32(1)

	return CreateWalletParams{
		Name:                     "shell",
		IsWatchOnly:              true,
		MasterKeyPrivParams:      []byte{1},
		EncryptedCryptoScriptKey: []byte{2},
		InitialImportedAccounts: []CreateImportedAccountParams{
			{
				Name:      "inferred",
				Scope:     KeyScopeBIP0084,
				PublicKey: []byte("xpub-a"),
			},
			{
				Name:          "numbered",
				Scope:         KeyScopeBIP0086,
				AccountNumber: &accountOne,
				PublicKey:     []byte("xpub-b"),
				NoChainSync:   true,
			},
		},
	}
}

// TestCreateWalletWithOpsInitialImportedAccounts verifies that prepared
// imports run in request order with the allocated wallet ID, after sync state
// and before the wallet readback.
func TestCreateWalletWithOpsInitialImportedAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Expect each import with the allocated ID and no other field
	// changed.
	params := shellGenesisParams()
	require.NoError(t, params.Validate())

	wantFirst := params.InitialImportedAccounts[0]
	wantFirst.WalletID = 42
	wantSecond := params.InitialImportedAccounts[1]
	wantSecond.WalletID = 42
	expectedWallet := &WalletInfo{ID: 42, Name: "shell"}

	ops := &mockCreateWalletOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	createCall := ops.On("CreateWallet", mock.Anything, params).
		Return(int64(42), nil).Once()
	secretCall := ops.On(
		"InsertWalletSecrets", mock.Anything, int64(42), params,
	).Return(nil).Once()
	syncCall := ops.On(
		"InsertWalletSyncState", mock.Anything, int64(42), mock.Anything,
	).Return(nil).Once()
	listCall := ops.On("ListWalletAccounts", mock.Anything, uint32(42)).
		Return(nil, nil).Once()
	firstCall := ops.On(
		"InsertInitialImportedAccount", mock.Anything, wantFirst,
	).Return(&AccountInfo{AccountName: wantFirst.Name}, nil).Once()
	secondCall := ops.On(
		"InsertInitialImportedAccount", mock.Anything, wantSecond,
	).Return(&AccountInfo{AccountName: wantSecond.Name}, nil).Once()
	fetchCall := ops.On("GetWalletByID", mock.Anything, int64(42)).
		Return(expectedWallet, nil).Once()
	mock.InOrder(
		createCall, secretCall, syncCall, listCall, firstCall,
		secondCall, fetchCall,
	)

	// Act: Run the shared genesis workflow.
	info, err := CreateWalletWithOps(t.Context(), params, ops)

	// Assert: The workflow returns the fetched wallet and leaves the
	// caller's request unchanged.
	require.NoError(t, err)
	require.Equal(t, expectedWallet, info)
	require.Zero(t, params.InitialImportedAccounts[0].WalletID)
	ops.AssertNotCalled(t, "InsertInitialAccount")
}

// TestCreateWalletWithOpsInitialImportedAccountError verifies that an import
// failure stops genesis before later imports and the wallet readback.
func TestCreateWalletWithOpsInitialImportedAccountError(t *testing.T) {
	t.Parallel()

	// Arrange: Fail the first import.
	params := shellGenesisParams()

	ops := &mockCreateWalletOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("CreateWallet", mock.Anything, params).
		Return(int64(42), nil).Once()
	ops.On("InsertWalletSecrets", mock.Anything, int64(42), params).
		Return(nil).Once()
	ops.On(
		"InsertWalletSyncState", mock.Anything, int64(42), mock.Anything,
	).Return(nil).Once()
	ops.On("ListWalletAccounts", mock.Anything, uint32(42)).
		Return(nil, nil).Once()
	ops.On("InsertInitialImportedAccount", mock.Anything, mock.Anything).
		Return(nil, errTestImport).Once()

	// Act: Run the shared genesis workflow.
	info, err := CreateWalletWithOps(t.Context(), params, ops)

	// Assert: The error names the account and keeps its identity.
	require.Nil(t, info)
	require.ErrorIs(t, err, errTestImport)
	require.ErrorContains(t, err, `initial imported account "inferred"`)
	ops.AssertNotCalled(t, "GetWalletByID", mock.Anything, mock.Anything)
}

// TestCreateWalletWithOpsInitialImportedAccountIdentity verifies that genesis
// lists the wallet once and still rejects an import whose XPub overlaps an
// existing account or an earlier import, before the wallet readback.
func TestCreateWalletWithOpsInitialImportedAccountIdentity(t *testing.T) {
	t.Parallel()

	shared := testAccountXPub(t, 0x01)
	witness := ScopeAddrMap[KeyScopeBIP0084]

	tests := []struct {
		name string

		// existing is what the wallet holds before the imports.
		existing []AccountInfo

		// firstKey is the XPub the first import reports back.
		firstKey []byte
	}{
		{
			name: "collides with existing account",
			existing: []AccountInfo{{
				AccountName: "default",
				KeyScope:    KeyScopeBIP0084,
				AddrSchema:  witness,
				PublicKey:   shared,
			}},
			firstKey: testAccountXPub(t, 0x02),
		},
		{
			name:     "collides with earlier import",
			firstKey: shared,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: The second import reports the shared XPub.
			params := shellGenesisParams()

			ops := &mockCreateWalletOps{}
			t.Cleanup(func() {
				ops.AssertExpectations(t)
			})

			ops.On("CreateWallet", mock.Anything, params).
				Return(int64(42), nil).Once()
			ops.On(
				"InsertWalletSecrets", mock.Anything, int64(42),
				params,
			).Return(nil).Once()
			ops.On(
				"InsertWalletSyncState", mock.Anything, int64(42),
				mock.Anything,
			).Return(nil).Once()
			ops.On("ListWalletAccounts", mock.Anything, uint32(42)).
				Return(tc.existing, nil).Once()
			ops.On(
				"InsertInitialImportedAccount", mock.Anything,
				mock.Anything,
			).Return(&AccountInfo{
				AccountName: "inferred",
				KeyScope:    KeyScopeBIP0084,
				AddrSchema:  witness,
				PublicKey:   tc.firstKey,
			}, nil).Once()
			ops.On(
				"InsertInitialImportedAccount", mock.Anything,
				mock.Anything,
			).Return(&AccountInfo{
				AccountName: "numbered",
				KeyScope:    KeyScopeBIP0084,
				AddrSchema:  witness,
				PublicKey:   shared,
			}, nil).Once()

			// Act: Run the shared genesis workflow.
			info, err := CreateWalletWithOps(t.Context(), params, ops)

			// Assert: The second import is refused by name and the
			// wallet is never read back.
			require.Nil(t, info)
			require.ErrorIs(t, err, ErrAccountIdentityCollision)
			require.ErrorContains(
				t, err, `initial imported account "numbered"`,
			)
			ops.AssertNotCalled(
				t, "GetWalletByID", mock.Anything, mock.Anything,
			)
		})
	}
}

// TestCreateWalletParamsValidateInitialImportedAccounts verifies that genesis
// rejects imports that set fields it owns.
func TestCreateWalletParamsValidateInitialImportedAccounts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// walletID and dryRun are the genesis-owned fields to set.
		walletID uint32
		dryRun   bool
	}{
		{
			name:     "wallet ID",
			walletID: 7,
		},
		{
			name:   "dry run",
			dryRun: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Set one genesis-owned field on an import.
			params := shellGenesisParams()
			params.InitialImportedAccounts[1].WalletID = test.walletID
			params.InitialImportedAccounts[1].DryRun = test.dryRun

			// Act: Validate the request.
			err := params.Validate()

			// Assert: Validation refuses it before any write.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.ErrorContains(t, err, `"numbered"`)
		})
	}
}
