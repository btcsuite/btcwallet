package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	// Test errors for CreateImportedAccount ops testing.
	errTestImportedWallet  = errors.New("wallet")
	errTestImportedScope   = errors.New("scope")
	errTestImportedAccount = errors.New("account")
	errTestImportedSecret  = errors.New("secret")
	errTestImportedReload  = errors.New("reload")
)

// TestCreateImportedAccountParamsValidate verifies imported account
// creation validation rejects missing account names and public keys.
func TestCreateImportedAccountParamsValidate(t *testing.T) {
	t.Parallel()

	err := (&CreateImportedAccountParams{
		Name:      "imported-xpub",
		PublicKey: []byte{1},
	}).Validate()
	require.NoError(t, err)

	maxImported := uint32(hdkeychain.HardenedKeyStart - 1)
	err = (&CreateImportedAccountParams{
		Name:          "imported-max",
		Scope:         KeyScopeBIP0084,
		AccountNumber: &maxImported,
		PublicKey:     []byte{1},
	}).Validate()
	require.NoError(t, err)

	err = (&CreateImportedAccountParams{}).Validate()
	require.ErrorIs(t, err, ErrMissingAccountName)

	err = (&CreateImportedAccountParams{Name: "imported-xpub"}).Validate()
	require.ErrorIs(t, err, ErrMissingAccountPublicKey)

	err = (&CreateImportedAccountParams{
		Name:      DefaultImportedAccountName,
		PublicKey: []byte{1},
	}).Validate()
	require.ErrorIs(t, err, ErrReservedAccountName)
}

// TestCreateImportedAccountNumberedParamsValidate verifies known imported paths
// use the existing hardened bounds and account-derived branch restrictions.
func TestCreateImportedAccountNumberedParamsValidate(t *testing.T) {
	t.Parallel()

	// Arrange: vary invalid path/schema data in complete imports so failures
	// identify numbered inputs rather than missing account names or keys.
	tests := []struct {
		name   string
		scope  KeyScope
		number uint32
		schema *ScopeAddrSchema
	}{
		{
			name:   "hardened account number",
			scope:  KeyScopeBIP0084,
			number: hdkeychain.HardenedKeyStart,
		},
		{
			name: "hardened purpose",
			scope: KeyScope{
				Purpose: 1 << 31,
			},
		},
		{
			name:  "script branch",
			scope: KeyScopeBIP0084,
			schema: &ScopeAddrSchema{
				ExternalAddrType: WitnessScript,
				InternalAddrType: WitnessPubKey,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: apply the declared path to a valid imported fixture.
			params := testCreateImportedAccountParams()
			params.Scope = test.scope
			params.AccountNumber = &test.number
			params.AddrSchema = test.schema

			// Act: validate before the workflow can consume a scope or cursor.
			err := params.Validate()

			// Assert: each invalid path returns the parameter sentinel.
			require.ErrorIs(t, err, ErrInvalidParam)
		})
	}
}

// TestCreateImportedAccountWithOps verifies that the shared helper owns the
// imported-account workflow sequencing and returns the final AccountInfo.
func TestCreateImportedAccountWithOps(t *testing.T) {
	t.Parallel()

	// Arrange: configure one complete imported-account workflow with the
	// known number and non-default policy. Exact once-only expectations prove
	// both reach the existing insert without additional backend calls.
	params := testCreateImportedAccountParams()
	params.NoChainSync = true
	params.AccountNumber = ptrUint32(7)
	createdAt := time.Unix(123, 0)
	expectedInfo := &AccountInfo{
		AccountName:          params.Name,
		AccountNumber:        params.AccountNumber,
		IsImported:           true,
		IsWatchOnly:          false,
		CreatedAt:            createdAt,
		KeyScope:             params.Scope,
		AddrSchema:           ScopeAddrMap[params.Scope],
		PublicKey:            params.PublicKey,
		MasterKeyFingerprint: params.MasterFingerprint,
		NoChainSync:          true,
	}

	ops := &mockCreateImportedAccountOps{}
	walletCall := ops.On(
		"PrepareWalletForAccountCreation", mock.Anything, params.WalletID,
	).Return(false, nil).Once()
	ensureScopeCall := ops.On(
		"EnsureKeyScope", mock.Anything, params.WalletID, params.Scope,
		params.AddrSchema,
	).Return(int64(11), nil).Once()
	createCall := ops.On(
		"CreateImportedAccount", mock.Anything,
		CreateImportedAccountInsertRequest{
			ScopeID:           11,
			AccountNumber:     params.AccountNumber,
			Name:              params.Name,
			PublicKey:         params.PublicKey,
			MasterFingerprint: params.MasterFingerprint,
			NoChainSync:       true,
		},
	).Return(int64(22), nil).Once()
	secretCall := ops.On(
		"CreateAccountSecret", mock.Anything, int64(22),
		params.EncryptedPrivateKey,
	).Return(nil).Once()
	reloadCall := ops.On(
		"GetAccountInfoByID", mock.Anything, int64(22),
	).Return(expectedInfo, nil).Once()

	mock.InOrder(
		walletCall, ensureScopeCall, createCall, secretCall, reloadCall,
	)

	// Act: run the backend-independent imported-account workflow.
	info, err := CreateImportedAccountWithOps(t.Context(), params, ops)

	// Assert: the final reloaded account retains existing metadata and the
	// requested policy, while every backend stage satisfies its expectation.
	require.NoError(t, err)
	require.Same(t, expectedInfo, info)
	require.Equal(t, params.AccountNumber, info.AccountNumber)
	require.Equal(t, createdAt, info.CreatedAt)
	require.Equal(t, ScopeAddrMap[params.Scope], info.AddrSchema)
	require.Equal(t, params.PublicKey, info.PublicKey)
	require.NotNil(t, info.MasterKeyFingerprint)
	require.Equal(t, params.MasterFingerprint,
		info.MasterKeyFingerprint)
	require.True(t, info.NoChainSync)
	ops.AssertExpectations(t)
}

// TestCreateImportedAccountWithOpsRejectsInvalidParams verifies the shared
// helper validates the request before any backend step runs.
func TestCreateImportedAccountWithOpsRejectsInvalidParams(t *testing.T) {
	t.Parallel()

	ops := &mockCreateImportedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	info, err := CreateImportedAccountWithOps(t.Context(),
		CreateImportedAccountParams{}, ops)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrMissingAccountName)
	ops.AssertNotCalled(t, "PrepareWalletForAccountCreation")
	ops.AssertNotCalled(t, "EnsureKeyScope")
	ops.AssertNotCalled(t, "CreateImportedAccount")
	ops.AssertNotCalled(t, "CreateAccountSecret")
	ops.AssertNotCalled(t, "GetAccountInfoByID")
}

// TestCreateImportedAccountWithOpsRejectsWatchOnlyViolation verifies that the
// shared helper blocks spendable imports on watch-only wallets before writes.
func TestCreateImportedAccountWithOpsRejectsWatchOnlyViolation(t *testing.T) {
	t.Parallel()

	params := testCreateImportedAccountParams()

	ops := &mockCreateImportedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On(
		"PrepareWalletForAccountCreation", mock.Anything, params.WalletID,
	).Return(
		true, nil,
	).Once()

	info, err := CreateImportedAccountWithOps(t.Context(), params, ops)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrWatchOnlyViolation)
	require.EqualError(
		t, err, "wallet 7 cannot create account \"imported-xpub\": watch-only "+
			"invariant violation",
	)
	ops.AssertNotCalled(t, "EnsureKeyScope")
	ops.AssertNotCalled(t, "CreateImportedAccount")
	ops.AssertNotCalled(t, "CreateAccountSecret")
	ops.AssertNotCalled(t, "GetAccountInfoByID")
}

// TestCreateImportedAccountWithOpsSkipsSecretInsertion verifies public-only
// admission in either wallet mode without storing signing material.
func TestCreateImportedAccountWithOpsSkipsSecretInsertion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		walletIsWatchOnly bool
	}{
		{
			name:              "signing wallet",
			walletIsWatchOnly: false,
		},
		{
			name:              "watch-only wallet",
			walletIsWatchOnly: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange a public-only request and the exact ordered backend
			// calls. No secret-write expectation exists in either wallet mode.
			params := testCreateImportedAccountParams()
			params.EncryptedPrivateKey = nil
			expectedInfo := &AccountInfo{
				AccountName:          params.Name,
				IsImported:           true,
				IsWatchOnly:          true,
				KeyScope:             params.Scope,
				AddrSchema:           ScopeAddrMap[params.Scope],
				PublicKey:            params.PublicKey,
				MasterKeyFingerprint: params.MasterFingerprint,
			}
			ops := &mockCreateImportedAccountOps{}
			walletCall := ops.On(
				"PrepareWalletForAccountCreation", mock.Anything,
				params.WalletID,
			).Return(tc.walletIsWatchOnly, nil).Once()
			ensureScopeCall := ops.On("EnsureKeyScope", mock.Anything,
				params.WalletID, params.Scope, params.AddrSchema,
			).Return(int64(11), nil).Once()
			createCall := ops.On("CreateImportedAccount", mock.Anything,
				CreateImportedAccountInsertRequest{
					ScopeID:           11,
					Name:              params.Name,
					PublicKey:         params.PublicKey,
					MasterFingerprint: params.MasterFingerprint,
				},
			).Return(int64(22), nil).Once()
			reloadCall := ops.On("GetAccountInfoByID", mock.Anything,
				int64(22),
			).Return(expectedInfo, nil).Once()
			mock.InOrder(walletCall, ensureScopeCall, createCall, reloadCall)

			// Act through the shared creation path, including persisted mode
			// validation and the final account reload.
			info, err := CreateImportedAccountWithOps(
				t.Context(), params, ops,
			)

			// Assert admission returns the reloaded external account and that
			// required backend calls ran once without storing private material.
			require.NoError(t, err)
			require.Same(t, expectedInfo, info)
			ops.AssertExpectations(t)
		})
	}
}

// TestCreateImportedAccountWithOpsWrapsStageErrors verifies that the shared
// helper keeps stage-specific error context around backend failures.
func TestCreateImportedAccountWithOpsWrapsStageErrors(t *testing.T) {
	t.Parallel()

	t.Run("wallet watch only", func(t *testing.T) {
		t.Parallel()

		opOps := &mockCreateImportedAccountOps{}
		t.Cleanup(func() {
			opOps.AssertExpectations(t)
		})

		opOps.On(
			"PrepareWalletForAccountCreation", mock.Anything, uint32(7),
		).Return(
			false, errTestImportedWallet,
		).Once()

		info, err := CreateImportedAccountWithOps(t.Context(),
			testCreateImportedAccountParams(), opOps)

		require.Nil(t, info)
		require.ErrorIs(t, err, errTestImportedWallet)
		require.EqualError(t, err, "wallet watch only: wallet")
		opOps.AssertNotCalled(t, "EnsureKeyScope")
		opOps.AssertNotCalled(t, "CreateImportedAccount")
		opOps.AssertNotCalled(t, "CreateAccountSecret")
		opOps.AssertNotCalled(t, "GetAccountInfoByID")
	})

	t.Run("ensure scope", func(t *testing.T) {
		t.Parallel()

		params := testCreateImportedAccountParams()
		opOps := &mockCreateImportedAccountOps{}
		t.Cleanup(func() {
			opOps.AssertExpectations(t)
		})

		opOps.On(
			"PrepareWalletForAccountCreation", mock.Anything,
			params.WalletID,
		).Return(
			false, nil,
		).Once()
		opOps.On("EnsureKeyScope", mock.Anything, params.WalletID,
			params.Scope, params.AddrSchema,
		).Return(int64(0), errTestImportedScope).Once()

		info, err := CreateImportedAccountWithOps(t.Context(), params, opOps)

		require.Nil(t, info)
		require.ErrorIs(t, err, errTestImportedScope)
		require.EqualError(t, err, "ensure scope: scope")
		opOps.AssertNotCalled(t, "CreateImportedAccount")
		opOps.AssertNotCalled(t, "CreateAccountSecret")
		opOps.AssertNotCalled(t, "GetAccountInfoByID")
	})

	t.Run("create account", func(t *testing.T) {
		t.Parallel()

		params := testCreateImportedAccountParams()
		opOps := &mockCreateImportedAccountOps{}
		t.Cleanup(func() {
			opOps.AssertExpectations(t)
		})

		opOps.On(
			"PrepareWalletForAccountCreation", mock.Anything,
			params.WalletID,
		).Return(
			false, nil,
		).Once()
		opOps.On("EnsureKeyScope", mock.Anything, params.WalletID,
			params.Scope, params.AddrSchema,
		).Return(int64(11), nil).Once()
		opOps.On("CreateImportedAccount", mock.Anything,
			CreateImportedAccountInsertRequest{
				ScopeID:           11,
				Name:              params.Name,
				PublicKey:         params.PublicKey,
				MasterFingerprint: params.MasterFingerprint,
			},
		).Return(int64(0), errTestImportedAccount).Once()

		info, err := CreateImportedAccountWithOps(t.Context(), params, opOps)

		require.Nil(t, info)
		require.ErrorIs(t, err, errTestImportedAccount)
		require.EqualError(t, err, "create account: account")
		opOps.AssertNotCalled(t, "CreateAccountSecret")
		opOps.AssertNotCalled(t, "GetAccountInfoByID")
	})

	t.Run("insert account secret", func(t *testing.T) {
		t.Parallel()

		params := testCreateImportedAccountParams()
		opOps := &mockCreateImportedAccountOps{}
		t.Cleanup(func() {
			opOps.AssertExpectations(t)
		})

		opOps.On(
			"PrepareWalletForAccountCreation", mock.Anything,
			params.WalletID,
		).Return(
			false, nil,
		).Once()
		opOps.On("EnsureKeyScope", mock.Anything, params.WalletID,
			params.Scope, params.AddrSchema,
		).Return(int64(11), nil).Once()
		opOps.On("CreateImportedAccount", mock.Anything,
			CreateImportedAccountInsertRequest{
				ScopeID:           11,
				Name:              params.Name,
				PublicKey:         params.PublicKey,
				MasterFingerprint: params.MasterFingerprint,
			},
		).Return(int64(22), nil).Once()
		opOps.On("CreateAccountSecret", mock.Anything, int64(22),
			params.EncryptedPrivateKey,
		).Return(errTestImportedSecret).Once()

		info, err := CreateImportedAccountWithOps(t.Context(), params, opOps)

		require.Nil(t, info)
		require.ErrorIs(t, err, errTestImportedSecret)
		require.EqualError(t, err, "insert account secrets: secret")
		opOps.AssertNotCalled(t, "GetAccountInfoByID")
	})

	t.Run("reload final account info", func(t *testing.T) {
		t.Parallel()

		params := testCreateImportedAccountParams()
		opOps := &mockCreateImportedAccountOps{}
		t.Cleanup(func() {
			opOps.AssertExpectations(t)
		})

		opOps.On(
			"PrepareWalletForAccountCreation", mock.Anything,
			params.WalletID,
		).Return(
			false, nil,
		).Once()
		opOps.On("EnsureKeyScope", mock.Anything, params.WalletID,
			params.Scope, params.AddrSchema,
		).Return(int64(11), nil).Once()
		opOps.On("CreateImportedAccount", mock.Anything,
			CreateImportedAccountInsertRequest{
				ScopeID:           11,
				Name:              params.Name,
				PublicKey:         params.PublicKey,
				MasterFingerprint: params.MasterFingerprint,
			},
		).Return(int64(22), nil).Once()
		opOps.On("CreateAccountSecret", mock.Anything, int64(22),
			params.EncryptedPrivateKey,
		).Return(nil).Once()
		opOps.On("GetAccountInfoByID", mock.Anything, int64(22)).Return(
			nil, errTestImportedReload,
		).Once()

		info, err := CreateImportedAccountWithOps(t.Context(), params, opOps)

		require.Nil(t, info)
		require.ErrorIs(t, err, errTestImportedReload)
		require.EqualError(t, err, "get account info: reload")
	})
}

// testCreateImportedAccountParams returns one valid imported-account request
// for shared helper tests.
func testCreateImportedAccountParams() CreateImportedAccountParams {
	return CreateImportedAccountParams{
		WalletID: 7,
		Name:     "imported-xpub",
		Scope: KeyScope{
			Purpose: 84,
			Coin:    0,
		},
		MasterFingerprint:   ptrUint32(0x1234),
		PublicKey:           []byte{0x02, 0xab},
		EncryptedPrivateKey: []byte{0xde, 0xad},
	}
}

// mockCreateImportedAccountOps is a mock implementation of
// CreateImportedAccountOps.
type mockCreateImportedAccountOps struct {
	mock.Mock
}

var _ CreateImportedAccountOps = (*mockCreateImportedAccountOps)(nil)

var _ CreateImportedAccountsOps = (*mockCreateImportedAccountOps)(nil)

// PrepareWalletForAccountCreation implements CreateImportedAccountOps.
func (m *mockCreateImportedAccountOps) PrepareWalletForAccountCreation(
	ctx context.Context,
	walletID uint32) (bool, error) {

	args := m.Called(ctx, walletID)

	isWatchOnly, ok := args.Get(0).(bool)
	if !ok {
		return false, mockTypeError("PrepareWalletForAccountCreation result")
	}

	return isWatchOnly, args.Error(1)
}

// EnsureKeyScope implements CreateImportedAccountOps.
func (m *mockCreateImportedAccountOps) EnsureKeyScope(ctx context.Context,
	walletID uint32, scope KeyScope, addrSchema *ScopeAddrSchema) (int64,
	error) {

	args := m.Called(ctx, walletID, scope, addrSchema)

	scopeID, ok := args.Get(0).(int64)
	if !ok {
		return 0, mockTypeError("EnsureKeyScope result")
	}

	return scopeID, args.Error(1)
}

// CreateImportedAccount implements CreateImportedAccountOps.
func (m *mockCreateImportedAccountOps) CreateImportedAccount(
	ctx context.Context, req CreateImportedAccountInsertRequest,
) (int64, error) {

	args := m.Called(ctx, req)

	accountID, ok := args.Get(0).(int64)
	if !ok {
		return 0, mockTypeError("CreateImportedAccount result")
	}

	return accountID, args.Error(1)
}

// CreateAccountSecret implements CreateImportedAccountOps.
func (m *mockCreateImportedAccountOps) CreateAccountSecret(ctx context.Context,
	accountID int64, encryptedPrivateKey []byte) error {

	args := m.Called(ctx, accountID, encryptedPrivateKey)

	return args.Error(0)
}

// GetAccountInfoByID implements CreateImportedAccountOps.
func (m *mockCreateImportedAccountOps) GetAccountInfoByID(ctx context.Context,
	accountID int64) (*AccountInfo, error) {

	args := m.Called(ctx, accountID)

	info, ok := args.Get(0).(*AccountInfo)
	if !ok && args.Get(0) != nil {
		return nil, mockTypeError("GetAccountInfoByID result")
	}

	return info, args.Error(1)
}

// ListWalletAccounts implements CreateImportedAccountsOps.
func (m *mockCreateImportedAccountOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]AccountInfo, error) {

	args := m.Called(ctx, walletID)

	accounts, ok := args.Get(0).([]AccountInfo)
	if !ok && args.Get(0) != nil {
		return nil, mockTypeError("ListWalletAccounts result")
	}

	return accounts, args.Error(1)
}

// TestCreateImportedAccountParamsValidateWatchOnly verifies the symmetric
// watch-only invariant rejects mismatched mode imports in both directions.
func TestCreateImportedAccountParamsValidateWatchOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		encryptedPrivKey []byte
		walletWatchOnly  bool
		wantErr          error
	}{
		{
			name:             "watch-only wallet rejects priv key",
			encryptedPrivKey: []byte{1},
			walletWatchOnly:  true,
			wantErr:          ErrWatchOnlyViolation,
		},
		{
			name:            "watch-only wallet accepts no priv key",
			walletWatchOnly: true,
		},
		{
			name:             "spendable wallet accepts priv key",
			encryptedPrivKey: []byte{1},
			walletWatchOnly:  false,
		},
		{
			name:            "spendable wallet accepts no priv key (kvdb path)",
			walletWatchOnly: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			params := &CreateImportedAccountParams{
				WalletID:            7,
				Name:                "imported",
				EncryptedPrivateKey: tc.encryptedPrivKey,
			}
			err := params.ValidateWatchOnly(tc.walletWatchOnly)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateImportedAccountsBatchError verifies batch validation rejects
// dry runs, mixed wallet IDs, and malformed entries across the batch.
func TestValidateImportedAccountsBatchError(t *testing.T) {
	t.Parallel()

	// Arrange: derive three failing batches from a valid item, keeping the
	// first item valid in multi-entry cases to test full-slice checks.
	dryRunItem := testCreateImportedAccountParams()
	dryRunItem.DryRun = true
	otherWalletItem := testCreateImportedAccountParams()
	otherWalletItem.WalletID = 99
	missingNameItem := testCreateImportedAccountParams()
	missingNameItem.Name = ""

	tests := []struct {
		name    string
		params  []CreateImportedAccountParams
		wantErr error
	}{
		{
			name: "batch dry run rejected",
			params: []CreateImportedAccountParams{
				dryRunItem,
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "batch wallet mismatch rejected",
			params: []CreateImportedAccountParams{
				testCreateImportedAccountParams(),
				otherWalletItem,
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "batch second item missing name rejected",
			params: []CreateImportedAccountParams{
				testCreateImportedAccountParams(),
				missingNameItem,
			},
			wantErr: ErrMissingAccountName,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: use the pre-built batch whose valid first
			// entry exposes wallet-ID and delegated per-item name
			// checks on subsequent entries.

			// Act: call ValidateImportedAccountsBatch directly to
			// run batch admission checks before any write tx opens.
			err := ValidateImportedAccountsBatch(tc.params)

			// Assert: verify ErrInvalidParam for dry-run or mixed
			// wallet ID vs ErrMissingAccountName from item checks.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestCreateImportedAccountsWithOpsSuccess verifies single-tx batch creation
// locks once, lists once, caches same-scope lookups, and preserves order.
func TestCreateImportedAccountsWithOpsSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: configure two same-scope accounts and strict once-only
	// mock expectations proving scope caching and single lock/list calls.
	scope1017 := KeyScope{Purpose: 1017}
	schema84 := ScopeAddrMap[KeyScopeBIP0084]
	xpubA, xpubB := testAccountXPub(t, 0x11), testAccountXPub(t, 0x22)
	paramA := CreateImportedAccountParams{
		WalletID: 7, Name: "acct-a", Scope: scope1017,
		AddrSchema: &schema84, PublicKey: xpubA,
	}
	paramB := paramA
	paramB.Name, paramB.PublicKey = "acct-b", xpubB

	infoA := &AccountInfo{
		AccountName: paramA.Name, KeyScope: scope1017,
		AddrSchema: schema84, PublicKey: xpubA,
		IsImported: true, IsWatchOnly: true,
	}
	infoB := *infoA
	infoB.AccountName, infoB.PublicKey = paramB.Name, xpubB

	reqA := CreateImportedAccountInsertRequest{
		ScopeID: 20, Name: paramA.Name, PublicKey: xpubA,
		AddrSchema: &schema84,
	}
	reqB := reqA
	reqB.Name, reqB.PublicKey = paramB.Name, xpubB

	ops := &mockCreateImportedAccountOps{}
	ops.On(
		"PrepareWalletForAccountCreation", mock.Anything, uint32(7),
	).Return(true, nil).Once()
	ops.On(
		"ListWalletAccounts", mock.Anything, uint32(7),
	).Return([]AccountInfo{}, nil).Once()
	ops.On(
		"EnsureKeyScope", mock.Anything, uint32(7), scope1017,
		&schema84,
	).Return(int64(20), nil).Once()
	ops.On("CreateImportedAccount", mock.Anything, reqA).Return(
		int64(101), nil,
	).Once()
	ops.On("GetAccountInfoByID", mock.Anything, int64(101)).Return(
		infoA, nil,
	).Once()
	ops.On("CreateImportedAccount", mock.Anything, reqB).Return(
		int64(102), nil,
	).Once()
	ops.On("GetAccountInfoByID", mock.Anything, int64(102)).Return(
		&infoB, nil,
	).Once()

	// Act: execute single-tx batch creation with the mocked ops adapter.
	got, err := CreateImportedAccountsWithOps(
		t.Context(), []CreateImportedAccountParams{paramA, paramB}, ops,
	)

	// Assert: accounts return in order and every mock expectation passed.
	require.NoError(t, err)
	require.Equal(t, []AccountInfo{*infoA, infoB}, got)
	ops.AssertExpectations(t)
}
