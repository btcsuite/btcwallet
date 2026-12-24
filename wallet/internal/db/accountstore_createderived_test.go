package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	// Test errors for CreateDerivedAccount ops testing.
	errTestWallet = errors.New("wallet")
	errTestScope  = errors.New("scope")
	errTestBoom   = errors.New("boom")
)

// TestCreateDerivedAccountParamsValidate verifies derived account creation
// validation rejects missing and reserved names.
func TestCreateDerivedAccountParamsValidate(t *testing.T) {
	t.Parallel()

	err := (&CreateDerivedAccountParams{Name: "default"}).Validate()
	require.NoError(t, err)

	err = (&CreateDerivedAccountParams{}).Validate()
	require.ErrorIs(t, err, ErrMissingAccountName)

	err = (&CreateDerivedAccountParams{
		Name: DefaultImportedAccountName,
	}).Validate()
	require.ErrorIs(t, err, ErrReservedAccountName)
}

// TestCreateDerivedAccountsParamsValidateSuccess verifies a valid single-scope
// batch with distinct names and exact account numbers passes validation.
func TestCreateDerivedAccountsParamsValidateSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: prepare a valid custom-scope batch matching lnd's key-family
	// schema and unique account entries.
	params := CreateDerivedAccountsParams{
		Scope: KeyScope{
			Purpose: 1017,
			Coin:    0,
		},
		AddrSchema: &ScopeAddrSchema{
			ExternalAddrType: WitnessPubKey,
			InternalAddrType: WitnessPubKey,
		},
		Accounts: []BatchDerivedAccount{
			{
				Name:          "default",
				AccountNumber: 0,
			},
			{
				Name:          "act:1",
				AccountNumber: 1,
			},
		},
		NoChainSync: true,
	}

	// Act: validate the batch request before any backend work runs.
	err := params.Validate()

	// Assert: well-formed batch requests pass without error.
	require.NoError(t, err)
}

// TestCreateDerivedAccountsParamsValidateError verifies batch-only validation
// rules (empty batch and duplicate number or name) plus shared item checks.
func TestCreateDerivedAccountsParamsValidateError(t *testing.T) {
	t.Parallel()

	// Arrange: define invalid batch-specific inputs and one shared-item rule
	// to prove delegation to the common name validator.
	tests := []struct {
		name    string
		params  CreateDerivedAccountsParams
		wantErr error
	}{
		{
			name: "empty accounts batch",
			params: CreateDerivedAccountsParams{
				Scope: KeyScopeBIP0084,
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "duplicate account number",
			params: CreateDerivedAccountsParams{
				Scope: KeyScopeBIP0084,
				Accounts: []BatchDerivedAccount{
					{
						Name:          "a",
						AccountNumber: 1,
					},
					{
						Name:          "b",
						AccountNumber: 1,
					},
				},
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "duplicate account name",
			params: CreateDerivedAccountsParams{
				Scope: KeyScopeBIP0084,
				Accounts: []BatchDerivedAccount{
					{
						Name:          "dup",
						AccountNumber: 1,
					},
					{
						Name:          "dup",
						AccountNumber: 2,
					},
				},
			},
			wantErr: ErrInvalidParam,
		},
		{
			name: "delegates reserved account name check",
			params: CreateDerivedAccountsParams{
				Scope: KeyScopeBIP0084,
				Accounts: []BatchDerivedAccount{
					{
						Name:          DefaultImportedAccountName,
						AccountNumber: 1,
					},
				},
			},
			wantErr: ErrReservedAccountName,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: run batch validation on the malformed params.
			err := test.params.Validate()

			// Assert: the expected typed validation sentinel is returned.
			require.ErrorIs(t, err, test.wantErr)
		})
	}
}

// TestCreateDerivedAccountRejectsInvalidPath verifies malformed derivation
// components fail before backend operations.
func TestCreateDerivedAccountRejectsInvalidPath(t *testing.T) {
	t.Parallel()

	// Arrange: isolate each invalid path component with no expected backend
	// calls, so entering the allocation stages fails the test.
	tests := []struct {
		name   string
		scope  KeyScope
		number uint32
	}{
		{
			name:  "hardened purpose",
			scope: KeyScope{Purpose: 1 << 31},
		},
		{
			name:  "hardened coin",
			scope: KeyScope{Purpose: 84, Coin: 1 << 31},
		},
		{
			name:   "reserved number",
			scope:  KeyScopeBIP0084,
			number: MaxAccountNumber + 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ops := &mockCreateDerivedAccountOps{}
			params := CreateDerivedAccountParams{
				Scope:         test.scope,
				Name:          "invalid-path",
				AccountNumber: &test.number,
			}

			// Act: enter the same validation path SQL transactions use.
			info, err := CreateDerivedAccountWithOps(
				t.Context(), params, ops, testValidDeriveFn(),
			)

			// Assert: no backend stage ran and no partial result escaped.
			require.ErrorIs(t, err, ErrInvalidParam)
			require.Nil(t, info)
			ops.AssertExpectations(t)
		})
	}
}

// TestCreateDerivedAccountWithOps verifies that the shared helper owns the
// common derived-account workflow and returns the normalized AccountInfo.
func TestCreateDerivedAccountWithOps(t *testing.T) {
	t.Parallel()

	// Arrange: request a sparse exact number and bind that same selector to
	// the allocator expectation, so shared orchestration cannot drop it.
	number := uint32(12)
	params := CreateDerivedAccountParams{
		WalletID: 7,
		Scope: KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		Name:          "savings",
		AccountNumber: &number,
		NoChainSync:   true,
	}
	createdAt := time.Unix(123, 0)
	expectedRow := CreateDerivedAccountRow{
		AccountNumber: sql.NullInt64{
			Int64: 12,
			Valid: true,
		},
		CreatedAt: createdAt,
	}

	ops := &mockCreateDerivedAccountOps{}
	walletCall := ops.On(
		"PrepareWalletForAccountCreation", mock.Anything, uint32(7),
	).Return(
		true, nil,
	).Once()
	ensureScopeCall := ops.On(
		"EnsureScope", mock.Anything, uint32(7), params.Scope,
		params.AddrSchema,
	).Return(int64(11), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	allocateCall := ops.On(
		"AllocateAccountNumber", mock.Anything, int64(11),
		params.AccountNumber,
	).Return(int64(12), nil).Once()
	createCall := ops.On(
		"CreateDerivedAccount", mock.Anything, int64(11), int64(12),
		"savings", true, mock.Anything,
	).Return(expectedRow, nil).Once()

	mock.InOrder(walletCall, ensureScopeCall, allocateCall, createCall)

	// Act: use the shared workflow with valid derived material so the
	// allocator result reaches the persisted account and returned view.
	ctx := t.Context()
	info, err := CreateDerivedAccountWithOps(
		ctx, params, ops, testValidWatchOnlyDeriveFn(),
	)

	// Assert: the exact identity and normalized account facts survive the
	// complete workflow; expectations verify each required adapter call once.
	require.NoError(t, err)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, uint32(12), *info.AccountNumber)
	require.Equal(t, params.Name, info.AccountName)
	require.False(t, info.IsImported)
	require.True(t, info.IsWatchOnly)
	require.Equal(t, createdAt, info.CreatedAt)
	require.Equal(t, params.Scope, info.KeyScope)
	require.Equal(t, ScopeAddrMap[params.Scope], info.AddrSchema)
	require.True(t, info.NoChainSync)
	ops.AssertExpectations(t)
}

// TestCreateDerivedAccountWithOpsRejectsInvalidParams verifies that the shared
// helper validates the public request before any backend step runs.
func TestCreateDerivedAccountWithOpsRejectsInvalidParams(t *testing.T) {
	t.Parallel()

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	// Pass empty params (missing Name). No backend methods should be called.
	info, err := CreateDerivedAccountWithOps(
		t.Context(), CreateDerivedAccountParams{}, ops, testValidDeriveFn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrMissingAccountName)

	// Explicitly assert zero calls for each backend method.
	ops.AssertNotCalled(t, "PrepareWalletForAccountCreation")
	ops.AssertNotCalled(t, "EnsureScope")
	ops.AssertNotCalled(t, "AllocateAccountNumber")
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsNilAccountNumber verifies that the shared
// helper rejects a nil account number returned from the backend.
func TestCreateDerivedAccountWithOpsNilAccountNumber(t *testing.T) {
	t.Parallel()

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()
	ops.On(
		"CreateDerivedAccount", mock.Anything, int64(8), int64(9), "savings",
		false, mock.Anything,
	).Return(
		CreateDerivedAccountRow{
			CreatedAt: time.Unix(456, 0),
		}, nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops,
		testValidDeriveFn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrNilDBAccountNumber)
}

// TestCreateDerivedAccountWithOpsMaxAccountNumber verifies that the shared
// helper preserves the existing max-account-number error mapping.
func TestCreateDerivedAccountWithOpsMaxAccountNumber(t *testing.T) {
	t.Parallel()

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(^uint32(0))+1, nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops,
		testValidDeriveFn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrMaxAccountNumberReached)
	require.ErrorContains(t, err, "exceeds max")
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsWrapsStageErrors verifies that the shared
// helper keeps stage-specific error context around backend failures and
// short-circuits on early errors.
func TestCreateDerivedAccountWithOpsWrapsStageErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		setupOps        func() *mockCreateDerivedAccountOps
		wantErr         error
		wantWrappedText string
	}{
		{
			name: "wallet watch only",
			setupOps: func() *mockCreateDerivedAccountOps {
				ops := &mockCreateDerivedAccountOps{}
				ops.On(
					"PrepareWalletForAccountCreation", mock.Anything,
					uint32(7),
				).Return(
					false, errTestWallet,
				).Once()

				return ops
			},
			wantErr: errTestWallet,
		},
		{
			name: "ensure scope",
			setupOps: func() *mockCreateDerivedAccountOps {
				ops := &mockCreateDerivedAccountOps{}
				ops.On(
					"PrepareWalletForAccountCreation", mock.Anything,
					uint32(7),
				).Return(
					false, nil,
				).Once()
				ops.On(
					"EnsureScope", mock.Anything, uint32(7), KeyScope{
						Purpose: 49,
						Coin:    0,
					},
					(*ScopeAddrSchema)(nil),
				).Return(int64(0), ScopeAddrSchema{}, errTestScope).Once()

				return ops
			},
			wantErr: errTestScope,
		},
		{
			name: "allocate account number",
			setupOps: func() *mockCreateDerivedAccountOps {
				ops := &mockCreateDerivedAccountOps{}
				ops.On(
					"PrepareWalletForAccountCreation", mock.Anything,
					uint32(7),
				).Return(
					false, nil,
				).Once()
				ops.On(
					"EnsureScope", mock.Anything, uint32(7), KeyScope{
						Purpose: 49,
						Coin:    0,
					},
					(*ScopeAddrSchema)(nil),
				).Return(
					int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil,
				).Once()
				ops.On(
					"AllocateAccountNumber", mock.Anything, int64(8),
					(*uint32)(nil),
				).Return(
					int64(0), errTestBoom,
				).Once()

				return ops
			},
			wantErr:         errTestBoom,
			wantWrappedText: "allocate account number: boom",
		},
		{
			name: "create account",
			setupOps: func() *mockCreateDerivedAccountOps {
				ops := &mockCreateDerivedAccountOps{}
				ops.On(
					"PrepareWalletForAccountCreation", mock.Anything,
					uint32(7),
				).Return(
					false, nil,
				).Once()
				ops.On("EnsureScope", mock.Anything, uint32(7), KeyScope{
					Purpose: 49,
					Coin:    0,
				},
					(*ScopeAddrSchema)(nil),
				).Return(
					int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil,
				).Once()
				ops.On(
					"AllocateAccountNumber", mock.Anything, int64(8),
					(*uint32)(nil),
				).Return(
					int64(9), nil,
				).Once()
				ops.On("CreateDerivedAccount", mock.Anything, int64(8),
					int64(9), "savings", false, mock.Anything,
				).Return(
					CreateDerivedAccountRow{}, errTestBoom,
				).Once()

				return ops
			},
			wantErr:         errTestBoom,
			wantWrappedText: "create account: boom",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ops := tc.setupOps()
			t.Cleanup(func() {
				ops.AssertExpectations(t)
			})

			info, err := CreateDerivedAccountWithOps(
				t.Context(), testCreateDerivedAccountParams(), ops,
				testValidDeriveFn(),
			)

			require.Nil(t, info)
			require.Error(t, err)
			require.ErrorIs(t, err, tc.wantErr)

			if tc.wantWrappedText != "" {
				require.EqualError(t, err, tc.wantWrappedText)
			}
		})
	}
}

// TestCreateDerivedAccountWithOpsDeriveFnInvokedOnce verifies that the shared
// helper invokes the derivation callback exactly once after allocating the
// account number, with the wallet's watch-only mode and the allocated account
// number, and forwards the returned material to CreateDerivedAccount.
func TestCreateDerivedAccountWithOpsDeriveFnInvokedOnce(t *testing.T) {
	t.Parallel()

	derived := newSpendableDerivedAccountData()
	rec := &deriveFnRecorder{returnData: derived}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()
	ops.On(
		"CreateDerivedAccount", mock.Anything, int64(8), int64(9), "savings",
		false, derived,
	).Return(
		CreateDerivedAccountRow{
			AccountNumber: sql.NullInt64{Int64: 9, Valid: true},
			CreatedAt:     time.Unix(101, 0),
		}, nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.NoError(t, err)
	require.NotNil(t, info)
	require.Len(t, rec.calls, 1)
	require.Equal(t, uint32(9), rec.calls[0].accountNumber)
	require.False(t, rec.calls[0].walletIsWatchOnly)
}

// TestCreateDerivedAccountWithOpsRollsBackOnDeriveFnError verifies that the
// allocation is unwound when the derivation callback returns an error: the
// backend's CreateDerivedAccount step must NOT run, so the caller's outer
// transaction can roll back the allocation by aborting the surrounding tx.
func TestCreateDerivedAccountWithOpsRollsBackOnDeriveFnError(t *testing.T) {
	t.Parallel()

	rec := &deriveFnRecorder{returnErr: errTestBoom}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, errTestBoom)
	require.EqualError(t, err, "derive account: boom")
	require.Len(t, rec.calls, 1)
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsNilDeriveFn verifies the contract rejects a
// nil derivation callback up front before any backend stage runs.
func TestCreateDerivedAccountWithOpsNilDeriveFn(t *testing.T) {
	t.Parallel()

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, nil,
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrNilAccountDerivationFunc)
	ops.AssertNotCalled(t, "PrepareWalletForAccountCreation")
	ops.AssertNotCalled(t, "EnsureScope")
	ops.AssertNotCalled(t, "AllocateAccountNumber")
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataNil verifies that nil
// callback data is rejected before the backend CreateDerivedAccount step runs.
func TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataNil(t *testing.T) {
	t.Parallel()

	rec := &deriveFnRecorder{returnData: nil}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, ErrNilDerivedAccountData)
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataMissingPublicKey
// verifies that derived data without a public key is rejected before the
// backend's CreateDerivedAccount step runs.
func TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataMissingPublicKey(
	t *testing.T) {

	t.Parallel()

	rec := &deriveFnRecorder{returnData: &DerivedAccountData{
		EncryptedPrivateKey: []byte{0x1},
	}}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, errMissingDerivedPublicKey)
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataMissingPrivateKey
// verifies that spendable-wallet derivations missing a private key are
// rejected.
func TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataMissingPrivateKey(
	t *testing.T) {

	t.Parallel()

	rec := &deriveFnRecorder{returnData: &DerivedAccountData{
		PublicKey: []byte{0x02, 0xab},
	}}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		false, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, errMissingDerivedPrivateKey)
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataWatchOnlyHasPriv
// verifies that watch-only wallets cannot persist an encrypted private key.
func TestCreateDerivedAccountWithOpsRejectsInvalidDerivedDataWatchOnlyHasPriv(
	t *testing.T) {

	t.Parallel()

	rec := &deriveFnRecorder{returnData: &DerivedAccountData{
		PublicKey:           []byte{0x02, 0xab},
		EncryptedPrivateKey: []byte{0x1},
	}}

	ops := &mockCreateDerivedAccountOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).Return(
		true, nil,
	).Once()
	ops.On(
		"EnsureScope", mock.Anything, uint32(7), KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		(*ScopeAddrSchema)(nil),
	).Return(int64(8), ScopeAddrMap[KeyScopeBIP0049Plus], nil).Once()
	ops.On(
		"AllocateAccountNumber", mock.Anything, int64(8),
		(*uint32)(nil),
	).Return(
		int64(9), nil,
	).Once()

	info, err := CreateDerivedAccountWithOps(
		t.Context(), testCreateDerivedAccountParams(), ops, rec.fn(),
	)

	require.Nil(t, info)
	require.ErrorIs(t, err, errWatchOnlyDerivedPrivateKey)
	ops.AssertNotCalled(t, "CreateDerivedAccount")
}

// testCreateDerivedAccountParams returns one valid derived-account request for
// shared helper tests.
func testCreateDerivedAccountParams() CreateDerivedAccountParams {
	return CreateDerivedAccountParams{
		WalletID: 7,
		Scope: KeyScope{
			Purpose: 49,
			Coin:    0,
		},
		Name: "savings",
	}
}

// mockCreateDerivedAccountOps is a mock implementation of
// CreateDerivedAccountOps.
type mockCreateDerivedAccountOps struct {
	mock.Mock
}

var _ CreateDerivedAccountOps = (*mockCreateDerivedAccountOps)(nil)

// PrepareWalletForAccountCreation implements CreateDerivedAccountOps.
func (m *mockCreateDerivedAccountOps) PrepareWalletForAccountCreation(
	ctx context.Context,
	walletID uint32) (bool, error) {

	args := m.Called(ctx, walletID)

	isWatchOnly, ok := args.Get(0).(bool)
	if !ok {
		return false, mockTypeError("PrepareWalletForAccountCreation result")
	}

	return isWatchOnly, args.Error(1)
}

// EnsureScope implements CreateDerivedAccountOps.
func (m *mockCreateDerivedAccountOps) EnsureScope(ctx context.Context,
	walletID uint32,
	scope KeyScope, addrSchema *ScopeAddrSchema) (int64, ScopeAddrSchema,
	error) {

	args := m.Called(ctx, walletID, scope, addrSchema)

	scopeID, ok := args.Get(0).(int64)
	if !ok {
		return 0, ScopeAddrSchema{}, mockTypeError("EnsureScope result")
	}

	schema, ok := args.Get(1).(ScopeAddrSchema)
	if !ok {
		return 0, ScopeAddrSchema{}, mockTypeError(
			"EnsureScope schema result",
		)
	}

	return scopeID, schema, args.Error(2)
}

// AllocateAccountNumber implements CreateDerivedAccountOps.
func (m *mockCreateDerivedAccountOps) AllocateAccountNumber(ctx context.Context,
	scopeID int64, accountNumber *uint32) (int64, error) {

	args := m.Called(ctx, scopeID, accountNumber)

	accountNum, ok := args.Get(0).(int64)
	if !ok {
		return 0, mockTypeError("AllocateAccountNumber result")
	}

	return accountNum, args.Error(1)
}

// CreateDerivedAccount implements CreateDerivedAccountOps.
func (m *mockCreateDerivedAccountOps) CreateDerivedAccount(ctx context.Context,
	scopeID int64, accountNumber int64, name string, noChainSync bool,
	derived *DerivedAccountData) (CreateDerivedAccountRow, error) {

	args := m.Called(
		ctx, scopeID, accountNumber, name, noChainSync, derived,
	)

	row, ok := args.Get(0).(CreateDerivedAccountRow)
	if !ok {
		return CreateDerivedAccountRow{}, mockTypeError(
			"CreateDerivedAccount result",
		)
	}

	return row, args.Error(1)
}

// mockCreateDerivedAccountsOps extends mockCreateDerivedAccountOps with
// wallet-wide account listing for batch workflow tests.
type mockCreateDerivedAccountsOps struct {
	mockCreateDerivedAccountOps
}

var _ CreateDerivedAccountsOps = (*mockCreateDerivedAccountsOps)(nil)

// ListWalletAccounts implements CreateDerivedAccountsOps.
func (m *mockCreateDerivedAccountsOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]AccountInfo, error) {

	args := m.Called(ctx, walletID)

	accounts, ok := args.Get(0).([]AccountInfo)
	if !ok {
		return nil, mockTypeError("ListWalletAccounts result")
	}

	return accounts, args.Error(1)
}

// deriveFnRecorder captures the AccountDerivationFunc invocations performed by
// CreateDerivedAccountWithOps so tests can assert call ordering and arguments.
type deriveFnRecorder struct {
	calls      []deriveFnCall
	returnData *DerivedAccountData
	returnErr  error
}

// deriveFnCall records one AccountDerivationFunc invocation.
type deriveFnCall struct {
	scope             KeyScope
	accountNumber     uint32
	walletIsWatchOnly bool
}

// fn returns the AccountDerivationFunc closure that records each invocation.
func (r *deriveFnRecorder) fn() AccountDerivationFunc {
	return func(_ context.Context, scope KeyScope, accountNumber uint32,
		walletIsWatchOnly bool) (*DerivedAccountData, error) {

		r.calls = append(r.calls, deriveFnCall{
			scope:             scope,
			accountNumber:     accountNumber,
			walletIsWatchOnly: walletIsWatchOnly,
		})

		if r.returnErr != nil {
			return nil, r.returnErr
		}

		return r.returnData, nil
	}
}

// newSpendableDerivedAccountData returns a minimal valid DerivedAccountData
// for spendable-wallet tests.
func newSpendableDerivedAccountData() *DerivedAccountData {
	return &DerivedAccountData{
		PublicKey:            []byte{0x02, 0xab},
		EncryptedPrivateKey:  []byte{0xde, 0xad},
		MasterKeyFingerprint: 0x1234,
	}
}

// newWatchOnlyDerivedAccountData returns a minimal valid DerivedAccountData
// for watch-only-wallet tests.
func newWatchOnlyDerivedAccountData() *DerivedAccountData {
	return &DerivedAccountData{
		PublicKey:            []byte{0x02, 0xab},
		MasterKeyFingerprint: 0x1234,
	}
}

// testValidDeriveFn returns an AccountDerivationFunc that succeeds with valid
// spendable data — used by tests that exercise non-derivation failure paths.
func testValidDeriveFn() AccountDerivationFunc {
	return (&deriveFnRecorder{
		returnData: newSpendableDerivedAccountData(),
	}).fn()
}

// testValidWatchOnlyDeriveFn returns an AccountDerivationFunc that succeeds
// with valid watch-only data — used by watch-only wallet tests.
func testValidWatchOnlyDeriveFn() AccountDerivationFunc {
	return (&deriveFnRecorder{
		returnData: newWatchOnlyDerivedAccountData(),
	}).fn()
}

// TestCreateDerivedAccountRejectsScopeConflict verifies that a scope created
// with a different schema after admission cannot allocate or derive an account.
func TestCreateDerivedAccountRejectsScopeConflict(t *testing.T) {
	t.Parallel()

	// Arrange: the transaction sees a scope whose persisted branch differs
	// from the caller's assertion. No allocation or insert is expected.
	params := testCreateDerivedAccountParams()
	params.AddrSchema = &ScopeAddrSchema{
		ExternalAddrType: PubKeyHash,
		InternalAddrType: PubKeyHash,
	}
	ops := &mockCreateDerivedAccountOps{}
	ops.On("PrepareWalletForAccountCreation", mock.Anything, params.WalletID).
		Return(false, nil).Once()
	ops.On("EnsureScope", mock.Anything, params.WalletID, params.Scope,
		params.AddrSchema).Return(
		int64(1), ScopeAddrMap[KeyScopeBIP0084], nil,
	).Once()

	// Retain the callback recorder so an early derivation cannot be hidden
	// by the later schema error returned from the transaction.
	derive := &deriveFnRecorder{
		returnData: newSpendableDerivedAccountData(),
	}

	// Act: attempt creation using the same transaction workflow as SQL.
	info, err := CreateDerivedAccountWithOps(
		t.Context(), params, ops, derive.fn(),
	)

	// Assert: the conflicting request exposes no account and stops before
	// allocation, key derivation, or insertion can modify account state.
	require.ErrorIs(t, err, ErrInvalidParam)
	require.Nil(t, info)
	require.Empty(t, derive.calls)
	ops.AssertExpectations(t)
}

// testBatchParams builds a purpose-1017 CreateDerivedAccountsParams fixture.
func testBatchParams(noChainSync bool,
	accounts ...BatchDerivedAccount) CreateDerivedAccountsParams {

	schema := ScopeAddrMap[KeyScopeBIP0084]

	return CreateDerivedAccountsParams{
		WalletID: 7,
		Scope: KeyScope{
			Purpose: 1017,
			Coin:    0,
		},
		AddrSchema:  &schema,
		NoChainSync: noChainSync,
		Accounts:    accounts,
	}
}

// newTestBatchOps constructs a mockCreateDerivedAccountsOps expecting wallet
// preparation, scope ensuring, and wallet listing once.
func newTestBatchOps(t *testing.T,
	existing []AccountInfo) *mockCreateDerivedAccountsOps {

	t.Helper()

	scope1017 := KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	schema := ScopeAddrMap[KeyScopeBIP0084]

	ops := &mockCreateDerivedAccountsOps{}
	t.Cleanup(func() {
		ops.AssertExpectations(t)
	})

	ops.On("PrepareWalletForAccountCreation", mock.Anything, uint32(7)).
		Return(false, nil).Once()
	ops.On("EnsureScope", mock.Anything, uint32(7), scope1017, &schema).
		Return(int64(3), schema, nil).Once()
	ops.On("ListWalletAccounts", mock.Anything, uint32(7)).
		Return(existing, nil).Once()

	return ops
}

// expectBatchCreates declares expected AllocateAccountNumber and
// CreateDerivedAccount calls once for missing batch accounts.
func expectBatchCreates(ops *mockCreateDerivedAccountsOps, maxAcct uint32,
	noChainSync bool, accts ...BatchDerivedAccount) {

	ops.On("AllocateAccountNumber", mock.Anything, int64(3), &maxAcct).
		Return(int64(maxAcct), nil).Once()

	for _, entry := range accts {
		num := entry.AccountNumber
		ops.On(
			"CreateDerivedAccount", mock.Anything, int64(3),
			int64(num), entry.Name, noChainSync, mock.Anything,
		).Return(CreateDerivedAccountRow{
			AccountID: int64(num + 100),
			AccountNumber: sql.NullInt64{
				Int64: int64(num),
				Valid: true,
			},
			CreatedAt: time.Unix(int64(num)+200, 0),
		}, nil).Once()
	}
}

// testUniqueBatchDeriveFn returns a derivation callback producing distinct
// valid XPub keys per account number and tracking derivation count.
func testUniqueBatchDeriveFn(t *testing.T,
	calls *int) AccountDerivationFunc {

	t.Helper()

	return func(_ context.Context, _ KeyScope, acctNum uint32,
		_ bool) (*DerivedAccountData, error) {

		*calls++

		return &DerivedAccountData{
			PublicKey:            testAccountXPub(t, byte(acctNum+10)),
			EncryptedPrivateKey:  []byte{byte(acctNum)},
			MasterKeyFingerprint: 0x42,
		}, nil
	}
}

// TestCreateDerivedAccountsWithOpsSuccess verifies out-of-order creation with
// single cursor advance, partial match preservation with balance zeroing, and
// all-existing no-op batches.
func TestCreateDerivedAccountsWithOpsSuccess(t *testing.T) {
	t.Parallel()

	scope1017 := KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	witnessSchema := ScopeAddrMap[KeyScopeBIP0084]
	acct0 := uint32(0)
	acct1 := uint32(1)
	origTime := time.Unix(99, 0)
	a0 := BatchDerivedAccount{
		Name:          "default",
		AccountNumber: 0,
	}
	a1 := BatchDerivedAccount{
		Name:          "act:1",
		AccountNumber: 1,
	}
	a2 := BatchDerivedAccount{
		Name:          "act:2",
		AccountNumber: 2,
	}
	a5 := BatchDerivedAccount{
		Name:          "act:5",
		AccountNumber: 5,
	}

	tests := []struct {
		name         string
		existing     []AccountInfo
		create       []BatchDerivedAccount
		maxCreateNum uint32
		params       CreateDerivedAccountsParams
		wantNums     []uint32
		wantDerived  int
		wantTime0    time.Time
	}{
		{
			name:         "new batch out of order",
			create:       []BatchDerivedAccount{a5, a2},
			maxCreateNum: 5,
			params:       testBatchParams(true, a5, a2),
			wantNums:     []uint32{5, 2},
			wantDerived:  2,
			wantTime0:    time.Unix(205, 0),
		},
		{
			name: "partial existing match preserved",
			existing: []AccountInfo{
				{
					AccountNumber:      &acct0,
					AccountName:        "default",
					KeyScope:           scope1017,
					AddrSchema:         witnessSchema,
					PublicKey:          testAccountXPub(t, 1),
					NoChainSync:        true,
					ConfirmedBalance:   500,
					UnconfirmedBalance: 50,
					CreatedAt:          origTime,
				},
				{
					AccountNumber: &acct1,
					AccountName:   "imported-one",
					IsImported:    true,
					KeyScope:      scope1017,
					AddrSchema:    witnessSchema,
					PublicKey:     testAccountXPub(t, 99),
				},
			},
			create:       []BatchDerivedAccount{a1},
			maxCreateNum: 1,
			params:       testBatchParams(true, a0, a1),
			wantNums:     []uint32{0, 1},
			wantDerived:  1,
			wantTime0:    origTime,
		},
		{
			name: "all existing no-op",
			existing: []AccountInfo{
				{
					AccountNumber: &acct0,
					AccountName:   "default",
					KeyScope:      scope1017,
					AddrSchema:    witnessSchema,
					NoChainSync:   true,
					CreatedAt:     origTime,
				},
			},
			params:      testBatchParams(true, a0),
			wantNums:    []uint32{0},
			wantDerived: 0,
			wantTime0:   origTime,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: expect one AllocateAccountNumber call at max
			// when missing items exist, plus matched row preservation.
			ops := newTestBatchOps(t, test.existing)
			if len(test.create) > 0 {
				expectBatchCreates(
					ops, test.maxCreateNum, true,
					test.create...,
				)
			}

			derivedCount := 0

			// Act: run CreateDerivedAccountsWithOps for the batch.
			got, err := CreateDerivedAccountsWithOps(
				t.Context(), test.params, ops,
				testUniqueBatchDeriveFn(t, &derivedCount),
			)

			// Assert: verify order, balance zeroing, derive count, and
			// preserved vs created timestamp.
			require.NoError(t, err)
			require.Equal(t, test.wantDerived, derivedCount)
			require.Len(t, got, len(test.wantNums))
			require.Equal(t, test.wantTime0, got[0].CreatedAt)
			require.Zero(t, got[0].ConfirmedBalance)
			require.Zero(t, got[0].UnconfirmedBalance)

			for i, wantNum := range test.wantNums {
				require.NotNil(t, got[i].AccountNumber)
				require.Equal(t, wantNum, *got[i].AccountNumber)
				require.True(t, got[i].NoChainSync)
			}
		})
	}
}

// TestCreateDerivedAccountsWithOpsError verifies conflict matrix aborts before
// derivation, exact child unavailability without skipping, and XPub collision.
func TestCreateDerivedAccountsWithOpsError(t *testing.T) {
	t.Parallel()

	scope1017 := KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	witnessSchema := ScopeAddrMap[KeyScopeBIP0084]
	collidingXPub := testAccountXPub(t, 44)
	acct1 := uint32(1)
	acct2 := uint32(2)

	existingScope := []AccountInfo{
		{
			KeyScope:      scope1017,
			AccountNumber: &acct1,
			AccountName:   "derived-one",
			NoChainSync:   true,
		},
		{
			KeyScope:      scope1017,
			AccountNumber: &acct2,
			AccountName:   "imported-two",
			IsImported:    true,
			NoChainSync:   true,
		},
		{
			KeyScope:      scope1017,
			AccountNumber: nil,
			AccountName:   "imported-numberless",
			IsImported:    true,
		},
	}

	tests := []struct {
		name            string
		existing        []AccountInfo
		params          CreateDerivedAccountsParams
		deriveData      *DerivedAccountData
		deriveErr       error
		wantErr         error
		wantDeriveCalls int
	}{
		{
			name:     "name conflict with derived number",
			existing: existingScope,
			params: testBatchParams(true, BatchDerivedAccount{
				Name:          "derived-one",
				AccountNumber: 5,
			}),
			deriveData:      newSpendableDerivedAccountData(),
			wantErr:         ErrAccountNameConflict,
			wantDeriveCalls: 0,
		},
		{
			name:     "name conflict with numberless import",
			existing: existingScope,
			params: testBatchParams(true, BatchDerivedAccount{
				Name:          "imported-numberless",
				AccountNumber: 5,
			}),
			deriveData:      newSpendableDerivedAccountData(),
			wantErr:         ErrAccountNameConflict,
			wantDeriveCalls: 0,
		},
		{
			name:     "number conflict with different name",
			existing: existingScope,
			params: testBatchParams(true, BatchDerivedAccount{
				Name:          "other",
				AccountNumber: 1,
			}),
			deriveData:      newSpendableDerivedAccountData(),
			wantErr:         ErrAccountNumberConflict,
			wantDeriveCalls: 0,
		},
		{
			name:     "name conflict with numbered import",
			existing: existingScope,
			params: testBatchParams(true, BatchDerivedAccount{
				Name:          "imported-two",
				AccountNumber: 2,
			}),
			deriveData:      newSpendableDerivedAccountData(),
			wantErr:         ErrAccountNameConflict,
			wantDeriveCalls: 0,
		},
		{
			name:     "number conflict with NoChainSync mismatch",
			existing: existingScope,
			params: testBatchParams(false, BatchDerivedAccount{
				Name:          "derived-one",
				AccountNumber: 1,
			}),
			deriveData:      newSpendableDerivedAccountData(),
			wantErr:         ErrAccountNumberConflict,
			wantDeriveCalls: 0,
		},
		{
			name: "exact child unavailable fails without skipping",
			params: testBatchParams(false, BatchDerivedAccount{
				Name:          "act:5",
				AccountNumber: 5,
			}),
			deriveErr:       ErrAccountChildUnavailable,
			wantErr:         ErrAccountChildUnavailable,
			wantDeriveCalls: 1,
		},
		{
			name: "xpub identity collision",
			existing: []AccountInfo{
				{
					KeyScope:   KeyScopeBIP0084,
					AddrSchema: witnessSchema,
					PublicKey:  collidingXPub,
				},
			},
			params: testBatchParams(false, BatchDerivedAccount{
				Name:          "default",
				AccountNumber: 0,
			}),
			deriveData: &DerivedAccountData{
				PublicKey:            collidingXPub,
				EncryptedPrivateKey:  []byte{0xde},
				MasterKeyFingerprint: 0x42,
			},
			wantErr:         ErrAccountIdentityCollision,
			wantDeriveCalls: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: expect lock, scope ensure, and wallet listing.
			ops := newTestBatchOps(t, test.existing)
			rec := &deriveFnRecorder{
				returnData: test.deriveData,
				returnErr:  test.deriveErr,
			}

			// Act: run CreateDerivedAccountsWithOps with failing input.
			got, err := CreateDerivedAccountsWithOps(
				t.Context(), test.params, ops, rec.fn(),
			)

			// Assert: fails with typed sentinel at expected derive bound.
			require.ErrorIs(t, err, test.wantErr)
			require.Nil(t, got)
			require.Len(t, rec.calls, test.wantDeriveCalls)
		})
	}
}
