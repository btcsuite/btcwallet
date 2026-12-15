package wallet

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wallet/txrules"
	"github.com/btcsuite/btcwallet/wallet/txsizes"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	// defaultAccountName is the name of the default account.
	defaultAccountName = "default"
)

// TestChangeAllocationDuringStop verifies both admitted authoring entrypoints
// finish allocating change after shutdown closes admission.
func TestChangeAllocationDuringStop(t *testing.T) {
	t.Parallel()

	for _, fundPsbt := range []bool{false, true} {
		t.Run(authoringWrapper(fundPsbt), func(t *testing.T) {
			t.Parallel()

			// Arrange: pause coin selection inside an admitted request.
			w, deps := createStartedSQLWalletWithMocks(t)
			deps.syncer.On("syncState").Return(syncStateSynced).Once()

			// Pay half the fixture coin so change is kept and allocation
			// runs once selection resumes.
			fixture := expectDefaultAuthoringSources(t, w, deps)
			expectKeptChange(t, w, deps)

			payment := wire.TxOut{
				Value: 50_000, PkScript: fixture.payment.PkScript,
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)

			entered := make(chan struct{})
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)

			coins := []Coin{{
				TxOut: wire.TxOut{
					Value:    int64(fixture.utxo.Amount),
					PkScript: fixture.utxo.PkScript,
				},
				OutPoint: fixture.utxo.OutPoint,
			}}
			strategy := &mockCoinSelectionStrategy{}
			strategy.On("ArrangeCoins", coins, defaultFeeRate.Val()).
				Run(func(mock.Arguments) {
					close(entered)

					select {
					case <-release:
					case <-ctx.Done():
					}
				}).
				Return(coins, nil).Once()
			t.Cleanup(func() {
				strategy.AssertExpectations(t)
			})

			policy := &InputsPolicy{Strategy: strategy}
			tx := wire.NewMsgTx(wire.TxVersion)
			tx.AddTxOut(&payment)
			packet, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

			if fundPsbt {
				deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
					WalletID: w.id, OutPoint: fixture.utxo.OutPoint,
				}).Return(&fixture.utxo, nil).Once()
				deps.store.On("GetTxDetail", mock.Anything,
					db.GetTxDetailQuery{
						WalletID: w.id,
						Txid:     fixture.utxo.OutPoint.Hash,
					},
				).Return(testStoreTxDetail(
					fixture.utxo.OutPoint.Hash, wire.NewTxOut(
						int64(fixture.utxo.Amount),
						fixture.utxo.PkScript,
					),
				), nil).Once()
				expectSignerDerivedAddressInfo(
					t, w, deps, fixture.inputAddr, db.WitnessPubKey,
					fixture.inputKey.PubKey(),
				)
				expectFundingLease(w, deps, []wire.OutPoint{
					fixture.utxo.OutPoint,
				}, nil)
			}

			result := make(chan error, 1)
			go func() {
				var err error
				if fundPsbt {
					_, err = w.FundPsbt(ctx, &FundIntent{
						Packet: packet, Policy: policy,
						FeeRate: defaultFeeRate,
					})
				} else {
					_, err = w.CreateTransaction(ctx, &TxIntent{
						Outputs: []wire.TxOut{payment},
						Inputs:  policy, FeeRate: defaultFeeRate,
					})
				}

				result <- err
			}()

			_, err = waitForReq(ctx, entered)
			require.NoError(t, err)

			// Act: close admission before change is allocated.
			stopped := make(chan error, 1)
			go func() { stopped <- w.stop() }()

			_, err = waitForReq(ctx, w.lifetimeCtx.Done())
			require.NoError(t, err)
			unblock()

			// Assert: accepted authoring and Stop both finish normally.
			resultErr, err := waitForReq(ctx, result)
			require.NoError(t, err)

			stopErr, err := waitForReq(ctx, stopped)
			require.NoError(t, err)
			require.NoError(t, stopErr)
			require.NoError(t, resultErr)
		})
	}
}

// Shared fixtures reused across the TxIntent validation test cases.
var (
	validOutput = wire.TxOut{Value: 10000, PkScript: []byte{}}
	validUTXO   = wire.OutPoint{Hash: [32]byte{1}, Index: 0}

	validAccountName   = defaultAccountName
	validScopedAccount = &ScopedAccount{
		AccountName: validAccountName,
		KeyScope:    waddrmgr.KeyScopeBIP0086,
	}

	defaultFeeRate = btcunit.NewSatPerKVByte(1000)
)

// defaultAuthoringFixture describes the input, payment, and signing metadata
// returned by expectDefaultAuthoringSources. The fixture spends one mature
// 100,000-sat default-account UTXO on a 99,700-sat payment, leaving no change
// output after fees.
type defaultAuthoringFixture struct {
	// payment is the single 99,700-sat recipient output requested by the
	// transaction intent.
	payment wire.TxOut

	// utxo is the mature 100,000-sat default-account input selected to fund
	// payment.
	utxo db.UtxoInfo

	// inputKey is the private key backing utxo and supplies its public key
	// during PSBT input decoration.
	inputKey *btcec.PrivateKey

	// inputAddr is the P2WPKH address backing utxo and identifies its wallet
	// derivation metadata during PSBT input decoration.
	inputAddr address.Address
}

// expectFreshChangeAddress configures one SQL change allocation: exactly one
// fresh internal child. It returns the expected change script.
func expectFreshChangeAddress(t *testing.T, w *Wallet, mocks *mockWalletDeps,
	accountName string, scope waddrmgr.KeyScope,
	addrType db.AddressType) []byte {

	t.Helper()

	_, script, pubKey := expectedStoreAddress(
		t, storeDerivationAccountPubKey(t), addrType, 1, 0,
	)
	mocks.store.On("NewDerivedAddresses", mock.Anything,
		db.NewDerivedAddressParams{
			WalletID:    w.id,
			AccountName: accountName,
			Scope:       db.KeyScope(scope),
			Change:      true,
		}, uint32(1),
	).Return([]db.AddressInfo{{
		AddrType:          addrType,
		HasDerivationPath: true,
		Branch:            1,
		ScriptPubKey:      script,
		PubKey:            pubKey,
	}}, nil).Once()

	return script
}

// expectKeptChange configures the effects of default-account change that an
// authored result keeps: one fresh internal BIP0086 child, its live watch, and
// the Store lookup PSBT funding uses to decorate it. It returns the change
// script.
func expectKeptChange(t *testing.T, w *Wallet, mocks *mockWalletDeps) []byte {
	t.Helper()

	changeScript := expectFreshChangeAddress(
		t, w, mocks, defaultAccountName, waddrmgr.KeyScopeBIP0086,
		db.TaprootPubKey,
	)
	changeAddr, _, changeKey := expectedStoreAddress(
		t, storeDerivationAccountPubKey(t), db.TaprootPubKey, 1, 0,
	)
	mocks.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{changeAddr},
	).Return(nil).Once()

	// Only PSBT funding decorates the change output.
	mocks.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID: w.id, ScriptPubKey: changeScript,
	}).Return(&db.AddressInfo{
		AddrType:          db.TaprootPubKey,
		HasDerivationPath: true,
		KeyScope:          db.KeyScope(waddrmgr.KeyScopeBIP0086),
		Branch:            1,
		ScriptPubKey:      changeScript,
		PubKey:            changeKey,
	}, nil).Maybe()

	return changeScript
}

// expectDefaultAuthoringSources configures automatic selection from the default
// BIP0086 account. It registers the account-by-name and account-by-number
// lookups, a processed tip at height 100, and one 100,000-sat P2WPKH UTXO
// mined at that tip. The requested payment is 99,700 sat, leaving a sub-dust
// remainder after fees, so authoring commits no change. Callers that keep
// change register its allocation separately.
func expectDefaultAuthoringSources(t *testing.T, w *Wallet,
	mocks *mockWalletDeps) defaultAuthoringFixture {

	t.Helper()

	inputKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	inputAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(inputKey.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)
	inputScript, err := txscript.PayToAddrScript(inputAddr)
	require.NoError(t, err)

	payment := wire.TxOut{Value: 99_700, PkScript: inputScript}
	inputAmount := btcutil.Amount(100_000)
	defaultAccountNum := uint32(waddrmgr.DefaultAccountNum)
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)
	accountInfo := &db.AccountInfo{
		AccountNumber: &defaultAccountNum,
		AccountName:   waddrmgr.DefaultAccountName,
		AddrSchema:    db.ScopeAddrMap[scope],
	}
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: w.id, Scope: scope, Name: &defaultAccountName,
		SkipBalance: true,
	}).Return(accountInfo, nil).Once()
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: w.id, Scope: scope, AccountNumber: &defaultAccountNum,
		SkipBalance: true,
	}).Return(accountInfo, nil).Once()
	mocks.syncer.On("syncedTo", mock.Anything).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	utxo := db.UtxoInfo{
		OutPoint: validUTXO, Amount: inputAmount, PkScript: inputScript,
		Height: 100,
	}
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id, Scope: &scope, AccountName: &defaultAccountName,
	}).Return([]db.UtxoInfo{utxo}, nil).Once()

	return defaultAuthoringFixture{
		payment: payment, utxo: utxo, inputKey: inputKey,
		inputAddr: inputAddr,
	}
}

// txIntentTestCases enumerates the TxIntent validation scenarios exercised by
// TestValidateTxIntent.
var txIntentTestCases = []struct {
	name        string
	intent      *TxIntent
	expectedErr error
}{
	{
		name: "valid intent with manual inputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "valid intent with policy inputs " +
			"(scoped account)",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: validScopedAccount,
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "valid intent with policy inputs " +
			"(scoped account value)",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: ScopedAccount{
					AccountName: validAccountName,
					KeyScope:    waddrmgr.KeyScopeBIP0086,
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "valid intent with policy inputs (utxo source)",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: &CoinSourceUTXOs{
					UTXOs: []wire.OutPoint{
						validUTXO,
					},
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "valid intent with policy inputs " +
			"(utxo source value)",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: CoinSourceUTXOs{
					UTXOs: []wire.OutPoint{
						validUTXO,
					},
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "valid intent with nil source in policy",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  &InputsPolicy{Source: nil},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "invalid intent - nil inputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  nil,
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrMissingInputs,
	},
	{
		name: "invalid intent - nil manual inputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  (*InputsManual)(nil),
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrMissingInputs,
	},
	{
		name: "invalid intent - nil inputs policy",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  (*InputsPolicy)(nil),
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrMissingInputs,
	},
	{
		name: "invalid intent - nil account in source",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  &InputsPolicy{Source: (*ScopedAccount)(nil)},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrNilArguments,
	},
	{
		name: "invalid intent - nil utxo list in source",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  &InputsPolicy{Source: (*CoinSourceUTXOs)(nil)},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrNilArguments,
	},
	{
		name: "invalid intent - no outputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrNoTxOutputs,
	},
	{
		name: "invalid intent - dust output",
		intent: &TxIntent{
			Outputs: []wire.TxOut{{Value: 1}},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: txrules.ErrOutputIsDust,
	},
	{
		name: "invalid intent - empty manual inputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrManualInputsEmpty,
	},
	{
		name: "invalid intent - duplicate manual inputs",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{
					validUTXO, validUTXO,
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrDuplicatedUtxo,
	},
	{
		name: "invalid intent - empty account name in source",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: &ScopedAccount{AccountName: ""},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrMissingAccountName,
	},
	{
		name: "invalid intent - empty utxo list in source",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: &CoinSourceUTXOs{
					UTXOs: []wire.OutPoint{},
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrManualInputsEmpty,
	},
	{
		name: "invalid intent - duplicate utxos in policy",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: &CoinSourceUTXOs{
					UTXOs: []wire.OutPoint{
						validUTXO, validUTXO,
					},
				},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrDuplicatedUtxo,
	},
	{
		name: "invalid intent - unsupported coin source",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsPolicy{
				Source: &unsupportedCoinSource{},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrUnsupportedCoinSource,
	},
	{
		name: "invalid intent - unsupported inputs type",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs:  &unsupportedInputs{},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: nil,
	},
	{
		name: "invalid intent - empty account name in change",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: "",
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			},
			FeeRate: defaultFeeRate,
		},
		expectedErr: ErrMissingAccountName,
	},
	{
		name: "invalid intent - zero fee rate",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			},
			FeeRate: btcunit.ZeroSatPerKVByte,
		},
		expectedErr: ErrMissingFeeRate,
	},
	{
		name: "invalid intent - unset fee rate",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
		},
		expectedErr: ErrMissingFeeRate,
	},
	{
		name: "invalid intent - insane fee rate",
		intent: &TxIntent{
			Outputs: []wire.TxOut{validOutput},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{validUTXO},
			},
			ChangeSource: &ScopedAccount{
				AccountName: defaultAccountName,
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			},
			FeeRate: btcunit.NewSatPerKVByte(2_000_000),
		},
		expectedErr: ErrFeeRateTooLarge,
	},
}

// TestValidateTxIntent checks validateTxIntent across the valid and invalid
// transaction-intent scenarios.
func TestValidateTxIntent(t *testing.T) {
	t.Parallel()

	for _, tc := range txIntentTestCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Call the validate function and check that the error
			// matches the expected error.
			err := validateTxIntent(tc.intent)
			require.ErrorIs(t, err, tc.expectedErr)
		})
	}
}

// TestInputsPolicyValidateValueSources verifies value-form coin sources follow
// the same validation rules as their pointer forms.
func TestInputsPolicyValidateValueSources(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		source      CoinSource
		expectedErr error
	}{
		{
			name: "valid scoped account value",
			source: ScopedAccount{
				AccountName: defaultAccountName,
				KeyScope:    waddrmgr.KeyScopeBIP0086,
			},
		},
		{
			name:        "empty scoped account value",
			source:      ScopedAccount{},
			expectedErr: ErrMissingAccountName,
		},
		{
			name: "valid utxo source value",
			source: CoinSourceUTXOs{
				UTXOs: []wire.OutPoint{validUTXO},
			},
		},
		{
			name:        "empty utxo source value",
			source:      CoinSourceUTXOs{},
			expectedErr: ErrManualInputsEmpty,
		},
		{
			name: "duplicate utxo source value",
			source: CoinSourceUTXOs{
				UTXOs: []wire.OutPoint{
					validUTXO, validUTXO,
				},
			},
			expectedErr: ErrDuplicatedUtxo,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := (&InputsPolicy{Source: tc.source}).validate()
			require.ErrorIs(t, err, tc.expectedErr)
		})
	}
}

// unsupportedInputs is a mock implementation of the Inputs interface used for
// testing purposes.
type unsupportedInputs struct{}

// isInputs marks unsupportedInputs as an Inputs implementation.
func (u *unsupportedInputs) isInputs() {}

// validate returns nil so tests can exercise unsupported input dispatch.
func (u *unsupportedInputs) validate() error { return nil }

// unsupportedCoinSource is a mock implementation of the CoinSource interface
// used for testing purposes.
type unsupportedCoinSource struct{}

// isCoinSource marks unsupportedCoinSource as a CoinSource implementation.
func (u *unsupportedCoinSource) isCoinSource() {}

// TestDetermineChangeSource tests the behavior of the determineChangeSource
// method, ensuring that it correctly selects a change source based on the
// transaction intent. It covers scenarios where the change source is
// explicitly provided, derived from the input policy, or falls back to the
// default P2TR account.
func TestDetermineChangeSource(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Define a set of accounts to be reused across test cases.
	explicitChangeSource := &ScopedAccount{
		AccountName: "explicit",
		KeyScope:    waddrmgr.KeyScopeBIP0044,
	}
	policyAccountSource := &ScopedAccount{
		AccountName: "policy",
		KeyScope:    waddrmgr.KeyScopeBIP0049Plus,
	}
	defaultAccountSource := &ScopedAccount{
		AccountName: waddrmgr.DefaultAccountName,
		KeyScope:    waddrmgr.KeyScopeBIP0086,
	}

	testCases := []struct {
		name           string
		intent         *TxIntent
		expectedSource *ScopedAccount
	}{
		{
			name: "explicit change source",
			intent: &TxIntent{
				ChangeSource: explicitChangeSource,
			},
			expectedSource: explicitChangeSource,
		},
		{
			name: "nil change source with policy account",
			intent: &TxIntent{
				Inputs: &InputsPolicy{
					Source: policyAccountSource,
				},
				ChangeSource: nil,
			},
			expectedSource: policyAccountSource,
		},
		{
			name: "nil change source with value-form policy account",
			intent: &TxIntent{
				Inputs: &InputsPolicy{
					Source: *policyAccountSource,
				},
				ChangeSource: nil,
			},
			expectedSource: policyAccountSource,
		},
		{
			name: "nil change source with manual inputs",
			intent: &TxIntent{
				Inputs:       &InputsManual{},
				ChangeSource: nil,
			},
			expectedSource: defaultAccountSource,
		},
		{
			name: "nil change source with non-account policy",
			intent: &TxIntent{
				Inputs: &InputsPolicy{
					Source: &CoinSourceUTXOs{},
				},
				ChangeSource: nil,
			},
			expectedSource: defaultAccountSource,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			source := w.determineChangeSource(tc.intent)
			require.Equal(t, tc.expectedSource, source)
		})
	}
}

// TestSelectTxInputs verifies the shared authoring boundary preserves
// transaction results, callback timing, and source errors without wrapper
// effects, and that completing its selection keeps or drops change.
func TestSelectTxInputs(t *testing.T) {
	t.Parallel()

	// Arrange: Use a 50,000-sat payment and distinct input and change
	// scripts. Each table row controls the surplus returned by the input
	// source or injects the exact callback error selection must propagate.
	inputScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	changeScript := append([]byte(nil), inputScript...)
	changeScript[len(changeScript)-1] = 1 // Differ from inputScript.
	output := wire.TxOut{Value: 50_000, PkScript: inputScript}

	testCases := []struct {
		name         string
		changeAmount btcutil.Amount
		inputErr     error
	}{
		{
			name: "direct no change",
		},
		{
			name:         "psbt viable change",
			changeAmount: 10_000,
		},
		{
			name:     "input source failure",
			inputErr: errDBMock,
		},
		{
			name:     "cancellation",
			inputErr: context.Canceled,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build a counting input callback so the test records
			// the input target requested by txauthor. A successful input
			// callback returns exactly the requested target plus the case's
			// change amount.
			w, _ := createTestWalletWithMocks(t)

			var (
				inputCalls  int
				inputTarget btcutil.Amount
			)

			inputSource := func(target btcutil.Amount) (btcutil.Amount,
				[]*wire.TxIn, []btcutil.Amount, [][]byte, error) {

				inputCalls++
				inputTarget = target

				if tc.inputErr != nil {
					return 0, nil, nil, nil, tc.inputErr
				}

				total := target + tc.changeAmount

				return total, []*wire.TxIn{{}},
					[]btcutil.Amount{total}, [][]byte{inputScript}, nil
			}
			// Act: Invoke the neutral authoring boundary directly, without
			// either public wallet wrapper.
			selection, err := w.selectTxInputs(
				[]wire.TxOut{output}, defaultFeeRate, inputSource,
				txauthor.NewChangeScriptInfo(changeScript), nil,
			)

			// Assert: The input source is queried exactly once and an
			// injected callback error is returned unchanged without
			// publishing a partial selection.
			require.ErrorIs(t, err, tc.inputErr)
			require.Equal(t, 1, inputCalls)

			if tc.inputErr != nil {
				require.Nil(t, selection)

				return
			}

			// A completed selection must spend one input, preserve its
			// previous script and total amount, and charge the target
			// amount above the payment as its fee.
			authored, err := completeTransaction(selection, changeScript)
			require.NoError(t, err)
			require.Len(t, authored.Tx.TxIn, 1)
			require.Equal(t, inputScript, authored.PrevScripts[0])
			require.Equal(t, inputTarget+tc.changeAmount,
				authored.TotalInput)
			paid, err := txauthor.CheckOutputsAmount(authored.Tx.TxOut)
			require.NoError(t, err)

			fee := authored.TotalInput - paid
			require.Equal(t, inputTarget-btcutil.Amount(output.Value), fee)

			if tc.changeAmount == 0 {
				// With no surplus, the result contains only the exact
				// 50,000-sat payment and reports no change index.
				require.Equal(t, -1, authored.ChangeIndex)
				require.Len(t, authored.Tx.TxOut, 1)
				require.Equal(t, output, *authored.Tx.TxOut[0])
			} else {
				// With a 10,000-sat surplus, the randomized change
				// position must identify an output with that exact value
				// and the supplied change script.
				require.GreaterOrEqual(t, authored.ChangeIndex, 0)
				require.Len(t, authored.Tx.TxOut, 2)
				change := authored.Tx.TxOut[authored.ChangeIndex]
				require.Equal(t, int64(tc.changeAmount), change.Value)
				require.Equal(t, changeScript, change.PkScript)
			}
		})
	}
}

// TestSelectTxInputsChecksAmounts verifies that an output set which is
// individually payable but sums above the maximum is refused at the authoring
// boundary, under the wallet's own error, before the input source is consulted.
//
// This is the only amount condition the boundary uniquely owns. Every other one
// txauthor reports is either screened earlier by validateTxIntent, so it never
// arrives here, or unreachable through this entry point: the boundary takes its
// outputs by value, so a nil element is unrepresentable, and the checked add
// and subtract guards cannot fire behind CheckOutputsAmount. The nested module
// covers those conditions and TestTranslateAuthorError covers their mappings.
func TestSelectTxInputsChecksAmounts(t *testing.T) {
	t.Parallel()

	// Arrange: Two outputs, each payable on its own, whose total is one
	// satoshi past the maximum. Count input calls so the test can prove the
	// refusal landed before the input source was consulted.
	script := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	outputs := []wire.TxOut{{
		Value: btcutil.MaxSatoshi - 1e8, PkScript: script,
	}, {
		Value: 1e8 + 1, PkScript: script,
	}}

	w, _ := createTestWalletWithMocks(t)

	var inputCalls int

	inputSource := func(target btcutil.Amount) (btcutil.Amount,
		[]*wire.TxIn, []btcutil.Amount, [][]byte, error) {

		inputCalls++

		return target, []*wire.TxIn{{}}, []btcutil.Amount{target},
			[][]byte{script}, nil
	}
	// Act: Author directly, bypassing the intent-level checks the public
	// wrappers apply.
	selection, err := w.selectTxInputs(
		outputs, defaultFeeRate, inputSource,
		txauthor.NewChangeScriptInfo(script), nil,
	)

	// Assert: The wallet's own error identifies the violation, the
	// originating txauthor error stays in the chain, no selection is
	// produced, and the input source never ran.
	require.ErrorIs(t, err, ErrOutputTotalExceedsMax)
	require.ErrorIs(t, err, txauthor.ErrOutputTotalExceedsMax)
	require.Nil(t, selection)
	require.Zero(t, inputCalls)
}

// TestTranslateAuthorError verifies that each txauthor condition the wallet
// names is given a wallet-facing identity, that the originating error stays in
// the chain, that translation leaves the message alone, and that everything
// else passes through untouched.
func TestTranslateAuthorError(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		err  error
		want error
	}{{
		name: "negative output value",
		err:  txauthor.ErrOutputValueNegative,
		want: txrules.ErrAmountNegative,
	}, {
		name: "output value above the maximum",
		err:  txauthor.ErrOutputValueExceedsMax,
		want: txrules.ErrAmountExceedsMax,
	}, {
		name: "output total above the maximum",
		err:  txauthor.ErrOutputTotalExceedsMax,
		want: ErrOutputTotalExceedsMax,
	}, {
		name: "non-positive fee rate",
		err:  txauthor.ErrFeeRateNotPositive,
		want: ErrMissingFeeRate,
	}, {
		name: "fee product overflow",
		err:  txauthor.ErrFeeOverflow,
		want: ErrFeeOutOfRange,
	}, {
		name: "fee out of range",
		err:  txauthor.ErrFeeOutOfRange,
		want: ErrFeeOutOfRange,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// A wrapped error must translate exactly as the bare
			// sentinel does, since that is how txauthor reports it.
			wrapped := fmt.Errorf("authoring: %w", tc.err)

			got := translateAuthorError(wrapped)

			// Both identities resolve: the wallet's, so callers need
			// not import the nested module, and the originating one,
			// for anyone who wants the finer distinction.
			require.ErrorIs(t, got, tc.want)
			require.ErrorIs(t, got, tc.err)

			// Translation must not restate what the originating error
			// already says. Several wallet sentinels carry text that
			// duplicates their txauthor counterpart word for word, so
			// composing the two would print the same clause twice.
			require.Equal(t, wrapped.Error(), got.Error())
		})
	}

	// Conditions the wallet deliberately does not name arrive unchanged.
	// A nil output cannot occur through selectTxInputs, which takes its
	// outputs by value, and the checked add and subtract guards cannot fire
	// behind CheckOutputsAmount and the sufficiency checks.
	unnamed := []struct {
		name string
		err  error
	}{{
		name: "nil output",
		err:  txauthor.ErrNilOutput,
	}, {
		name: "amount overflow",
		err:  txauthor.ErrAmountOverflow,
	}, {
		name: "amount underflow",
		err:  txauthor.ErrAmountUnderflow,
	}}

	for _, tc := range unnamed {
		t.Run(tc.name+" passes through", func(t *testing.T) {
			t.Parallel()

			wrapped := fmt.Errorf("authoring: %w", tc.err)

			got := translateAuthorError(wrapped)
			require.Equal(t, wrapped, got)
		})
	}

	// An error the wallet has no name for is returned as it arrived. An
	// InputSourceError in particular must keep its type, because callers
	// distinguish "cannot fund this" from "will not author this".
	t.Run("unrecognised error passes through", func(t *testing.T) {
		t.Parallel()

		sourceErr := insufficientFundsError(t)

		got := translateAuthorError(sourceErr)
		require.Equal(t, sourceErr, got)

		var typed txauthor.InputSourceError
		require.ErrorAs(t, got, &typed)
	})

	t.Run("nil error passes through", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, translateAuthorError(nil))
	})
}

// insufficientFundsError returns txauthor's own InputSourceError. The concrete
// type is unexported, so it is obtained the only way a caller can: by authoring
// a payment the input source cannot cover.
func insufficientFundsError(t *testing.T) error {
	t.Helper()

	emptySource := func(btcutil.Amount) (btcutil.Amount, []*wire.TxIn,
		[]btcutil.Amount, [][]byte, error) {

		return 0, nil, nil, nil, nil
	}

	_, err := txauthor.NewUnsignedTransaction(
		[]*wire.TxOut{{
			Value:    1e8,
			PkScript: make([]byte, txsizes.P2WPKHPkScriptSize),
		}}, 1e3, emptySource, &txauthor.ChangeSource{
			ScriptSize: txsizes.P2WPKHPkScriptSize,
			NewScript: func() ([]byte, error) {
				return make(
					[]byte, txsizes.P2WPKHPkScriptSize,
				), nil
			},
		},
	)

	var sourceErr txauthor.InputSourceError
	require.ErrorAs(t, err, &sourceErr)

	return err
}

// TestCreateTransactionDefaultPolicy verifies nil inputs still select from the
// default account through the direct wrapper.
func TestCreateTransactionDefaultPolicy(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet whose default BIP0086 account has
	// one mature 100,000-sat UTXO. The 99,700-sat payment leaves only a
	// sub-dust remainder after fees, so no change output should be created.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()
	fixture := expectDefaultAuthoringSources(t, w, mocks)

	intent := &TxIntent{
		Outputs: []wire.TxOut{fixture.payment},
		FeeRate: defaultFeeRate,
	}

	// Act: Omit Inputs so CreateTransaction must install the default
	// automatic-selection policy before preparing its sources.
	authored, err := w.CreateTransaction(t.Context(), intent)

	// Assert: The wrapper must select the fixture's sole UTXO, publish the
	// exact 99,700-sat payment, and report -1 because no change survived.
	require.NoError(t, err)
	require.Equal(t, -1, authored.ChangeIndex)
	require.Len(t, authored.Tx.TxIn, 1)
	require.Equal(t, fixture.utxo.OutPoint,
		authored.Tx.TxIn[0].PreviousOutPoint)
	require.Len(t, authored.Tx.TxOut, 1)
	require.Equal(t, fixture.payment, *authored.Tx.TxOut[0])

	// Default normalization remains visible on the supplied intent.
	require.IsType(t, &InputsPolicy{}, intent.Inputs)
}

// TestCreateTransactionWatchesChange verifies that CreateTransaction registers
// kept change before returning, and returns no transaction when that
// registration fails.
func TestCreateTransactionWatchesChange(t *testing.T) {
	t.Parallel()

	for _, watchErr := range []error{nil, errChainMock} {
		// Arrange: Prepare a payment that leaves change from the
		// default fixture's 100,000-sat UTXO.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()
		fixture := expectDefaultAuthoringSources(t, w, mocks)
		// Keep allocation explicit because the shared input fixture also
		// serves rejection paths that must never allocate change.
		expectFreshChangeAddress(
			t, w, mocks, defaultAccountName,
			waddrmgr.KeyScopeBIP0086, db.TaprootPubKey,
		)

		changeAddr, _, _ := expectedStoreAddress(
			t, storeDerivationAccountPubKey(t), db.TaprootPubKey, 1, 0,
		)
		mocks.syncer.On(
			"watchAddrs", w.lifetimeCtx,
			[]address.Address{changeAddr},
		).Return(watchErr).Once()

		// Act: Author the payment through the public wrapper.
		tx, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{{
				Value:    50_000,
				PkScript: fixture.payment.PkScript,
			}},
			FeeRate: defaultFeeRate,
		})

		// Assert: A registration failure returns no transaction; mock
		// cleanup verifies the single watchAddrs expectation.
		if watchErr != nil {
			require.ErrorIs(t, err, watchErr)
			require.Nil(t, tx)

			continue
		}

		require.NoError(t, err)
		require.GreaterOrEqual(t, tx.ChangeIndex, 0)
	}
}

// zeroChangePayment returns the payment that leaves exactly zero change from
// the default fixture's 100,000-sat UTXO: its value less the fee for one P2WPKH
// input, the P2WPKH payment, and the BIP0086 change output the fee is sized
// for. The fee is an independent oracle built from txsizes rather than taken
// from the wallet's own selection.
func zeroChangePayment() int64 {
	payment := &wire.TxOut{
		PkScript: make([]byte, txsizes.P2WPKHPkScriptSize),
	}
	size := txsizes.EstimateVirtualSize(
		0, 0, 1, 0, []*wire.TxOut{payment}, txsizes.P2TRPkScriptSize,
	)
	fee := txrules.FeeForSerializeSize(defaultFeeRate.Val(), size)

	return 100_000 - int64(fee)
}

// TestAuthoringFailedSelectionCommitsNoChange is a regression test for change
// addresses that failed attempts used to consume. Selection fails before change
// is judged, so neither public wrapper may commit a change address; the strict
// Store mock fails any allocation.
func TestAuthoringFailedSelectionCommitsNoChange(t *testing.T) {
	t.Parallel()

	t.Run("create transaction", func(t *testing.T) {
		t.Parallel()

		// Arrange: Pay more than the fixture's single 100,000-sat UTXO
		// holds.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		payment := wire.TxOut{
			Value: 200_000, PkScript: fixture.payment.PkScript,
		}

		// Act: Author the payment.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{payment},
			FeeRate: defaultFeeRate,
		})

		// Assert: Selection fails without a result.
		var sourceErr txauthor.InputSourceError
		require.ErrorAs(t, err, &sourceErr)
		require.Nil(t, authored)
	})

	t.Run("fund psbt", func(t *testing.T) {
		t.Parallel()

		// Arrange: Request more than the fixture's single 100,000-sat
		// UTXO holds.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		packet := newPaymentPacket(t, wire.TxOut{
			Value: 200_000, PkScript: fixture.payment.PkScript,
		})

		// Act: Fund the packet.
		result, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})

		// Assert: Selection fails without a result.
		var sourceErr txauthor.InputSourceError
		require.ErrorAs(t, err, &sourceErr)
		require.Nil(t, result)
	})
}

// TestAuthoringZeroChangeCommitsNoChange is a regression test for change
// addresses that zero-change attempts used to consume. The payment leaves
// exactly nothing for change, so neither public wrapper may commit a change
// address; the strict Store mock fails any allocation.
func TestAuthoringZeroChangeCommitsNoChange(t *testing.T) {
	t.Parallel()

	t.Run("create transaction", func(t *testing.T) {
		t.Parallel()

		// Arrange: Pay the fixture's UTXO less the fee alone.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		payment := wire.TxOut{
			Value:    zeroChangePayment(),
			PkScript: fixture.payment.PkScript,
		}

		// Act: Author the payment.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{payment},
			FeeRate: defaultFeeRate,
		})

		// Assert: Only the payment is paid and no change is reported.
		require.NoError(t, err)
		require.Equal(t, -1, authored.ChangeIndex)
		require.Len(t, authored.Tx.TxOut, 1)
		require.Equal(t, payment, *authored.Tx.TxOut[0])
	})

	t.Run("fund psbt", func(t *testing.T) {
		t.Parallel()

		// Arrange: Request the fixture's UTXO less the fee alone, and
		// register the reads and lease funding performs.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectFunding(t, w, mocks, fixture)

		payment := wire.TxOut{
			Value:    zeroChangePayment(),
			PkScript: fixture.payment.PkScript,
		}
		packet := newPaymentPacket(t, payment)

		// Act: Fund the packet.
		result, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})

		// Assert: Only the payment is paid and no change is reported.
		require.NoError(t, err)
		require.Equal(t, int32(-1), result.ChangeIndex)
		require.Len(t, result.Packet.UnsignedTx.TxOut, 1)
		require.Equal(t, payment, *result.Packet.UnsignedTx.TxOut[0])
	})
}

// TestAuthoringKeptChangeCommitsOneChange verifies that a payment keeping
// change commits exactly one change address, through either public wrapper,
// and that the change output pays that committed address.
func TestAuthoringKeptChangeCommitsOneChange(t *testing.T) {
	t.Parallel()

	t.Run("create transaction", func(t *testing.T) {
		t.Parallel()

		// Arrange: Pay half the fixture's UTXO and permit one change
		// allocation.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		changeScript := expectKeptChange(t, w, mocks)
		payment := wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		}

		// Act: Author the payment.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{payment},
			FeeRate: defaultFeeRate,
		})

		// Assert: The change output pays the one committed script.
		require.NoError(t, err)
		require.GreaterOrEqual(t, authored.ChangeIndex, 0)
		require.Equal(
			t, changeScript,
			authored.Tx.TxOut[authored.ChangeIndex].PkScript,
		)
	})

	t.Run("fund psbt", func(t *testing.T) {
		t.Parallel()

		// Arrange: Request half the fixture's UTXO, permit one change
		// allocation, and register the reads and lease funding
		// performs.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectFunding(t, w, mocks, fixture)
		changeScript := expectKeptChange(t, w, mocks)

		packet := newPaymentPacket(t, wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		})

		// Act: Fund the packet.
		result, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})

		// Assert: The change output pays the one committed script.
		require.NoError(t, err)
		require.GreaterOrEqual(t, result.ChangeIndex, int32(0))

		txOuts := result.Packet.UnsignedTx.TxOut
		require.Equal(
			t, changeScript, txOuts[result.ChangeIndex].PkScript,
		)
	})
}

// TestAuthoringIndeterminateChangeCommit verifies that an ambiguous change
// allocation commit reaches both public wrappers as ErrIndeterminateCommit
// with no result. The allocation is attempted once and never retried, nothing
// is registered, and FundPsbt leases nothing and does not report the failure
// as an ambiguous reservation.
func TestAuthoringIndeterminateChangeCommit(t *testing.T) {
	t.Parallel()

	t.Run("create transaction", func(t *testing.T) {
		t.Parallel()

		// Arrange: Pay half the fixture's UTXO so change is kept, and
		// make the Store report an ambiguous allocation commit. No
		// watch expectation is registered, so a watch would fail the
		// strict mocks.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectIndeterminateChangeCommit(w, mocks)

		payment := wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		}

		// Act: Author the payment.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{payment},
			FeeRate: defaultFeeRate,
		})

		// Assert: The shared identity is returned without a result
		// after exactly one allocation attempt.
		require.ErrorIs(t, err, ErrIndeterminateCommit)
		require.Nil(t, authored)
	})

	t.Run("fund psbt", func(t *testing.T) {
		t.Parallel()

		// Arrange: Request half the fixture's UTXO so change is kept,
		// and make the Store report an ambiguous allocation commit. No
		// watch or lease expectation is registered, so either would
		// fail the strict mocks.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectIndeterminateChangeCommit(w, mocks)

		packet := newPaymentPacket(t, wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		})

		// Act: Fund the packet.
		result, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})

		// Assert: The shared identity is returned without a result
		// after exactly one allocation attempt, and is not reported as
		// an ambiguous reservation.
		require.ErrorIs(t, err, ErrIndeterminateCommit)
		require.Nil(t, result)

		var reservationErr *FundReservationError
		require.NotErrorAs(t, err, &reservationErr)
	})
}

// TestAuthoringChangeScriptInfoMismatch verifies that both public wrappers
// refuse to pay kept change to a committed script that does not match the
// ChangeScriptInfo the fee was sized and the dust rule judged for. The resolved
// BIP0086 account expects P2TR change, while the Store commits a P2WPKH child.
func TestAuthoringChangeScriptInfoMismatch(t *testing.T) {
	t.Parallel()

	t.Run("create transaction", func(t *testing.T) {
		t.Parallel()

		// Arrange: Keep change on the default BIP0086 account, but
		// commit a P2WPKH child. No watch expectation is registered,
		// so a watch would fail the strict mocks.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectFreshChangeAddress(
			t, w, mocks, defaultAccountName,
			waddrmgr.KeyScopeBIP0086, db.WitnessPubKey,
		)

		payment := wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		}

		// Act: Author the payment.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{payment},
			FeeRate: defaultFeeRate,
		})

		// Assert: The mismatch fails authoring without a result.
		require.ErrorIs(t, err, txauthor.ErrChangeScriptInfoMismatch)
		require.Nil(t, authored)
	})

	t.Run("fund psbt", func(t *testing.T) {
		t.Parallel()

		// Arrange: Keep change on the default BIP0086 account, but
		// commit a P2WPKH child. No watch or lease expectation is
		// registered, so either would fail the strict mocks.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()

		fixture := expectDefaultAuthoringSources(t, w, mocks)
		expectFreshChangeAddress(
			t, w, mocks, defaultAccountName,
			waddrmgr.KeyScopeBIP0086, db.WitnessPubKey,
		)

		packet := newPaymentPacket(t, wire.TxOut{
			Value: 50_000, PkScript: fixture.payment.PkScript,
		})

		// Act: Fund the packet.
		result, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})

		// Assert: The mismatch fails funding without a result.
		require.ErrorIs(t, err, txauthor.ErrChangeScriptInfoMismatch)
		require.Nil(t, result)
	})
}

// expectIndeterminateChangeCommit makes the one default-account change
// allocation report an ambiguous commit.
func expectIndeterminateChangeCommit(w *Wallet, mocks *mockWalletDeps) {
	params := db.NewDerivedAddressParams{
		WalletID:    w.id,
		AccountName: defaultAccountName,
		Scope:       db.KeyScope(waddrmgr.KeyScopeBIP0086),
		Change:      true,
	}
	commitErr := fmt.Errorf("allocate change: %w", db.ErrIndeterminateCommit)
	mocks.store.On(
		"NewDerivedAddresses", mock.Anything, params, uint32(1),
	).Return(nil, commitErr).Once()
}

// newPaymentPacket returns an unfunded PSBT packet requesting payment.
func newPaymentPacket(t *testing.T, payment wire.TxOut) *psbt.Packet {
	t.Helper()

	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(&payment)

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	return packet
}

// authoringWrapper names the public authoring wrapper a test drives.
func authoringWrapper(fundPsbt bool) string {
	if fundPsbt {
		return "fund psbt"
	}

	return "create transaction"
}

// expectFunding registers the Store reads and lease FundPsbt performs once
// authoring of the default fixture succeeds.
func expectFunding(t *testing.T, w *Wallet, mocks *mockWalletDeps,
	fixture defaultAuthoringFixture) {

	t.Helper()

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id, OutPoint: fixture.utxo.OutPoint,
	}).Return(&fixture.utxo, nil).Once()
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id, Txid: fixture.utxo.OutPoint.Hash,
	}).Return(testStoreTxDetail(
		fixture.utxo.OutPoint.Hash, wire.NewTxOut(
			int64(fixture.utxo.Amount), fixture.utxo.PkScript,
		),
	), nil).Once()

	// Input decoration needs the input's full derivation metadata.
	fingerprint := uint32(1)
	mocks.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID: w.id, ScriptPubKey: fixture.utxo.PkScript,
	}).Return(&db.AddressInfo{
		ScriptPubKey:         fixture.utxo.PkScript,
		AddrType:             db.WitnessPubKey,
		HasDerivationPath:    true,
		AccountNumber:        new(uint32),
		KeyScope:             db.KeyScope(waddrmgr.KeyScopeBIP0084),
		MasterKeyFingerprint: &fingerprint,
		PubKey:               fixture.inputKey.PubKey().SerializeCompressed(),
	}, nil).Once()

	mocks.store.On("LeaseOutputs", mock.Anything, mock.Anything).
		Return([]db.LeasedOutput(nil), nil).Once()
}

// TestCreateTransactionConfirmationHeight checks public automatic selection
// against the processed tip when cached chain notifications disagree.
func TestCreateTransactionConfirmationHeight(t *testing.T) {
	t.Parallel()

	t.Run("accept processed tip coin", func(t *testing.T) {
		t.Parallel()

		// Arrange: the input fixture is confirmed at processed height 100,
		// while the cached chain notification still reports height 99.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()
		fixture := expectDefaultAuthoringSources(t, w, mocks)
		mocks.chain.On("BlockStamp").Return(
			&waddrmgr.BlockStamp{Height: 99}, nil,
		).Maybe()

		// Act: request one confirmation through the public authoring API.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{fixture.payment},
			Inputs:  &InputsPolicy{MinConfs: 1},
			FeeRate: defaultFeeRate,
		})

		// Assert: the processed-tip coin funds the payment despite the
		// lagging cache, matching a one-confirmation listing.
		require.NoError(t, err)
		require.Len(t, authored.Tx.TxIn, 1)
		require.Equal(t, fixture.utxo.OutPoint,
			authored.Tx.TxIn[0].PreviousOutPoint)
	})

	t.Run("reject under confirmed coin", func(t *testing.T) {
		t.Parallel()

		// Arrange: a cached pre-rollback height of 101 cannot give the
		// processed-tip coin a second confirmation. No change is allocated.
		w, mocks := createStartedSQLWalletWithMocks(t)
		mocks.syncer.On("syncState").Return(syncStateSynced).Once()
		fixture := expectDefaultAuthoringSources(t, w, mocks)
		mocks.chain.On("BlockStamp").Return(
			&waddrmgr.BlockStamp{Height: 101}, nil,
		).Maybe()

		// Act: require two confirmations for the same one-confirmation coin.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{fixture.payment},
			Inputs:  &InputsPolicy{MinConfs: 2},
			FeeRate: defaultFeeRate,
		})

		// Assert: the public funding error and nil result show that the
		// confirmation floor is preserved after the processed tip rolls back.
		var sourceErr txauthor.InputSourceError
		require.ErrorAs(t, err, &sourceErr)
		require.Nil(t, authored)
	})
}

// TestCreateTransactionInvalidIntent tests that an error is returned when an
// invalid transaction intent is provided.
func TestCreateTransactionInvalidIntent(t *testing.T) {
	t.Parallel()

	// Arrange.
	w, mocks := createStartedWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	intent := &TxIntent{
		Outputs: []wire.TxOut{}, // No outputs
	}

	// Act.
	tx, err := w.CreateTransaction(t.Context(), intent)

	// Assert.
	require.ErrorIs(t, err, ErrNoTxOutputs)
	require.Nil(t, tx)
}

// TestCreateTransactionAccountNotFound tests that an error is returned when
// the specified account is not found.
func TestCreateTransactionAccountNotFound(t *testing.T) {
	t.Parallel()

	// Arrange.
	w, mocks := createStartedWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(privKey.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)
	validPkScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	validOutput := wire.TxOut{Value: 10000, PkScript: validPkScript}
	validUTXO := wire.OutPoint{Hash: [32]byte{1}, Index: 0}

	intent := &TxIntent{
		Outputs: []wire.TxOut{validOutput},
		Inputs: &InputsManual{
			UTXOs: []wire.OutPoint{validUTXO},
		},
		ChangeSource: &ScopedAccount{
			AccountName: "unknown",
			KeyScope:    waddrmgr.KeyScopeBIP0086,
		},
		FeeRate: btcunit.NewSatPerKVByte(1000),
	}

	// resolveChangeAccount goes through w.store.GetAccount instead of
	// the legacy waddrmgr FetchScopedKeyManager + LookupAccount path. The
	// wrapped ErrAccountNotFound bubbles up through CreateTransaction.
	mocks.store.On("GetAccount", mock.Anything,
		mock.MatchedBy(func(q db.GetAccountQuery) bool {
			return q.Name != nil && *q.Name == "unknown"
		}),
	).Return(nil, db.ErrAccountNotFound)

	// Act.
	tx, err := w.CreateTransaction(t.Context(), intent)

	// Assert.
	require.ErrorIs(t, err, ErrAccountNotFound)
	require.Nil(t, tx)
}

// TestResolveChangeAccountRedirectsDefaultImported verifies how change is
// routed for imported accounts: a non-default imported xpub account keeps its
// own change destination, while the reserved imported alias redirects change
// to derived account 0 resolved by number (so it follows a renamed account 0
// rather than assuming the literal "default" name).
func TestResolveChangeAccountRedirectsDefaultImported(t *testing.T) {
	t.Parallel()

	defaultAccountNum := uint32(waddrmgr.DefaultAccountNum)

	testCases := []struct {
		name string

		// accountName is the change account requested by the caller.
		accountName string

		// derivedName, when non-empty, is the current name of derived
		// account 0 returned by the by-number resolution. It is only
		// looked up for the reserved imported alias.
		derivedName string

		// expectedChangeAccount is the account name the change script
		// is finally derived under.
		expectedChangeAccount string
	}{
		{
			name:                  "imported xpub account",
			accountName:           "cold",
			expectedChangeAccount: "cold",
		},
		{
			name:                  "default imported redirects to account 0",
			accountName:           db.DefaultImportedAccountName,
			derivedName:           waddrmgr.DefaultAccountName,
			expectedChangeAccount: waddrmgr.DefaultAccountName,
		},
		{
			name:                  "default imported follows renamed account 0",
			accountName:           db.DefaultImportedAccountName,
			derivedName:           "renamed-default",
			expectedChangeAccount: "renamed-default",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w, mocks := createSQLWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			scope := waddrmgr.KeyScopeBIP0084
			isImportedAlias := tc.derivedName != ""

			// The reserved imported alias has no account row on the
			// SQL/runtime store, so resolveChangeAccount must not look it
			// up by name. Only a real named account is resolved that way.
			if !isImportedAlias {
				mocks.store.On("GetAccount", mock.Anything,
					db.GetAccountQuery{
						WalletID:    w.id,
						Scope:       db.KeyScope(scope),
						Name:        &tc.accountName,
						SkipBalance: true,
					},
				).Return(&db.AccountInfo{
					AccountName: tc.accountName,
					IsImported:  true,
					AddrSchema: db.ScopeAddrMap[db.KeyScope(
						scope,
					)],
				}, nil).Once()
			}

			// The reserved imported alias resolves derived account 0 by
			// number to follow a possible rename and uses account 0's
			// effective schema for the change script.
			if isImportedAlias {
				mocks.store.On("GetAccount", mock.Anything,
					db.GetAccountQuery{
						WalletID:      w.id,
						Scope:         db.KeyScope(scope),
						AccountNumber: &defaultAccountNum,
						SkipBalance:   true,
					},
				).Return(&db.AccountInfo{
					AccountNumber: &defaultAccountNum,
					AccountName:   tc.derivedName,
					AddrSchema: db.ScopeAddrMap[db.KeyScope(
						scope,
					)],
				}, nil).Once()
			}

			changeScript := expectFreshChangeAddress(
				t, w, mocks, tc.expectedChangeAccount, scope,
				db.WitnessPubKey,
			)

			account, _, err := w.resolveChangeAccount(
				t.Context(), &ScopedAccount{
					AccountName: tc.accountName,
					KeyScope:    scope,
				},
			)
			require.NoError(t, err)

			change, err := w.allocateChangeAddress(
				t.Context(), scope, account,
			)
			require.NoError(t, err)
			require.Equal(t, changeScript, change.ScriptPubKey)

			// The imported alias change path must not hit the by-name
			// lookup; before the fix it did and failed on SQL backends.
			if isImportedAlias {
				mocks.store.AssertNotCalled(t, "GetAccount",
					mock.Anything, db.GetAccountQuery{
						WalletID: w.id,
						Scope:    db.KeyScope(scope),
						Name:     &tc.accountName,
					})
			}
		})
	}
}

// TestResolveChangeAccountDefaultImportedMissingAccountZero verifies that a
// not-found error while resolving derived account 0 for default-imported
// change surfaces as the wallet-level ErrAccountNotFound.
func TestResolveChangeAccountDefaultImportedMissingAccountZero(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)
	scope := waddrmgr.KeyScopeBIP0084
	accountName := db.DefaultImportedAccountName

	// The imported alias is not looked up by name; change redirects
	// straight to derived account 0, resolved by number, which here
	// reports not found.
	mocks.store.On("GetAccount", mock.Anything,
		mock.MatchedBy(func(q db.GetAccountQuery) bool {
			return q.AccountNumber != nil &&
				*q.AccountNumber == waddrmgr.DefaultAccountNum
		}),
	).Return(nil, db.ErrAccountNotFound).Once()

	_, _, err := w.resolveChangeAccount(
		t.Context(), &ScopedAccount{
			AccountName: accountName,
			KeyScope:    scope,
		},
	)
	require.ErrorIs(t, err, ErrAccountNotFound)
}

// TestResolveChangeAccountImportedAliasBypassesGetAccount verifies that change
// directed at the reserved imported alias succeeds on a SQL/runtime backend,
// where that alias has no account row. The alias cannot derive its own change,
// so resolveChangeAccount must skip the by-name lookup (which would fail with
// ErrAccountNotFound) and redirect change to derived account 0. Before the fix
// the unconditional by-name lookup ran first and the change path errored out
// before it could redirect.
func TestResolveChangeAccountImportedAliasBypassesGetAccount(t *testing.T) {
	t.Parallel()

	w, mocks := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	scope := waddrmgr.KeyScopeBIP0084
	accountName := db.DefaultImportedAccountName
	derivedAccount := uint32(waddrmgr.DefaultAccountNum)

	// The imported alias has no account row, so a real GetAccount by name
	// returns ErrAccountNotFound. Wire that same answer here: the fix must
	// avoid calling it at all, which AssertNotCalled below verifies, rather
	// than depending on the mock's unexpected-call panic.
	mocks.store.On("GetAccount", mock.Anything,
		db.GetAccountQuery{
			WalletID:    w.id,
			Scope:       db.KeyScope(scope),
			Name:        &accountName,
			SkipBalance: true,
		},
	).Return(nil, db.ErrAccountNotFound).Maybe()

	// Change redirects to derived account 0, resolved by number, whose
	// effective schema drives the change script.
	mocks.store.On("GetAccount", mock.Anything,
		db.GetAccountQuery{
			WalletID:      w.id,
			Scope:         db.KeyScope(scope),
			AccountNumber: &derivedAccount,
			SkipBalance:   true,
		},
	).Return(&db.AccountInfo{
		AccountNumber: &derivedAccount,
		AccountName:   waddrmgr.DefaultAccountName,
		AddrSchema:    db.ScopeAddrMap[db.KeyScope(scope)],
	}, nil).Once()

	changeScript := expectFreshChangeAddress(
		t, w, mocks, waddrmgr.DefaultAccountName, scope,
		db.WitnessPubKey,
	)

	account, _, err := w.resolveChangeAccount(
		t.Context(), &ScopedAccount{
			AccountName: accountName,
			KeyScope:    scope,
		},
	)
	require.NoError(t, err)

	change, err := w.allocateChangeAddress(t.Context(), scope, account)
	require.NoError(t, err)
	require.Equal(t, changeScript, change.ScriptPubKey)

	// The imported alias must redirect to account 0 without an account
	// existence check by name. Before the fix GetAccount by name runs first
	// and fails.
	mocks.store.AssertNotCalled(t, "GetAccount", mock.Anything,
		db.GetAccountQuery{
			WalletID: w.id,
			Scope:    db.KeyScope(scope),
			Name:     &accountName,
		})
}

// TestChangeScriptInfoOf verifies that the ChangeScriptInfo authoring sizes the
// fee and judges dust by matches the change scripts the store actually derives,
// for every key address type an account can derive change for.
func TestChangeScriptInfoOf(t *testing.T) {
	t.Parallel()

	accountPubKey := storeDerivationAccountPubKey(t)

	for _, addrType := range []db.AddressType{
		db.PubKeyHash, db.NestedWitnessPubKey, db.WitnessPubKey,
		db.TaprootPubKey,
	} {
		// Arrange: Derive the store's first internal child of the type.
		_, changeScript, _ := expectedStoreAddress(
			t, accountPubKey, addrType, 1, 0,
		)
		walletType, err := addresstype.ToWallet(addrType, false)
		require.NoError(t, err)

		// Act: Resolve the change script info of the same type.
		info, err := changeScriptInfoOf(walletType)

		// Assert: The info is that of the derived change script.
		require.NoError(t, err)
		require.Equal(
			t, txauthor.NewChangeScriptInfo(changeScript), info, addrType,
		)
	}

	// A bare public key has no fixed script to author change for.
	_, err := changeScriptInfoOf(waddrmgr.RawPubKey)
	require.ErrorIs(t, err, ErrUnsupportedAddressType)
}

// TestAllocateChangeAddressFailure verifies that a failed change allocation is
// returned to the authoring wrapper rather than yielding a change address, now
// that allocation no longer runs inside txauthor's change callback.
func TestAllocateChangeAddressFailure(t *testing.T) {
	t.Parallel()

	// Arrange: A SQL wallet whose Store refuses the change allocation.
	w, mocks := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	scope := waddrmgr.KeyScopeBIP0084
	account := &db.AccountInfo{AccountName: defaultAccountName}
	mocks.store.On("NewDerivedAddresses", mock.Anything,
		db.NewDerivedAddressParams{
			WalletID:    w.id,
			AccountName: defaultAccountName,
			Scope:       db.KeyScope(scope),
			Change:      true,
		}, uint32(1),
	).Return(nil, errDBMock).Once()

	// Act: Allocate change on the account.
	change, err := w.allocateChangeAddress(t.Context(), scope, account)

	// Assert: The Store failure is returned and no address is produced.
	// The public address error keeps the Store's message but not its chain.
	require.EqualError(t, err, errDBMock.Error())
	require.Nil(t, change)
}

// TestFilterEligibleOutputsIncludesWatchOnlyOutputs verifies that tx authoring
// does not reject wallet-owned watch-only UTXOs before signing.
func TestFilterEligibleOutputsIncludesWatchOnlyOutputs(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)

	accountName := "watch"
	account := uint32(9)
	targetScope := waddrmgr.KeyScopeBIP0084
	currentBlock := &waddrmgr.BlockStamp{Height: 100}
	script := singleAddrPkScript(t)
	outPoint := wire.OutPoint{Hash: [32]byte{3}, Index: 0}
	unspent := []db.UtxoInfo{
		{
			OutPoint: outPoint,
			Amount:   btcutil.Amount(10000),
			PkScript: script,
			Height:   100,
		},
	}

	// The store enriches each UTXO with its account, scope and lock
	// state and ListUTXOs is already narrowed to (Scope, AccountName), so
	// filtering no longer issues a per-UTXO GetAddress lookup. A
	// wallet-owned watch-only output surfaced by the store must therefore
	// survive filtering.
	scope := db.KeyScope(targetScope)
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &accountName,
	}).Return(unspent, nil).Once()

	eligible, err := w.filterEligibleOutputs(
		t.Context(), &targetScope, accountName, account, 1,
		currentBlock,
	)

	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, outPoint, eligible[0].OutPoint)
}

// TestFilterEligibleOutputsTrustsStoreScopeFilter verifies that UTXO filtering
// trusts the store's (Scope, AccountName) narrowing and the authoritative
// per-UTXO KeyScope, rather than re-deriving a scope from the script type or
// issuing a per-UTXO GetAddress re-check.
func TestFilterEligibleOutputsTrustsStoreScopeFilter(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)

	accountName := "mixed"
	account := uint32(7)
	targetScope := waddrmgr.KeyScopeBIP0049Plus
	currentBlock := &waddrmgr.BlockStamp{Height: 100}

	bip49Script := singleAddrPkScript(t)
	bip49OutPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}

	// ListUTXOs is queried with the target scope, so the store only
	// returns UTXOs that belong to it, each enriched with its
	// authoritative persisted KeyScope. A BIP0084 UTXO under the same
	// account would never be returned for a BIP0049Plus query.
	unspent := []db.UtxoInfo{
		{
			OutPoint: bip49OutPoint,
			Amount:   btcutil.Amount(10000),
			PkScript: bip49Script,
			Height:   100,
			KeyScope: db.KeyScopeBIP0049Plus,
		},
	}

	scope := db.KeyScope(targetScope)
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &accountName,
	}).Return(unspent, nil).Once()

	eligible, err := w.filterEligibleOutputs(
		t.Context(), &targetScope, accountName, account, 1,
		currentBlock,
	)

	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, bip49OutPoint, eligible[0].OutPoint)
}

// singleAddrPkScript builds a standard single-address P2WPKH pkScript that
// ExtractPkScriptAddrs resolves to exactly one address. Coin-selection
// filtering treats such scripts as spendable, so eligible-output tests use it
// for UTXOs that must survive the single-address spendability gate.
func singleAddrPkScript(t *testing.T) []byte {
	t.Helper()

	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(privKey.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return pkScript
}

// bareMultisigPkScript builds a bare 1-of-2 multisig pkScript. Even when the
// wallet owns one of the two member pubkeys, ExtractPkScriptAddrs resolves it
// to two addresses, so the single-address spendability gate excludes it from
// automatic coin selection.
func bareMultisigPkScript(t *testing.T) []byte {
	t.Helper()

	walletKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	otherKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	walletMember, err := address.NewAddressPubKey(
		walletKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)
	otherMember, err := address.NewAddressPubKey(
		otherKey.PubKey().SerializeCompressed(), &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.MultiSigScript(
		[]*address.AddressPubKey{walletMember, otherMember}, 1,
	)
	require.NoError(t, err)

	return pkScript
}

// TestFilterEligibleOutputsExcludesBareMultisig verifies that automatic coin
// selection distinguishes wallet *ownership* from wallet *spendability*. The
// store's ListUTXOs surfaces an output the moment one of its member pubkeys
// belongs to the wallet, but a bare multisig output may require keys the
// wallet does not hold. The single-address spendability gate must therefore
// drop the bare-multisig UTXO while letting an ordinary single-address UTXO
// through.
func TestFilterEligibleOutputsExcludesBareMultisig(t *testing.T) {
	t.Parallel()

	// Arrange.
	w, mocks := createTestWalletWithMocks(t)

	accountName := "mixed"
	account := uint32(5)
	targetScope := waddrmgr.KeyScopeBIP0084
	currentBlock := &waddrmgr.BlockStamp{Height: 100}

	// One UTXO is a normal single-address P2WPKH output (spendable); the
	// other is a bare multisig the wallet only partly owns (not spendable
	// on its own).
	singleOutPoint := wire.OutPoint{Hash: [32]byte{1}, Index: 0}
	multisigOutPoint := wire.OutPoint{Hash: [32]byte{2}, Index: 0}
	unspent := []db.UtxoInfo{
		{
			OutPoint: singleOutPoint,
			Amount:   btcutil.Amount(10000),
			PkScript: singleAddrPkScript(t),
			Height:   100,
		},
		{
			OutPoint: multisigOutPoint,
			Amount:   btcutil.Amount(20000),
			PkScript: bareMultisigPkScript(t),
			Height:   100,
		},
	}

	scope := db.KeyScope(targetScope)
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &accountName,
	}).Return(unspent, nil).Once()

	// Act.
	eligible, err := w.filterEligibleOutputs(
		t.Context(), &targetScope, accountName, account, 1,
		currentBlock,
	)

	// Assert: only the single-address output survives filtering; the
	// bare-multisig output is excluded despite being wallet-owned.
	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, singleOutPoint, eligible[0].OutPoint)
}

// TestGetEligibleUTXOsNilSourceResolvesDefaultAccount verifies that implicit
// coin selection (a nil InputsPolicy.Source) resolves the BIP86 default
// account by number 0 to its current name before listing UTXOs, and that a
// renamed default account still contributes its spendable UTXOs. Filtering
// ListUTXOs by the literal "default" name would miss account-0 UTXOs after a
// rename, so the listing must be narrowed to the resolved name instead.
func TestGetEligibleUTXOsNilSourceResolvesDefaultAccount(t *testing.T) {
	t.Parallel()

	// Arrange.
	w, mocks := createTestWalletWithMocks(t)

	// The default account (number 0) has been renamed away from "default".
	renamedName := "renamed-default"
	defaultAccountNum := uint32(waddrmgr.DefaultAccountNum)
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)

	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()

	// The default account must be resolved by number 0, never by the
	// literal "default" name.
	mocks.store.On("GetAccount", mock.Anything,
		mock.MatchedBy(func(q db.GetAccountQuery) bool {
			return q.WalletID == w.id && q.Scope == scope &&
				q.Name == nil && q.AccountNumber != nil &&
				*q.AccountNumber == waddrmgr.DefaultAccountNum
		}),
	).Return(&db.AccountInfo{
		AccountNumber: &defaultAccountNum,
		AccountName:   renamedName,
	}, nil).Once()

	// UTXOs must be listed under the resolved (renamed) account name.
	outPoint := wire.OutPoint{Hash: [32]byte{4}, Index: 0}
	unspent := []db.UtxoInfo{
		{
			OutPoint: outPoint,
			Amount:   btcutil.Amount(10000),
			PkScript: singleAddrPkScript(t),
			Height:   100,
		},
	}
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &renamedName,
	}).Return(unspent, nil).Once()

	// Act: a nil coin source selects the default account implicitly.
	eligible, err := w.getEligibleUTXOs(t.Context(), nil, 1)

	// Assert: the renamed default account still yields its spendable UTXO.
	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, outPoint, eligible[0].OutPoint)
}

// TestGetEligibleUTXOsScopedAccountValue verifies value-form scoped account
// sources dispatch to the account selection path.
func TestGetEligibleUTXOsScopedAccountValue(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)

	accountName := "value-account"
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	outPoint := wire.OutPoint{Hash: [32]byte{5}, Index: 0}
	unspent := []db.UtxoInfo{{
		OutPoint: outPoint,
		Amount:   btcutil.Amount(10000),
		PkScript: singleAddrPkScript(t),
		Height:   100,
	}}

	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       scope,
		Name:        &accountName,
		SkipBalance: true,
	}).Return(&db.AccountInfo{AccountName: accountName}, nil).Once()
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &accountName,
	}).Return(unspent, nil).Once()

	eligible, err := w.getEligibleUTXOs(
		t.Context(), ScopedAccount{
			AccountName: accountName,
			KeyScope:    waddrmgr.KeyScopeBIP0084,
		}, 1,
	)
	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, outPoint, eligible[0].OutPoint)
}

// TestGetEligibleUTXOsImportedAccountBypassesGetAccount verifies that coin
// selection from the reserved imported alias does not require an account row.
// SQL raw imported addresses have no account row by design, while kvdb legacy
// raw imports still carry the imported alias account metadata, so the selection
// path must skip the GetAccount existence check and locally filter both shapes
// out of the wallet-wide UTXO list.
func TestGetEligibleUTXOsImportedAccountBypassesGetAccount(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)

	accountName := db.DefaultImportedAccountName
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0084)
	rawOutPoint := wire.OutPoint{Hash: [32]byte{7}, Index: 0}
	legacyOutPoint := wire.OutPoint{Hash: [32]byte{8}, Index: 0}
	derivedOutPoint := wire.OutPoint{Hash: [32]byte{9}, Index: 0}
	otherScopePoint := wire.OutPoint{Hash: [32]byte{10}, Index: 0}
	unspent := []db.UtxoInfo{{
		OutPoint: rawOutPoint,
		Amount:   btcutil.Amount(10000),
		PkScript: singleAddrPkScript(t),
		Height:   100,
	}, {
		OutPoint:    legacyOutPoint,
		Amount:      btcutil.Amount(10000),
		PkScript:    singleAddrPkScript(t),
		Height:      100,
		KeyScope:    scope,
		AccountName: db.DefaultImportedAccountName,
	}, {
		OutPoint:    derivedOutPoint,
		Amount:      btcutil.Amount(10000),
		PkScript:    singleAddrPkScript(t),
		Height:      100,
		KeyScope:    scope,
		AccountName: waddrmgr.DefaultAccountName,
	}, {
		OutPoint:    otherScopePoint,
		Amount:      btcutil.Amount(10000),
		PkScript:    singleAddrPkScript(t),
		Height:      100,
		KeyScope:    db.KeyScopeBIP0049Plus,
		AccountName: db.DefaultImportedAccountName,
	}}

	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()

	// The imported alias has no account row, so a real GetAccount returns
	// ErrAccountNotFound. Wire that same answer here: the fix must avoid
	// calling it at all, which AssertNotCalled below verifies, rather than
	// depending on the mock's unexpected-call panic.
	mocks.store.On("GetAccount", mock.Anything,
		db.GetAccountQuery{
			WalletID:    w.id,
			Scope:       scope,
			Name:        &accountName,
			SkipBalance: true,
		},
	).Return(nil, db.ErrAccountNotFound).Maybe()

	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id,
	}).Return(unspent, nil).Once()

	eligible, err := w.getEligibleUTXOs(
		t.Context(), ScopedAccount{
			AccountName: accountName,
			KeyScope:    waddrmgr.KeyScopeBIP0084,
		}, 1,
	)
	require.NoError(t, err)
	require.Len(t, eligible, 2)
	require.Equal(t, rawOutPoint, eligible[0].OutPoint)
	require.Equal(t, legacyOutPoint, eligible[1].OutPoint)

	// The imported alias must reach ListUTXOs without an account existence
	// check. Before the fix GetAccount runs first and fails.
	mocks.store.AssertNotCalled(t, "GetAccount", mock.Anything,
		mock.Anything)
}

// TestGetEligibleUTXOsSourceUTXOsValue verifies value-form explicit UTXO
// sources dispatch to the list selection path.
func TestGetEligibleUTXOsSourceUTXOsValue(t *testing.T) {
	t.Parallel()

	w, mocks := createTestWalletWithMocks(t)

	outPoint := wire.OutPoint{Hash: [32]byte{6}, Index: 0}
	credit := &db.UtxoInfo{
		OutPoint: outPoint,
		Amount:   btcutil.Amount(10000),
		PkScript: singleAddrPkScript(t),
		Height:   100,
	}

	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(credit, nil).Once()

	eligible, err := w.getEligibleUTXOs(
		t.Context(), CoinSourceUTXOs{
			UTXOs: []wire.OutPoint{outPoint},
		}, 1,
	)
	require.NoError(t, err)
	require.Len(t, eligible, 1)
	require.Equal(t, outPoint, eligible[0].OutPoint)
}

// TestGetEligibleUTXOsNilSourceAccountNotFound verifies that a not-found error
// from resolving the default account by number surfaces as the wallet-level
// ErrAccountNotFound, matching the explicit scoped-account path.
func TestGetEligibleUTXOsNilSourceAccountNotFound(t *testing.T) {
	t.Parallel()

	// Arrange.
	w, mocks := createTestWalletWithMocks(t)

	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()

	// The default-account resolution by number 0 reports not found.
	mocks.store.On("GetAccount", mock.Anything,
		mock.MatchedBy(func(q db.GetAccountQuery) bool {
			return q.AccountNumber != nil &&
				*q.AccountNumber == waddrmgr.DefaultAccountNum
		}),
	).Return(nil, db.ErrAccountNotFound).Once()

	// Act.
	eligible, err := w.getEligibleUTXOs(t.Context(), nil, 1)

	// Assert: the store-level not-found is wrapped as the wallet error.
	require.ErrorIs(t, err, ErrAccountNotFound)
	require.Nil(t, eligible)
}

// expectManualCoinbaseSources configures the shared public authoring reads at
// processed height 100. The supplied coinbase and cached heights distinguish
// the maturity cases; callers retain change and watch expectations themselves.
func expectManualCoinbaseSources(t *testing.T, w *Wallet,
	mocks *mockWalletDeps, coinbaseHeight uint32,
	cachedHeight int32) *db.UtxoInfo {

	t.Helper()

	ctx := t.Context()

	// Pin the processed tip for both boundaries. The divergent cache is
	// optional because correct authoring never uses it for eligibility.
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()
	mocks.syncer.On("syncedTo", ctx).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.chain.On("BlockStamp").Return(
		&waddrmgr.BlockStamp{Height: cachedHeight}, nil,
	).Maybe()

	// Authoring loads change-account metadata before checking the coin,
	// including on the immature rejection path.
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)
	mocks.store.On("GetAccount", ctx, db.GetAccountQuery{
		WalletID: w.id, Scope: scope, Name: &defaultAccountName,
		SkipBalance: true,
	}).Return(&db.AccountInfo{
		AccountName: defaultAccountName,
		AddrSchema:  db.ScopeAddrMap[scope],
	}, nil).Once()
	credit := &db.UtxoInfo{
		OutPoint:     validUTXO,
		Amount:       btcutil.Amount(100_000),
		PkScript:     singleAddrPkScript(t),
		Height:       coinbaseHeight,
		FromCoinBase: true,
	}
	mocks.store.On("GetUtxo", ctx, db.GetUtxoQuery{
		WalletID: w.id, OutPoint: credit.OutPoint,
	}).Return(credit, nil).Once()

	return credit
}

// TestCreateTransactionManualConfirmationHeight checks public manual-input
// maturity at the processed tip, including a cached tip ahead after rollback.
func TestCreateTransactionManualConfirmationHeight(t *testing.T) {
	t.Parallel()

	t.Run("accept mature coinbase", func(t *testing.T) {
		t.Parallel()

		// Arrange: height 1 has exactly 100 confirmations at the processed
		// tip, while the cached height 99 would incorrectly reject it.
		w, mocks := createStartedSQLWalletWithMocks(t)
		credit := expectManualCoinbaseSources(t, w, mocks, 1, 99)
		expectFreshChangeAddress(
			t, w, mocks, defaultAccountName,
			waddrmgr.KeyScopeBIP0086, db.TaprootPubKey,
		)

		// This payment keeps change, so the maintained wrapper registers
		// the committed child before returning the mature-input result.
		changeAddr, _, _ := expectedStoreAddress(
			t, storeDerivationAccountPubKey(t), db.TaprootPubKey, 1, 0,
		)
		mocks.syncer.On(
			"watchAddrs", w.lifetimeCtx,
			[]address.Address{changeAddr},
		).Return(nil).Once()

		// Act: explicitly select the boundary coin through public authoring.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{{
				Value: 99_000, PkScript: credit.PkScript,
			}},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{credit.OutPoint},
			},
			FeeRate: defaultFeeRate,
		})

		// Assert: the mature coin is selected and the exact admitted context
		// reaches the tip accessor, as checked by its required expectation.
		require.NoError(t, err)
		require.Len(t, authored.Tx.TxIn, 1)
		require.Equal(t, credit.OutPoint,
			authored.Tx.TxIn[0].PreviousOutPoint)
	})

	t.Run("reject immature coinbase", func(t *testing.T) {
		t.Parallel()

		// Arrange: height 2 has only 99 confirmations at processed height
		// 100. A cached pre-rollback height of 101 must not make it mature.
		w, mocks := createStartedSQLWalletWithMocks(t)
		credit := expectManualCoinbaseSources(t, w, mocks, 2, 101)

		// Act: explicitly select the immature coin without permitting any
		// change allocation, since eligibility must reject it first.
		authored, err := w.CreateTransaction(t.Context(), &TxIntent{
			Outputs: []wire.TxOut{{
				Value: 99_000, PkScript: credit.PkScript,
			}},
			Inputs: &InputsManual{
				UTXOs: []wire.OutPoint{credit.OutPoint},
			},
			FeeRate: defaultFeeRate,
		})

		// Assert: manual inputs retain the maturity gate and return no
		// authored transaction even when the cached chain tip is higher.
		require.ErrorIs(t, err, ErrUtxoNotEligible)
		require.Nil(t, authored)
	})
}

// TestGetEligibleUTXOsFromList verifies that policy-selected CoinSourceUTXOs
// excludes an immature coinbase output even when the requested confirmation
// target is met, while a mature coinbase survives. This keeps explicit UTXO
// selection consistent with account-based selection's coinbase-maturity gate.
// Supplied pools also exclude contingent change at zero confirmations.
func TestGetEligibleUTXOsFromList(t *testing.T) {
	t.Parallel()

	// With the tip at height 100 and regtest maturity of 100, a coinbase
	// mined at height 1 is mature (100 confirmations) while one mined at
	// height 100 is immature (1 confirmation). A minconf of 1 is satisfied
	// in both cases, so only the maturity gate can exclude the immature
	// output.
	const tipHeight = 100

	tests := []struct {
		name        string
		height      uint32
		minConfs    uint32
		coinbase    bool
		conflicted  bool
		wantInclude bool
	}{
		{
			name:        "immature coinbase excluded",
			height:      tipHeight,
			minConfs:    1,
			coinbase:    true,
			wantInclude: false,
		},
		{
			name:        "mature coinbase included",
			height:      1,
			minConfs:    1,
			coinbase:    true,
			wantInclude: true,
		},
		{
			name:       "contingent change excluded",
			height:     db.UnminedHeight,
			minConfs:   0,
			conflicted: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Supply one factual credit through the strict Store mock,
			// varying eligibility data without branching its call expectations.
			w, mocks := createTestWalletWithMocks(t)

			outPoint := wire.OutPoint{Hash: [32]byte{1}}

			source := &CoinSourceUTXOs{
				UTXOs: []wire.OutPoint{outPoint},
			}
			bs := &waddrmgr.BlockStamp{Height: tipHeight}

			credit := &db.UtxoInfo{
				OutPoint:         outPoint,
				Amount:           btcutil.Amount(10000),
				PkScript:         singleAddrPkScript(t),
				Height:           tc.height,
				FromCoinBase:     tc.coinbase,
				HasConflictingTx: tc.conflicted,
			}
			mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
				WalletID: w.id,
				OutPoint: outPoint,
			}).Return(credit, nil).Once()

			// Act: Apply the supplied pool policy at its requested depth.
			// Zero confirmations still exclude contingent change.
			eligible, err := w.getEligibleUTXOsFromList(
				t.Context(), source, tc.minConfs, bs,
			)

			// Assert: The eligible credit survives unchanged; maturity or
			// incompatible ancestry excludes its respective negative case.
			require.NoError(t, err)

			if tc.wantInclude {
				require.Len(t, eligible, 1)
				require.Equal(t, outPoint, eligible[0].OutPoint)
			} else {
				require.Empty(t, eligible)
			}
		})
	}
}

// TestFilterEligibleOutputsExcludesImmatureCoinbase verifies that account-based
// selection is unchanged by the shared coinbase-maturity helper: an immature
// coinbase output is filtered out while a mature one is retained, even though
// both satisfy the requested confirmation target.
func TestFilterEligibleOutputsExcludesImmatureCoinbase(t *testing.T) {
	t.Parallel()

	const tipHeight = 100

	accountName := "default"
	account := uint32(0)
	targetScope := waddrmgr.KeyScopeBIP0086

	matureCoinbase := wire.OutPoint{Hash: [32]byte{1}, Index: 0}
	immatureCoinbase := wire.OutPoint{Hash: [32]byte{2}, Index: 0}

	tests := []struct {
		name        string
		outPoint    wire.OutPoint
		height      uint32
		wantInclude bool
	}{
		{
			name:        "immature coinbase excluded",
			outPoint:    immatureCoinbase,
			height:      tipHeight,
			wantInclude: false,
		},
		{
			name:        "mature coinbase included",
			outPoint:    matureCoinbase,
			height:      1,
			wantInclude: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			w, mocks := createTestWalletWithMocks(t)

			currentBlock := &waddrmgr.BlockStamp{Height: tipHeight}
			unspent := []db.UtxoInfo{
				{
					OutPoint:     tc.outPoint,
					Amount:       btcutil.Amount(10000),
					PkScript:     singleAddrPkScript(t),
					Height:       tc.height,
					FromCoinBase: true,
				},
			}

			scope := db.KeyScope(targetScope)
			mocks.store.On("ListUTXOs", mock.Anything,
				db.ListUtxosQuery{
					WalletID:    w.id,
					Scope:       &scope,
					AccountName: &accountName,
				},
			).Return(unspent, nil).Once()

			// Act: minconf of 1 is satisfied for both outputs.
			eligible, err := w.filterEligibleOutputs(
				t.Context(), &targetScope, accountName, account,
				1, currentBlock,
			)

			// Assert.
			require.NoError(t, err)

			if tc.wantInclude {
				require.Len(t, eligible, 1)
				require.Equal(t, tc.outPoint,
					eligible[0].OutPoint)
			} else {
				require.Empty(t, eligible)
			}
		})
	}
}

// corruptAmountPkScript returns the P2WPKH script the corrupt-amount fixtures
// pay to. Its contents are irrelevant to amount validation; it only has to be
// a spendable script shape so nothing rejects the set before the amounts are
// read.
func corruptAmountPkScript() []byte {
	return append([]byte{0x00, 0x14}, make([]byte, 20)...)
}

// expectCorruptAmountSources stands the store up to return one default-account
// UTXO per given amount and registers the account and sync-tip lookups an input
// source performs on the way. It serves both selection paths: automatic
// selection lists the account's UTXOs, while manual selection fetches each of
// the returned outpoints by name.
//
// No change-script derivation is registered. A refusal that arrived late enough
// to allocate change would call NewDerivedAddresses, and the mock fails an
// unexpected call, so the omission is what pins every rejection ahead of change
// allocation. Nothing leases either: authoring fails inside the input source,
// which is before any wrapper reaches its lease obligations.
func expectCorruptAmountSources(t *testing.T, w *Wallet,
	mocks *mockWalletDeps, amounts []btcutil.Amount) []wire.OutPoint {

	t.Helper()

	defaultAccountNum := uint32(waddrmgr.DefaultAccountNum)
	scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)
	accountInfo := &db.AccountInfo{
		AccountNumber: &defaultAccountNum,
		AccountName:   waddrmgr.DefaultAccountName,
		AddrSchema:    db.ScopeAddrMap[scope],
	}

	// Account reads differ between the two source paths. Both paths read
	// the processed tip once before examining the amounts under test.
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: w.id, Scope: scope, Name: &defaultAccountName,
		SkipBalance: true,
	}).Return(accountInfo, nil).Maybe()
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: w.id, Scope: scope, AccountNumber: &defaultAccountNum,
		SkipBalance: true,
	}).Return(accountInfo, nil).Maybe()
	mocks.syncer.On("syncedTo", mock.Anything).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()

	script := corruptAmountPkScript()
	utxos := make([]db.UtxoInfo, len(amounts))
	outpoints := make([]wire.OutPoint, len(amounts))

	for i, amount := range amounts {
		outpoints[i] = wire.OutPoint{
			Hash: [32]byte{byte(i + 1)}, Index: 0,
		}
		utxos[i] = db.UtxoInfo{
			OutPoint: outpoints[i], Amount: amount,
			PkScript: script, Height: 1,
		}

		mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
			WalletID: w.id, OutPoint: outpoints[i],
		}).Return(&utxos[i], nil).Maybe()
	}

	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id, Scope: &scope, AccountName: &defaultAccountName,
	}).Return(utxos, nil).Maybe()

	return outpoints
}

// corruptAmountCase is one set of store amounts a wallet input source must
// refuse, together with the violation it must be refused under.
type corruptAmountCase struct {
	name    string
	amounts []btcutil.Amount
	wantErr error
}

// automaticCorruptAmountCases enumerates the corrupt store amounts automatic
// selection must refuse.
//
// The amounts are shaped around how that source consumes coins: it takes them
// largest first and stops as soon as the running total reaches the target, so a
// set whose first coin already funds the payment never reveals what follows it.
// The sets below therefore keep the total below the 99,700-sat payment until
// the offending coin has been taken.
var automaticCorruptAmountCases = []corruptAmountCase{{
	// Both coins are consumed because neither funds the payment, so the
	// negative one reaches the check with the total still non-negative.
	name:    "a negative amount is rejected",
	amounts: []btcutil.Amount{50_000, -10_000},
	wantErr: errInputValueNegative,
}, {
	name:    "an amount below the negative total is rejected",
	amounts: []btcutil.Amount{-1e8, -2e8},
	wantErr: errInputTotalNegative,
}, {
	name:    "an amount above the maximum is rejected",
	amounts: []btcutil.Amount{btcutil.MaxSatoshi + 1},
	wantErr: errInputTotalExceedsMax,
}, {
	// Accumulating downwards is the only way this source can climb to the
	// overflow point: the loop stops once the total reaches the target, so
	// a rising total can never get there.
	name: "an overflowing accumulation is rejected",
	amounts: []btcutil.Amount{
		math.MinInt64 / 2, math.MinInt64 / 2, -1,
	},
	wantErr: errInputAmountOverflow,
}}

// manualCorruptAmountCases enumerates the corrupt store amounts manual
// selection must refuse.
//
// This source sums every selected coin regardless of the target, so it reaches
// aggregate violations an automatic selection stops short of.
var manualCorruptAmountCases = []corruptAmountCase{{
	name:    "a negative amount is rejected",
	amounts: []btcutil.Amount{2e8, -1e8},
	wantErr: errInputValueNegative,
}, {
	name:    "a negative total is rejected",
	amounts: []btcutil.Amount{-1e8},
	wantErr: errInputTotalNegative,
}, {
	name:    "an amount above the maximum is rejected",
	amounts: []btcutil.Amount{btcutil.MaxSatoshi + 1},
	wantErr: errInputTotalExceedsMax,
}, {
	// Each coin is individually payable; only the set is not.
	name: "individually valid amounts summing above the maximum " +
		"are rejected",
	amounts: []btcutil.Amount{btcutil.MaxSatoshi - 1e8, 1e8 + 1},
	wantErr: errInputTotalExceedsMax,
}, {
	name:    "an overflowing accumulation is rejected",
	amounts: []btcutil.Amount{math.MaxInt64, math.MaxInt64},
	wantErr: errInputAmountOverflow,
}}

// requireCorruptAmountRejected drives fund with a wallet whose store returns
// tc's amounts and asserts the call was refused under tc's violation before any
// change script was derived.
func requireCorruptAmountRejected(t *testing.T, tc corruptAmountCase,
	fund func(t *testing.T, w *Wallet, outpoints []wire.OutPoint) error) {

	t.Helper()

	w, mocks := createStartedWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outpoints := expectCorruptAmountSources(t, w, mocks, tc.amounts)

	err := fund(t, w, outpoints)

	require.ErrorIs(t, err, tc.wantErr)
	mocks.store.AssertNotCalled(
		t, "NewDerivedAddresses", mock.Anything, mock.Anything,
		mock.Anything,
	)
}

// TestCreateTransactionRejectsCorruptInputAmounts verifies that a store result
// carrying an unrepresentable or inconsistent amount is refused by
// CreateTransaction, on both the automatic and the manual selection path,
// before any change is allocated against it.
//
// The two violations no store result can produce - a value count unequal to the
// inputs, and a total that is not the sum of the values - are covered by
// TestCheckInputResult, which reaches the validator directly. Both wallet
// sources report the total they actually accumulated, so neither can be driven
// into those classes from here.
func TestCreateTransactionRejectsCorruptInputAmounts(t *testing.T) {
	t.Parallel()

	payment := wire.TxOut{
		Value: 99_700, PkScript: corruptAmountPkScript(),
	}

	t.Run("automatic selection", func(t *testing.T) {
		t.Parallel()

		for _, tc := range automaticCorruptAmountCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				requireCorruptAmountRejected(t, tc, func(
					t *testing.T, w *Wallet,
					_ []wire.OutPoint) error {

					t.Helper()

					authored, err := w.CreateTransaction(
						t.Context(), &TxIntent{
							Outputs: []wire.TxOut{
								payment,
							},
							Inputs:  &InputsPolicy{},
							FeeRate: defaultFeeRate,
						},
					)
					require.Nil(t, authored)

					return err
				})
			})
		}
	})

	t.Run("manual selection", func(t *testing.T) {
		t.Parallel()

		for _, tc := range manualCorruptAmountCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				requireCorruptAmountRejected(t, tc, func(
					t *testing.T, w *Wallet,
					outpoints []wire.OutPoint) error {

					t.Helper()

					authored, err := w.CreateTransaction(
						t.Context(), &TxIntent{
							Outputs: []wire.TxOut{
								payment,
							},
							Inputs: &InputsManual{
								UTXOs: outpoints,
							},
							FeeRate: defaultFeeRate,
						},
					)
					require.Nil(t, authored)

					return err
				})
			})
		}
	})
}

// TestCreateTransactionManualSelectionAccepted verifies that a sound manual
// selection still authors once every input result is validated. It is the
// positive counterpart to TestCreateTransactionRejectsCorruptInputAmounts on
// the path automatic selection does not cover.
// TestCreateTransactionDefaultPolicy already proves the same for an automatic
// one.
func TestCreateTransactionManualSelectionAccepted(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet whose store holds one mature
	// 100,000-sat UTXO, and select it by outpoint. The 99,700-sat payment
	// leaves only a sub-dust remainder after fees, so no change output
	// survives.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outpoints := expectCorruptAmountSources(
		t, w, mocks, []btcutil.Amount{100_000},
	)

	payment := wire.TxOut{
		Value: 99_700, PkScript: corruptAmountPkScript(),
	}

	// Act: Author the payment from the manually selected UTXO.
	authored, err := w.CreateTransaction(t.Context(), &TxIntent{
		Outputs: []wire.TxOut{payment},
		Inputs:  &InputsManual{UTXOs: outpoints},
		FeeRate: defaultFeeRate,
	})

	// Assert: The validated source dispensed its coin unchanged, so the
	// selection is spent, the payment is preserved, and no change survived.
	require.NoError(t, err)
	require.Equal(t, -1, authored.ChangeIndex)
	require.Len(t, authored.Tx.TxIn, 1)
	require.Equal(t, outpoints[0], authored.Tx.TxIn[0].PreviousOutPoint)
	require.Len(t, authored.Tx.TxOut, 1)
	require.Equal(t, payment, *authored.Tx.TxOut[0])
}

// TestCreateTransactionExcludesConflictingChange verifies zero confirmations
// permits ordinary funds but never automatic selection of incompatible change.
func TestCreateTransactionExcludesConflictingChange(t *testing.T) {
	t.Parallel()

	// Arrange: Return an ordinary 100,000-sat credit beside larger contingent
	// change. Largest-first selection would choose the unsafe credit unless
	// Eligibility filters it before ordering without an ancestry read.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	scope := db.KeyScopeBIP0086
	number := uint32(0)
	account := &db.AccountInfo{
		AccountNumber: &number,
		AccountName:   defaultAccountName,
		AddrSchema:    db.ScopeAddrMap[scope],
	}
	mocks.store.On(
		"GetAccount", mock.Anything, db.GetAccountQuery{
			WalletID: w.id, Scope: scope, Name: &defaultAccountName,
			SkipBalance: true,
		},
	).Return(account, nil).Once()
	mocks.store.On(
		"GetAccount", mock.Anything, db.GetAccountQuery{
			WalletID: w.id, Scope: scope, AccountNumber: &number,
			SkipBalance: true,
		},
	).Return(account, nil).Once()
	mocks.syncer.On("syncedTo", mock.Anything).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	credit := db.UtxoInfo{
		OutPoint: validUTXO,
		Amount:   100_000,
		PkScript: corruptAmountPkScript(),
		Height:   db.UnminedHeight,
	}
	mocks.store.On(
		"ListUTXOs", mock.Anything, db.ListUtxosQuery{
			WalletID: w.id, Scope: &scope, AccountName: &defaultAccountName,
		},
	).Return(
		[]db.UtxoInfo{
			{
				OutPoint:         wire.OutPoint{Hash: [32]byte{98}},
				Amount:           200_000,
				PkScript:         credit.PkScript,
				Height:           db.UnminedHeight,
				HasConflictingTx: true,
			},
			credit,
		}, nil,
	).Once()

	// Act: Permit zero-confirmation inputs through the public policy path.
	authored, err := w.CreateTransaction(
		t.Context(), &TxIntent{
			Outputs: []wire.TxOut{
				{
					Value:    99_700,
					PkScript: credit.PkScript,
				},
			},
			Inputs:  &InputsPolicy{MinConfs: 0},
			FeeRate: defaultFeeRate,
		},
	)

	// Assert: Only the ordinary credit funds the payment, even with a zero
	// confirmation target and a larger competing output in the candidate set.
	require.NoError(t, err)
	require.Equal(t, -1, authored.ChangeIndex)
	require.Len(t, authored.Tx.TxIn, 1)
	require.Equal(t, credit.OutPoint, authored.Tx.TxIn[0].PreviousOutPoint)
}

// TestCreateTransactionManualInputCompatibility verifies explicit selection
// accepts one branch with shared ancestry and refuses competing branches.
func TestCreateTransactionManualInputCompatibility(t *testing.T) {
	t.Parallel()

	// Arrange the retained graph once: A and B spend the same foreign input,
	// while C and D spend different outputs of A. Every subtest reads immutable
	// bytes so both selections exercise public authoring independently.
	script := corruptAmountPkScript()
	a := wire.NewMsgTx(wire.TxVersion)
	a.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: [32]byte{99}}, nil, nil))
	a.AddTxOut(wire.NewTxOut(60_000, script))
	a.AddTxOut(wire.NewTxOut(40_000, script))
	b := a.Copy()
	b.TxOut[0].Value = 50_000
	c := wire.NewMsgTx(wire.TxVersion)
	c.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: a.TxHash()}, nil, nil))
	c.AddTxOut(wire.NewTxOut(59_000, script))
	d := wire.NewMsgTx(wire.TxVersion)
	d.AddTxIn(wire.NewTxIn(&wire.OutPoint{
		Hash: a.TxHash(), Index: 1,
	}, nil, nil))
	d.AddTxOut(wire.NewTxOut(39_000, script))

	history := make([]db.TxInfo, 0, 4)
	for _, tx := range []*wire.MsgTx{a, b, c, d} {
		var raw bytes.Buffer
		require.NoError(t, tx.Serialize(&raw))
		history = append(history, db.TxInfo{
			Hash:         tx.TxHash(),
			SerializedTx: raw.Bytes(),
			Status:       db.TxStatusPublished,
		})
	}

	tests := []struct {
		name     string
		selected []*wire.MsgTx
		wantErr  error
	}{
		{
			name:     "shared ancestor accepted",
			selected: []*wire.MsgTx{c, d},
		},
		{
			name:     "competing ancestors refused",
			selected: []*wire.MsgTx{a, b},
			wantErr:  db.ErrTxInputConflict,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Expose exactly two selected contingent credits and the
			// same retained graph through strict mocks. Fixture cleanup checks
			// each required call once without a second assertion in this test.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").Return(syncStateSynced).Once()

			scope := db.KeyScopeBIP0086
			number := uint32(0)
			mocks.store.On(
				"GetAccount", mock.Anything, db.GetAccountQuery{
					WalletID: w.id, Scope: scope, Name: &defaultAccountName,
					SkipBalance: true,
				},
			).Return(&db.AccountInfo{
				AccountNumber: &number,
				AccountName:   defaultAccountName,
				AddrSchema:    db.ScopeAddrMap[scope],
			}, nil).Once()
			mocks.syncer.On("syncedTo", mock.Anything).Return(
				waddrmgr.BlockStamp{Height: 100}, nil,
			).Once()
			mocks.store.On(
				"ListTxns", mock.Anything, db.ListTxnsQuery{
					WalletID: w.id, UnminedOnly: true,
				},
			).Return(history, nil).Once()

			outpoints := make([]wire.OutPoint, 0, len(test.selected))
			for _, tx := range test.selected {
				outpoint := wire.OutPoint{Hash: tx.TxHash()}
				outpoints = append(outpoints, outpoint)
				mocks.store.On(
					"GetUtxo", mock.Anything, db.GetUtxoQuery{
						WalletID: w.id, OutPoint: outpoint,
					},
				).Return(&db.UtxoInfo{
					OutPoint:         outpoint,
					Amount:           btcutil.Amount(tx.TxOut[0].Value),
					PkScript:         script,
					Height:           db.UnminedHeight,
					HasConflictingTx: true,
				}, nil).Once()
			}

			// Act: Ask public coin control to fund a payment from the selected
			// pair. Incompatible ancestry fails before change allocation.
			authored, err := w.CreateTransaction(t.Context(), &TxIntent{
				Outputs: []wire.TxOut{
					{
						Value:    97_600,
						PkScript: script,
					},
				},
				Inputs:  &InputsManual{UTXOs: outpoints},
				FeeRate: defaultFeeRate,
			})

			// Assert: Conflicting branches return both public error identities
			// and no transaction. Compatible descendants both fund the payment
			// despite sharing A and retaining B as an alternative in history.
			if test.wantErr != nil {
				require.ErrorIs(t, err, test.wantErr)
				require.ErrorIs(t, err, ErrUtxoNotEligible)
				require.Nil(t, authored)

				return
			}

			require.NoError(t, err)
			require.Equal(t, -1, authored.ChangeIndex)
			require.Len(t, authored.Tx.TxIn, 2)
			require.Equal(t, outpoints[0], authored.Tx.TxIn[0].PreviousOutPoint)
			require.Equal(t, outpoints[1], authored.Tx.TxIn[1].PreviousOutPoint)
		})
	}
}

// setupDryRunAuthoringWallet configures a synced SQL wallet mock with one
// spendable BIP86 P2TR UTXO, a derived default BIP86 account xpub, and the
// requested internal key counter.
func setupDryRunAuthoringWallet(t *testing.T,
	internalKeyCount uint32) (*Wallet, *mockWalletDeps, []byte) {

	t.Helper()

	seed := bytes.Repeat([]byte{0x42}, hdkeychain.RecommendedSeedLen)
	rootKey, err := hdkeychain.NewMaster(seed, &chainParams)
	require.NoError(t, err)
	t.Cleanup(rootKey.Zero)

	acctPrivKey, err := keyvault.DeriveAccountKey(
		rootKey, waddrmgr.KeyScopeBIP0086, waddrmgr.DefaultAccountNum,
	)
	require.NoError(t, err)
	t.Cleanup(acctPrivKey.Zero)

	acctPubKey, err := acctPrivKey.Neuter()
	require.NoError(t, err)

	w, deps := createStartedSQLWalletWithMocks(t)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.syncer.On("syncedTo", mock.Anything).
		Return(waddrmgr.BlockStamp{Height: 100}, nil).Once()

	scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)
	acctNum := uint32(waddrmgr.DefaultAccountNum)
	acctInfo := &db.AccountInfo{
		AccountNumber:    &acctNum,
		AccountName:      defaultAccountName,
		AddrSchema:       db.ScopeAddrMap[scope],
		PublicKey:        []byte(acctPubKey.String()),
		ExternalKeyCount: 1,
		InternalKeyCount: internalKeyCount,
	}
	deps.store.On("GetAccount", mock.Anything, mock.Anything).
		Return(acctInfo, nil).Twice()

	// Derive external child 0 from the account xpub so the funded BIP86
	// P2TR input matches ExternalKeyCount == 1.
	extBranch, err := acctPubKey.Derive(0)
	require.NoError(t, err)

	extChild, err := extBranch.Derive(0)
	require.NoError(t, err)

	extPubKey, err := extChild.ECPubKey()
	require.NoError(t, err)

	tapKey := txscript.ComputeTaprootKeyNoScript(extPubKey)
	script, err := txscript.PayToTaprootScript(tapKey)
	require.NoError(t, err)

	deps.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID:    w.id,
		Scope:       &scope,
		AccountName: &defaultAccountName,
	}).Return([]db.UtxoInfo{{
		OutPoint: validUTXO,
		Amount:   100_000,
		PkScript: script,
		Height:   100,
	}}, nil).Once()

	return w, deps, script
}

// TestCreateTransactionDryRun verifies that DryRun derives change in memory
// without persisting an address or registering a chain watch.
func TestCreateTransactionDryRun(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a valid BIP86 default account at index 0 with strict
	// store and syncer mocks that forbid writes and watch registrations.
	w, deps, script := setupDryRunAuthoringWallet(t, 0)
	deps.store.On("GetAddress", mock.Anything, mock.Anything).
		Return(nil, db.ErrAddressNotFound).Once()

	// Act: Author a dry-run tx that keeps change under the BIP86 account.
	authored, err := w.CreateTransaction(t.Context(), &TxIntent{
		Outputs: []wire.TxOut{{
			Value:    50_000,
			PkScript: script,
		}},
		FeeRate: defaultFeeRate,
		DryRun:  true,
	})

	// Assert: Authoring succeeds with a non-negative change index while the
	// strict store and syncer mocks confirm no persistence or watch occurred.
	require.NoError(t, err)
	require.GreaterOrEqual(t, authored.ChangeIndex, 0)
}

// TestCreateTransactionDryRunDerivationError verifies that dry-run propagates
// derivation exhaustion through bulkAddressErr.
func TestCreateTransactionDryRunDerivationError(t *testing.T) {
	t.Parallel()

	// Arrange: Use the same valid BIP86 default account with its internal
	// key counter exhausted at the normal-child boundary.
	w, _, script := setupDryRunAuthoringWallet(t, hdkeychain.HardenedKeyStart)

	// Act: Author a dry-run intent that requires change against the
	// exhausted internal counter.
	authored, err := w.CreateTransaction(t.Context(), &TxIntent{
		Outputs: []wire.TxOut{{
			Value:    50_000,
			PkScript: script,
		}},
		FeeRate: defaultFeeRate,
		DryRun:  true,
	})

	// Assert: Exhaustion surfaces as ErrAddressDerivationExhausted through
	// bulkAddressErr and no transaction is returned.
	require.ErrorIs(t, err, ErrAddressDerivationExhausted)
	require.Nil(t, authored)
}

// TestAuthoredChangeWatchedOnEveryBackend verifies that change kept by
// CreateTransaction and FundPsbt is registered on the live subscription
// before the caller gets the transaction, on kvdb as well as SQLite. A
// caller may broadcast a funded PSBT through another node, so the wallet's
// own publish path cannot be relied on to add the change to the chain
// filter. If the change is not watched, a later spend of it confirms without
// the wallet ever recording it.
func TestAuthoredChangeWatchedOnEveryBackend(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		backend DBBackend
	}{
		{name: "kvdb", backend: DBBackendKVDB},
		{name: "sqlite", backend: DBBackendSQLite},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Sync a real wallet to genesis over a current
			// chain so an active subscription is open, record every
			// script the wallet registers on it, and store two
			// spendable credits.
			chain := bwmock.NewGenesisChain(t, true)
			chain.On("BlockStamp").Return(&waddrmgr.BlockStamp{
				Hash: *chainParams.GenesisHash,
			}, nil).Maybe()

			w := createFundingWallet(t, tc.backend, chain)
			require.Eventually(t, func() bool {
				info, err := w.SyncInfo(t.Context())
				return err == nil && info.Synced
			}, 5*time.Second, time.Millisecond)

			var (
				mu      sync.Mutex
				watched = make(map[string]bool)
			)

			chain.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
				Unset()
			chain.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					addrs, _ := args.Get(1).([]address.Address)

					mu.Lock()
					defer mu.Unlock()

					for _, addr := range addrs {
						watched[addr.EncodeAddress()] = true
					}
				}).Return(nil).Maybe()

			isWatched := func(script []byte) bool {
				_, addrs, _, err := txscript.ExtractPkScriptAddrs(
					script, &chainParams,
				)
				require.NoError(t, err)
				require.Len(t, addrs, 1)

				mu.Lock()
				defer mu.Unlock()

				return watched[addrs[0].EncodeAddress()]
			}

			script, first, second := storeFundingCredits(t, w)
			changeSource := &ScopedAccount{
				KeyScope:    waddrmgr.KeyScopeBIP0084,
				AccountName: "funding",
			}

			// Author a direct tx keeping change and verify the live
			// watch is registered before CreateTransaction returns.
			authored, err := w.CreateTransaction(
				t.Context(), &TxIntent{
					Outputs: []wire.TxOut{{
						Value: 10_000, PkScript: script,
					}},
					Inputs: &InputsManual{
						UTXOs: []wire.OutPoint{first},
					},
					ChangeSource: changeSource,
					FeeRate:      defaultFeeRate,
				},
			)
			require.NoError(t, err)
			require.GreaterOrEqual(t, authored.ChangeIndex, 0)
			txChange := authored.Tx.TxOut[authored.ChangeIndex]
			require.True(
				t, isWatched(txChange.PkScript),
				"CreateTransaction change not watched",
			)

			// Fund a PSBT keeping change and verify the live watch
			// is registered before FundPsbt returns.
			funded, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet: newFundingPacket(
					t, script, 10_000, second,
				),
				FeeRate:      defaultFeeRate,
				ChangeSource: changeSource,
			})
			require.NoError(t, err)
			require.GreaterOrEqual(t, funded.ChangeIndex, int32(0))

			psbtOutputs := funded.Packet.UnsignedTx.TxOut
			psbtChange := psbtOutputs[funded.ChangeIndex]
			require.True(
				t, isWatched(psbtChange.PkScript),
				"FundPsbt change not watched",
			)
		})
	}
}

// TestCreateManualInputSourceKeepsStoreCause verifies that a manual input
// rejected because the store read failed still exposes the store's cause.
// Authoring no longer reads an account balance first, so an unavailable UTXO
// cache now surfaces at this read, and callers must still be able to match
// db.ErrUtxoCacheUnavailable alongside ErrUtxoNotEligible.
func TestCreateManualInputSourceKeepsStoreCause(t *testing.T) {
	t.Parallel()

	// Arrange: the processed tip is available, but the UTXO read fails
	// with the cache sentinel a lost UTXO commit leaves behind.
	w, mocks := createStartedSQLWalletWithMocks(t)
	ctx := t.Context()
	mocks.syncer.On("syncedTo", ctx).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.store.On("GetUtxo", ctx, db.GetUtxoQuery{
		WalletID: w.id, OutPoint: validUTXO,
	}).Return(nil, db.ErrUtxoCacheUnavailable).Once()

	// Act: build the input source for the one listed outpoint.
	source, err := w.createManualInputSource(ctx, &InputsManual{
		UTXOs: []wire.OutPoint{validUTXO},
	})

	// Assert: both the eligibility sentinel and the store cause match.
	require.Nil(t, source)
	require.ErrorIs(t, err, ErrUtxoNotEligible)
	require.ErrorIs(t, err, db.ErrUtxoCacheUnavailable)
}

// TestGetEligibleUTXOsFromListKeepsStoreCause verifies that a CoinSourceUTXOs
// pool whose batched store read fails still exposes the store's cause. The
// list path resolves every outpoint in one GetUtxos read, so an unavailable
// UTXO cache surfaces there, and callers must still be able to match
// db.ErrUtxoCacheUnavailable alongside ErrUtxoNotEligible.
func TestGetEligibleUTXOsFromListKeepsStoreCause(t *testing.T) {
	t.Parallel()

	// Arrange: the processed tip is available, but the UTXO read fails
	// with the cache sentinel a lost UTXO commit leaves behind. The mock's
	// GetUtxos delegates to GetUtxo, so this fails the batched read.
	w, mocks := createTestWalletWithMocks(t)
	ctx := t.Context()
	mocks.syncer.On("syncedTo", ctx).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id, OutPoint: validUTXO,
	}).Return(nil, db.ErrUtxoCacheUnavailable).Once()

	// Act: select from a supplied pool holding the one outpoint.
	eligible, err := w.getEligibleUTXOs(ctx, &CoinSourceUTXOs{
		UTXOs: []wire.OutPoint{validUTXO},
	}, 1)

	// Assert: both the eligibility sentinel and the store cause match.
	require.Nil(t, eligible)
	require.ErrorIs(t, err, ErrUtxoNotEligible)
	require.ErrorIs(t, err, db.ErrUtxoCacheUnavailable)
}

// TestCreateTransactionAdmitsLiveSyncing verifies that public CreateTransaction
// admits syncStateLiveSyncing past canCreateTx and completes tx authoring
// through mainLoop.
func TestCreateTransactionAdmitsLiveSyncing(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a started SQL mock wallet whose syncer reports
	// syncStateLiveSyncing and whose default BIP0086 account holds one
	// mature 100,000-sat UTXO spent cleanly by the fixture's 99,700-sat
	// payment with no change.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateLiveSyncing).Once()
	fixture := expectDefaultAuthoringSources(t, w, mocks)

	intent := &TxIntent{
		Outputs: []wire.TxOut{fixture.payment},
		FeeRate: defaultFeeRate,
	}

	// Act: Call CreateTransaction while the syncer is live-syncing so the
	// request passes canCreateTx and executes through mainLoop.
	authored, err := w.CreateTransaction(t.Context(), intent)

	// Assert: Confirm CreateTransaction succeeded without change and spent
	// the expected fixture UTXO for the exact payment output.
	require.NoError(t, err)
	require.Equal(t, -1, authored.ChangeIndex)
	require.Len(t, authored.Tx.TxIn, 1)
	require.Equal(t, fixture.utxo.OutPoint,
		authored.Tx.TxIn[0].PreviousOutPoint)
	require.Len(t, authored.Tx.TxOut, 1)
	require.Equal(t, fixture.payment, *authored.Tx.TxOut[0])
}
