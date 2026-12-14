// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package wallet provides a bitcoin wallet implementation that is ready for
// use.
//
// TODO(yy): bring wrapcheck back when implementing the `Store` interface.
//
//nolint:wrapcheck
package wallet

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"slices"
	"sort"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wallet/txrules"
	"github.com/btcsuite/btcwallet/wallet/txsizes"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

var (
	// ErrManualInputsEmpty is returned when manual inputs are specified but
	// the list is empty.
	ErrManualInputsEmpty = errors.New("manual inputs cannot be empty")

	// ErrDuplicatedUtxo is returned when a UTXO is specified multiple
	// times.
	ErrDuplicatedUtxo = errors.New("duplicated utxo")

	// ErrUnsupportedTxInputs is returned when the `Inputs` field of a
	// TxIntent is not of a supported type.
	ErrUnsupportedTxInputs = errors.New("unsupported tx inputs type")

	// ErrUtxoNotEligible is returned when a UTXO is not eligible to be
	// spent.
	ErrUtxoNotEligible = errors.New("utxo not eligible to spend")

	// ErrAccountNotFound is returned when an account is not found.
	ErrAccountNotFound = errors.New("account not found")

	// ErrNoTxOutputs is returned when a transaction is created without any
	// outputs.
	ErrNoTxOutputs = errors.New("tx has no outputs")

	// ErrFeeRateTooLarge is returned when a transaction is created with a
	// fee rate that is larger than the configured max allowed fee rate.
	// The default max fee rate is 1000 sat/vb.
	ErrFeeRateTooLarge = errors.New("fee rate too large")

	// ErrMissingFeeRate is returned when a transaction is created without
	// a fee rate.
	ErrMissingFeeRate = errors.New("missing fee rate")

	// ErrMissingAccountName is returned when an account name is required
	// but not provided.
	ErrMissingAccountName = errors.New("account name cannot be empty")

	// ErrUnsupportedCoinSource is returned when the `Source` field of a
	// CoinSelectionPolicy is not of a supported type.
	ErrUnsupportedCoinSource = errors.New("unsupported coin source type")

	// ErrMissingInputs is returned when a transaction is created without
	// any inputs.
	ErrMissingInputs = errors.New("tx has no inputs")

	// ErrNilTxIntent is returned when a nil `TxIntent` is provided.
	ErrNilTxIntent = errors.New("nil TxIntent")

	// errNegativeHeight is returned when a height expected to be non-negative
	// is negative.
	errNegativeHeight = errors.New("negative height")

	// The two errors below name the same conditions as their txauthor
	// counterparts, deliberately including their names. They exist so a
	// caller can match an authoring failure without importing the nested
	// module; the originating txauthor error stays in the chain for anyone
	// who wants the finer distinction.

	// ErrOutputTotalExceedsMax is returned when a transaction's outputs are
	// individually valid but sum to more than the maximum representable
	// amount. Unlike the per-output bounds, this one has no counterpart in
	// validateTxIntent, so it is reported from the authoring boundary.
	ErrOutputTotalExceedsMax = errors.New(
		"total output amount exceeds maximum value",
	)

	// ErrFeeOutOfRange is returned when the fee a transaction would pay is
	// not a representable amount. DefaultMaxFeeRate keeps this out of reach
	// at its default value, but that bound is a mutable package variable
	// intended to become configurable: raised far enough, an ordinary
	// multi-input transaction can price a fee above MaxSatoshi.
	ErrFeeOutOfRange = errors.New("transaction fee out of range")
)

var (
	// DefaultMaxFeeRate is the default maximum fee rate in sat/kvb that
	// the wallet will consider sane. This is currently set to 1000 sat/vb
	// (1,000,000 sat/kvb).
	//
	// TODO(yy): The max fee rate should be made configurable as part of
	// the WalletController interface implementation.
	//
	//nolint:mnd // 1M sat/kvb default max fee.
	DefaultMaxFeeRate = btcunit.NewSatPerKVByte(1_000_000)
)

// Coin represents a spendable UTXO which is available for coin selection.
type Coin struct {
	wire.TxOut
	wire.OutPoint
}

// CoinSelectionStrategy is an interface that represents a coin selection
// strategy. A coin selection strategy is responsible for ordering, shuffling or
// filtering a list of coins before they are passed to the coin selection
// algorithm.
type CoinSelectionStrategy interface {
	// ArrangeCoins takes a list of coins and arranges them according to the
	// specified coin selection strategy and fee rate.
	ArrangeCoins(eligible []Coin, feeSatPerKb btcutil.Amount) ([]Coin,
		error)
}

var (
	// CoinSelectionLargest always picks the largest available utxo to add
	// to the transaction next.
	CoinSelectionLargest CoinSelectionStrategy = &LargestFirstCoinSelector{}

	// CoinSelectionRandom randomly selects the next utxo to add to the
	// transaction. This strategy prevents the creation of ever smaller
	// utxos over time.
	CoinSelectionRandom CoinSelectionStrategy = &RandomCoinSelector{}
)

// TxCreator provides an interface for creating transactions. Its primary
// role is to produce a fully-formed, unsigned transaction that can be passed
// to the Signer interface.
type TxCreator interface {
	// CreateTransaction creates a new, unsigned transaction based on the
	// provided intent. The resulting AuthoredTx will contain the unsigned
	// transaction and all the necessary metadata to sign it.
	CreateTransaction(ctx context.Context, intent *TxIntent) (
		*txauthor.AuthoredTx, error)
}

// A compile time check to ensure that Wallet implements the interface.
var _ TxCreator = (*Wallet)(nil)

// TxIntent represents the user's intent to create a transaction. It serves as
// a blueprint for the TxCreator, bundling all the parameters required to
// construct a transaction into a single, coherent structure.
//
// A TxIntent can be used to create a transaction in four main ways:
//
// 1. Automatic Coin Selection from the Default Account:
// The simplest way to create a transaction is to specify only the outputs
// and the fee rate. By leaving the `Inputs` field as nil, the wallet will
// automatically select coins from the default account to fund the
// transaction.
//
// Example:
//
//	intent := &TxIntent{
//		Outputs: outputs,
//		FeeRate: feeRate,
//	}
//
// 2. Manual Input Selection:
// To have direct control over the inputs used, the caller can specify the
// exact UTXOs to spend. This is achieved by setting the `Inputs` field to
// an `InputsManual` struct, which contains a slice of the desired
// `wire.OutPoint`s. In this mode, all coin selection logic is bypassed; the
// wallet simply uses the provided inputs.
//
// Example:
//
//	intent := &TxIntent{
//		Outputs:      outputs,
//		Inputs:       &InputsManual{UTXOs: []wire.OutPoint{...}},
//		FeeRate:      feeRate,
//		ChangeSource: changeSource,
//	}
//
// 3. Policy-Based Coin Selection from an Account:
// To have the wallet select inputs from a specific account, the caller can
// specify a policy. This is achieved by setting the `Inputs` field to an
// `InputsPolicy` struct. This struct defines the strategy (e.g.,
// largest-first), the minimum number of confirmations, and the source of
// the coins. If the `Source` is a `ScopedAccount`, the wallet will select
// coins from that account. If the `Source` field is nil, the wallet will
// use a default source, typically the default account.
//
// Example:
//
//	intent := &TxIntent{
//		Outputs: outputs,
//		Inputs: &InputsPolicy{
//			Strategy: CoinSelectionLargest,
//			MinConfs: 1,
//			Source:   &ScopedAccount{AccountName: "default", ...},
//		},
//		FeeRate:      feeRate,
//		ChangeSource: changeSource,
//	}
//
// 4. Policy-Based Coin Selection from a specific set of UTXOs:
// For more advanced control, the caller can provide a specific list of UTXOs
// and have the coin selection algorithm choose the best subset from that
// list. This is useful for scenarios like coin control where the user wants
// to limit the potential inputs for a transaction. This is achieved by
// setting the `Source` of an `InputsPolicy` to a `CoinSourceUTXOs` struct.
//
// Example:
//
//	intent := &TxIntent{
//		Outputs: outputs,
//		Inputs: &InputsPolicy{
//			Strategy: CoinSelectionLargest,
//			MinConfs: 1,
//			Source: &CoinSourceUTXOs{
//				UTXOs: []wire.OutPoint{...},
//			},
//		},
//		FeeRate:      feeRate,
//		ChangeSource: changeSource,
//	}
type TxIntent struct {
	// Outputs specifies the recipients and amounts for the transaction.
	// This field is required.
	Outputs []wire.TxOut

	// Inputs defines the source of the inputs for the transaction. This
	// must be one of the Inputs implementations (InputsManual or
	// InputsPolicy). This field is required.
	Inputs Inputs

	// ChangeSource specifies the destination for the transaction's change
	// output. If this field is nil, the wallet will use a default change
	// source based on the account and scope of the inputs.
	ChangeSource *ScopedAccount

	// FeeRate specifies the desired fee rate for the transaction,
	// expressed in satoshis per kilo-virtual-byte (sat/kvb). This field is
	// required.
	FeeRate btcunit.SatPerKVByte

	// Label is an optional, human-readable label for the transaction. This
	// can be used to associate a memo with the transaction for later
	// reference.
	Label string

	// DryRun derives change in memory without persisting or watching it.
	// Dry-run results must not be signed or broadcast.
	DryRun bool
}

// Inputs is a sealed interface that defines the source of inputs for a
// transaction. It can either be a manually specified set of UTXOs or a policy
// for coin selection. The sealed interface pattern is used here to
// provide compile-time safety, ensuring that only the intended implementations
// can be used.
type Inputs interface {
	// isInputs is a marker method that is part of the sealed interface
	// pattern. It is unexported, so it can only be implemented by types
	// within this package. This ensures that only the intended types
	// can be used as an Inputs implementation.
	isInputs()

	// validate performs a series of checks on the input source to ensure
	// it is well-formed. This method is called before any database
	// transactions are opened, allowing for early, efficient validation.
	validate() error
}

// InputsManual implements the Inputs interface and specifies the exact UTXOs
// to be used as transaction inputs. When this is used, all automatic coin
// selection logic is bypassed.
type InputsManual struct {
	// UTXOs is a slice of outpoints to be used as the exact inputs for the
	// transaction. The wallet will validate that these UTXOs are known and
	// spendable but will not perform any further coin selection.
	UTXOs []wire.OutPoint
}

// InputsPolicy implements the Inputs interface and specifies the policy
// for coin selection by the wallet.
type InputsPolicy struct {
	// Strategy is the algorithm to use for selecting coins (e.g., largest
	// first, random). If this is nil, the wallet's default coin selection
	// strategy will be used.
	Strategy CoinSelectionStrategy

	// MinConfs is the minimum number of confirmations a UTXO must have to
	// be considered eligible for coin selection.
	MinConfs uint32

	// Source specifies the pool of UTXOs to select from. If this is nil,
	// the wallet will use a default source (e.g., the default account).
	// Otherwise, this must be one of the CoinSource implementations.
	Source CoinSource
}

// isInputs marks InputsManual as an implementation of the Inputs interface.
func (*InputsManual) isInputs() {}

// validate performs validation on the manual inputs.
func (i *InputsManual) validate() error {
	if i == nil {
		return ErrMissingInputs
	}

	return validateOutPoints(i.UTXOs)
}

// isInputs marks InputsPolicy as an implementation of the Inputs
// interface.
func (*InputsPolicy) isInputs() {}

// validate performs validation on the input policy.
func (i *InputsPolicy) validate() error {
	if i == nil {
		return ErrMissingInputs
	}

	if i.Source == nil {
		return nil
	}

	switch source := i.Source.(type) {
	case ScopedAccount:
		return validateAccountSource(&source)

	case *ScopedAccount:
		return validateAccountSource(source)

	case CoinSourceUTXOs:
		return validateUTXOSource(&source)

	case *CoinSourceUTXOs:
		return validateUTXOSource(source)

	// Any other source type is unsupported.
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedCoinSource, source)
	}
}

// A compile-time assertion to ensure that all types implementing the Inputs
// interface adhere to it.
var _ Inputs = (*InputsManual)(nil)
var _ Inputs = (*InputsPolicy)(nil)

// CoinSource is a sealed interface that defines the pool of UTXOs available
// for coin selection. The sealed interface pattern ensures that only
// the intended implementations can be used.
type CoinSource interface {
	// isCoinSource is a marker method that is part of the sealed interface
	// pattern. It is unexported, so it can only be implemented by types
	// within this package. This ensures that only the intended types
	// can be used as a CoinSource implementation.
	isCoinSource()
}

// ScopedAccount defines a wallet account within a particular key scope. It is
// used to specify the source of funds for coin selection and the
// destination for change outputs.
type ScopedAccount struct {
	// AccountName specifies the name of the account. This must be a
	// non-empty string.
	AccountName string

	// KeyScope specifies the key scope (e.g., P2WKH, P2TR).
	KeyScope waddrmgr.KeyScope
}

// CoinSourceUTXOs specifies that the wallet should select coins from a
// specific, predefined list of candidate UTXOs.
type CoinSourceUTXOs struct {
	// UTXOs is a slice of outpoints from which the coin selection
	// algorithm will choose. This list must not be empty.
	UTXOs []wire.OutPoint
}

// isCoinSource marks ScopedAccount as an implementation of the CoinSource
// interface.
func (ScopedAccount) isCoinSource() {}

// isCoinSource marks CoinSourceUTXOs as an implementation of the CoinSource
// interface.
func (CoinSourceUTXOs) isCoinSource() {}

// validateAccountSource checks that an account source is set and names its
// account.
func validateAccountSource(source *ScopedAccount) error {
	if source == nil {
		return fmt.Errorf("%w: scoped account coin source is nil",
			ErrNilArguments)
	}

	if source.AccountName == "" {
		return ErrMissingAccountName
	}

	return nil
}

// validateUTXOSource checks that a UTXO source is set, lists at least one
// output, and lists none twice.
func validateUTXOSource(source *CoinSourceUTXOs) error {
	if source == nil {
		return fmt.Errorf("%w: utxo coin source is nil", ErrNilArguments)
	}

	return validateOutPoints(source.UTXOs)
}

// validateOutPoints checks a slice of `wire.OutPoint`s for emptiness and
// duplicate entries. It returns `ErrManualInputsEmpty` if the slice is empty
// and `ErrDuplicatedUtxo` if any duplicates are found.
func validateOutPoints(outpoints []wire.OutPoint) error {
	if len(outpoints) == 0 {
		return ErrManualInputsEmpty
	}

	seenUTXOs := make(map[wire.OutPoint]struct{})
	for _, utxo := range outpoints {
		if _, ok := seenUTXOs[utxo]; ok {
			return ErrDuplicatedUtxo
		}

		seenUTXOs[utxo] = struct{}{}
	}

	return nil
}

// A compile-time assertion to ensure that all types implementing the CoinSource
// interface adhere to it.
var _ CoinSource = (*ScopedAccount)(nil)
var _ CoinSource = (*CoinSourceUTXOs)(nil)

// validateTxIntent performs a series of checks on a TxIntent to ensure it is
// well-formed. This function is called before any transaction creation logic
// to ensure that the caller has provided a valid intent. This function is for
// validation only and does not modify the TxIntent.
//
// The following checks are performed:
//   - The intent must have at least one output.
//   - Each output must not be a dust output.
//   - If a change source is specified, it must have a non-empty account name.
//   - The intent must have a valid, non-nil input source.
//   - The input source itself is validated via the `validate` method.
func validateTxIntent(intent *TxIntent) error {
	// The intent must have at least one output.
	if len(intent.Outputs) == 0 {
		return ErrNoTxOutputs
	}

	// Each output must not be a dust output according to the default relay
	// fee policy.
	for _, output := range intent.Outputs {
		err := txrules.CheckOutput(
			&output, txrules.DefaultRelayFeePerKb,
		)
		if err != nil {
			return err
		}
	}

	// If a change source is specified, it must have a non-empty account
	// name.
	if intent.ChangeSource != nil && intent.ChangeSource.AccountName == "" {
		return ErrMissingAccountName
	}

	// If no input source is specified, an error is returned.
	if intent.Inputs == nil {
		return ErrMissingInputs
	}

	// Validate the inputs.
	err := intent.Inputs.validate()
	if err != nil {
		return err
	}

	// The intent must have a non-zero fee rate.
	if intent.FeeRate.LessThanOrEqual(btcunit.ZeroSatPerKVByte) {
		return ErrMissingFeeRate
	}

	// Ensure the fee rate is not "insane". This prevents users from
	// accidentally paying exorbitant fees.
	if intent.FeeRate.GreaterThan(DefaultMaxFeeRate) {
		return fmt.Errorf("%w: fee rate of %s is too high, "+
			"max sane fee rate is %s", ErrFeeRateTooLarge,
			intent.FeeRate, DefaultMaxFeeRate)
	}

	return nil
}

// resolveChangeAccount resolves the account that receives change for
// transaction authoring and the ChangeScriptInfo of the change scripts it
// derives. Resolution commits nothing. The returned account carries no
// balance: authoring reads only its identity and address schema, and on kvdb
// the balance would walk every wallet UTXO.
func (w *Wallet) resolveChangeAccount(ctx context.Context,
	changeAccount *ScopedAccount) (*db.AccountInfo, txauthor.ChangeScriptInfo,
	error) {

	accountName := changeAccount.AccountName

	var derivationAccount *db.AccountInfo

	switch accountName {
	// The reserved imported alias cannot derive its own change and, unlike
	// kvdb, has no account row on the SQL/runtime store, so a by-name
	// lookup here would always fail with ErrAccountNotFound. Skip it and
	// redirect change to derived account 0 in the same scope, matching the
	// legacy behaviour. Account 0 may have been renamed, so we resolve it
	// by number rather than assuming the literal "default" name; looking it
	// up by name would break change derivation after a rename. Account 0's
	// effective AddrSchema then drives the change script, which is what the
	// post-redirect change script derived under it would use anyway.
	case db.DefaultImportedAccountName:
		derivedAccount := uint32(waddrmgr.DefaultAccountNum)

		derivedInfo, err := w.cache.GetAccount(
			ctx, db.GetAccountQuery{
				WalletID:      w.id,
				Scope:         db.KeyScope(changeAccount.KeyScope),
				AccountNumber: &derivedAccount,
				SkipBalance:   true,
			},
		)
		if errors.Is(err, db.ErrAccountNotFound) {
			return nil, txauthor.ChangeScriptInfo{},
				fmt.Errorf("%w: account %d", ErrAccountNotFound,
					derivedAccount)
		}

		if err != nil {
			return nil, txauthor.ChangeScriptInfo{},
				fmt.Errorf("get account %d: %w", derivedAccount, err)
		}

		derivationAccount = derivedInfo

	// For a named account (including non-default imported xpub accounts) the
	// by-name lookup both rejects an unknown account up front and supplies
	// the account's effective AddrSchema. Use that schema instead of the
	// scope default so strict BIP49 imports (and any other per-account
	// override) produce change scripts the external signer expects. SQL
	// account queries and kvdb's account properties both expose the effective
	// branch types without changing the account's derivation scope.
	default:
		accountInfo, err := w.cache.GetAccount(
			ctx, db.GetAccountQuery{
				WalletID:    w.id,
				Scope:       db.KeyScope(changeAccount.KeyScope),
				Name:        &accountName,
				SkipBalance: true,
			},
		)
		if errors.Is(err, db.ErrAccountNotFound) {
			return nil, txauthor.ChangeScriptInfo{},
				fmt.Errorf("%w: %s", ErrAccountNotFound, accountName)
		}

		if err != nil {
			return nil, txauthor.ChangeScriptInfo{},
				fmt.Errorf("get account %q: %w", accountName, err)
		}

		derivationAccount = accountInfo
	}

	addrType, err := addresstype.ToWallet(
		derivationAccount.AddrSchema.InternalAddrType, false,
	)
	if err != nil {
		return nil, txauthor.ChangeScriptInfo{}, err
	}

	info, err := changeScriptInfoOf(addrType)
	if err != nil {
		return nil, txauthor.ChangeScriptInfo{}, err
	}

	return derivationAccount, info, nil
}

// changeScriptInfoOf returns the ChangeScriptInfo of the change scripts an
// account deriving addrType produces.
func changeScriptInfoOf(addrType waddrmgr.AddressType) (
	txauthor.ChangeScriptInfo, error) {

	scriptSize, err := addrType.ScriptPubKeySize()
	if err != nil {
		return txauthor.ChangeScriptInfo{}, fmt.Errorf("%w: %v",
			ErrUnsupportedAddressType, addrType)
	}

	if scriptSize < 0 {
		return txauthor.ChangeScriptInfo{}, fmt.Errorf("negative "+
			"script size %d for address type %v", scriptSize, addrType)
	}

	return txauthor.ChangeScriptInfo{
		ScriptSize:       uint(scriptSize),
		IsWitnessProgram: addrType.PaysToWitnessProgram(),
	}, nil
}

// allocateChangeAddress allocates a fresh change address on account in scope
// within the admitted authoring request and returns the committed address. SQL
// allocation goes through the shared derived-address path; kvdb keeps legacy
// allocation.
func (w *Wallet) allocateChangeAddress(ctx context.Context,
	scope waddrmgr.KeyScope, account *db.AccountInfo) (*db.AddressInfo,
	error) {

	params := db.NewDerivedAddressParams{
		WalletID:    w.id,
		AccountName: account.AccountName,
		Scope:       db.KeyScope(scope),
		Change:      true,
	}

	if w.addrStore == nil {
		stored, err := w.allocateDerivedAddresses(ctx, params, 1)
		if err != nil {
			return nil, err
		}

		return &stored[0], nil
	}

	return w.store.NewDerivedAddress(ctx, params)
}

// deriveDryRunChangeScript derives the next internal change script for account
// without persisting an address row or advancing stored key counters.
func (w *Wallet) deriveDryRunChangeScript(ctx context.Context,
	scope waddrmgr.KeyScope, account *db.AccountInfo) ([]byte, error) {

	// Only SQL wallets skip already-owned scripts during derived address
	// allocation; KVDB's waddrmgr allocator does not, so keep checkOwned
	// nil on KVDB to match its allocation order.
	var checkOwned func(context.Context, []byte) (bool, error)
	if w.addrStore == nil {
		checkOwned = func(ctx context.Context, script []byte) (bool, error) {
			_, err := w.store.GetAddress(ctx, db.GetAddressQuery{
				WalletID:     w.id,
				ScriptPubKey: script,
			})
			if errors.Is(err, db.ErrAddressNotFound) {
				return false, nil
			}

			return err == nil, err
		}
	}

	params := db.NewDerivedAddressParams{
		WalletID: w.id,
		Scope:    db.KeyScope(scope),
		Change:   true,
	}
	acct := db.DerivedAddressAccount{
		AddrSchema: account.AddrSchema,
		PubKey:     account.PublicKey,
	}

	cand, err := db.PreviewDerivedAddress(
		ctx, params, acct, account.AccountNumber,
		account.InternalKeyCount, checkOwned, w.deriveAddressData,
	)
	if err != nil {
		return nil, bulkAddressErr(err)
	}

	return cand.ScriptPubKey, nil
}

// normalizeAndValidateTxIntent applies the default input policy and validates
// a transaction intent before source preparation.
func normalizeAndValidateTxIntent(intent *TxIntent) error {
	if intent == nil {
		return ErrNilTxIntent
	}

	// If no input source is specified, an auto coin selection with the
	// default account will be used.
	if intent.Inputs == nil {
		log.Debug("No input source specified, using default policy " +
			"for automatic coin selection")

		intent.Inputs = &InputsPolicy{}
	}

	return validateTxIntent(intent)
}

// createTransactionReq borrows the intent until authoring and source use end.
type createTransactionReq struct {
	reqCtx

	intent   *TxIntent
	respChan chan authoredTxResp
}

// authoredTxResp returns the transaction after accepted authoring completes.
type authoredTxResp struct {
	tx  *txauthor.AuthoredTx
	err error
}

// CreateTransaction creates a new unsigned transaction spending unspent outputs
// to the given outputs. It is the direct-transaction wrapper around the neutral
// authoring boundary and the main implementation of the TxCreator interface.
// For ordinary (non-dry-run) authoring, a change address is committed only once
// input selection keeps a positive, non-dust change output. Authoring that
// fails before that point, and results without change, leave the change branch
// untouched. A failure after the commit, such as a committed script that does
// not match the ChangeScriptInfo the fee was sized for, returns no transaction
// and leaves the committed address unused. An ambiguous allocation commit
// returns ErrIndeterminateCommit and no transaction, without retrying.
// Direct-transaction watch delivery belongs to this wrapper: for ordinary
// authoring, change kept by the returned transaction is registered from the
// live tip before return, and a registration failure returns no transaction
// while the committed change address stays in the wallet. Change for
// NoChainSync accounts is not registered.
// With intent.DryRun set, change is derived in memory without persistence,
// counter advances, or chain watches, and the returned transaction must not be
// signed or broadcast. PSBT funding calls the neutral boundary independently so
// its lease, cleanup, and publication obligations remain in FundPsbt.
// Accepted authoring and any supplied coin selector finish before return,
// even if the caller cancels after admission.
func (w *Wallet) CreateTransaction(ctx context.Context, intent *TxIntent) (
	*txauthor.AuthoredTx, error) {

	err := w.state.validateSynced()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := createTransactionReq{
		reqCtx:   reqCtx{ctx: ctx},
		intent:   intent,
		respChan: make(chan authoredTxResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.tx, result.err
}

// handleCreateTransaction keeps source setup and authoring within one
// admission.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleCreateTransaction(r createTransactionReq) {
	err := normalizeAndValidateTxIntent(r.intent)
	if err != nil {
		r.respChan <- authoredTxResp{err: err}

		return
	}

	tx, changeAccount, change, err := w.authorTxIntent(r.ctx, r.intent, nil)
	if err != nil {
		r.respChan <- authoredTxResp{err: err}

		return
	}

	// Dry-run authoring never persists change, so skip watch registration.
	if r.intent.DryRun {
		r.respChan <- authoredTxResp{tx: tx}

		return
	}

	// Register kept change before the caller can sign or publish it.
	err = w.watchAuthoredChange(r.ctx, tx.ChangeIndex, changeAccount, change)
	if err != nil {
		r.respChan <- authoredTxResp{err: err}

		return
	}

	r.respChan <- authoredTxResp{tx: tx}
}

// authorTxIntent authors an unsigned transaction for a normalized intent and is
// the neutral authoring boundary shared by both public wrappers. It resolves
// the change account and the ChangeScriptInfo of its change scripts, selects
// inputs for that info, and allocates one fresh change address only when the
// selection keeps change and intent.DryRun is false. When intent.DryRun is
// true, kept change is previewed in memory instead and the returned
// *db.AddressInfo is nil. Otherwise the change account and address (nil without
// change) are returned so the wrapper can register kept change once its own
// result is final. witnessSizes carries explicit PSBT witness bounds into the
// same fee loop; ordinary transaction creation passes nil for its standard
// inputs.
func (w *Wallet) authorTxIntent(ctx context.Context, intent *TxIntent,
	witnessSizes map[wire.OutPoint]uint32) (*txauthor.AuthoredTx,
	*db.AccountInfo, *db.AddressInfo, error) {

	changeScope := w.determineChangeSource(intent)

	changeAccount, changeInfo, err := w.resolveChangeAccount(
		ctx, changeScope,
	)
	if err != nil {
		return nil, nil, nil, err
	}

	inputSource, err := w.createInputSource(ctx, intent)
	if err != nil {
		return nil, nil, nil, err
	}

	selection, err := w.selectTxInputs(
		intent.Outputs, intent.FeeRate, inputSource, changeInfo, witnessSizes,
	)
	if err != nil {
		return nil, nil, nil, err
	}

	if !selection.NeedsChangeScript() {
		tx, err := completeTransaction(selection, nil)
		if err != nil {
			return nil, nil, nil, err
		}

		return tx, changeAccount, nil, nil
	}

	// Dry-run authoring substitutes an in-memory preview script after coin
	// selection and returns a nil AddressInfo so no address row, counter
	// advance, or watch registration occurs.
	if intent.DryRun {
		script, err := w.deriveDryRunChangeScript(
			ctx, changeScope.KeyScope, changeAccount,
		)
		if err != nil {
			return nil, nil, nil, err
		}

		tx, err := completeTransaction(selection, script)

		return tx, changeAccount, nil, err
	}

	change, err := w.allocateChangeAddress(
		ctx, changeScope.KeyScope, changeAccount,
	)
	if err != nil {
		return nil, nil, nil, err
	}

	// A committed script of other info would void the fee and dust
	// decisions, so it fails authoring; the committed child stays unused.
	tx, err := completeTransaction(selection, change.ScriptPubKey)
	if err != nil {
		return nil, nil, nil, err
	}

	return tx, changeAccount, change, nil
}

// watchAuthoredChange registers committed change that the authored result
// keeps through the Wallet's live-watch path on every backend. The caller may
// broadcast the result elsewhere, so the wallet's own publish path cannot be
// relied on to watch it. Results without change register nothing, nor do
// accounts excluded from chain sync. On failure the committed change child
// stays in the Store.
func (w *Wallet) watchAuthoredChange(ctx context.Context, changeIndex int,
	account *db.AccountInfo, change *db.AddressInfo) error {

	if changeIndex < 0 || account.NoChainSync {
		return nil
	}

	_, err := w.deliverStoreAddresses(ctx, []db.AddressInfo{*change})

	return err
}

// selectTxInputs selects inputs that pay for outputs at feeRate, sizing the fee
// and judging change for change scripts changeInfo describes. Its narrow
// request keeps wrapper-owned input policies, change accounts, labels, and
// lifecycle effects outside coin selection. witnessSizes supplies the caller's
// script-witness bounds without changing standard input estimates.
func (w *Wallet) selectTxInputs(outputs []wire.TxOut,
	feeRate btcunit.SatPerKVByte, inputSource txauthor.InputSource,
	changeInfo txauthor.ChangeScriptInfo,
	witnessSizes map[wire.OutPoint]uint32) (*txauthor.InputSelection, error) {

	// The txauthor selection function expects a slice of *wire.TxOut,
	// but our intent has a slice of wire.TxOut. We perform the conversion
	// here.
	//
	// TODO(yy): change the signature of `SelectInputs` to take a list of
	// `wire.TxOut`.
	txOutputs := make([]*wire.TxOut, 0, len(outputs))
	for _, output := range outputs {
		txOutputs = append(txOutputs, &output)
	}

	// With the input source prepared, we can now call the txauthor package
	// to perform the actual coin selection and fee calculation.
	feeSatPerKb := feeRate.Val()

	selection, err := txauthor.SelectInputsWithWitnessSizes(
		txOutputs, feeSatPerKb, inputSource, changeInfo, witnessSizes,
	)
	if err != nil {
		return nil, translateAuthorError(err)
	}

	return selection, nil
}

// completeTransaction builds the unsigned transaction from selection, paying
// kept change to changeScript, and randomizes the change position.
func completeTransaction(selection *txauthor.InputSelection,
	changeScript []byte) (*txauthor.AuthoredTx, error) {

	tx, err := selection.Complete(changeScript)
	if err != nil {
		return nil, fmt.Errorf("complete transaction: %w", err)
	}

	// Randomize the position of the change output, if one was created. This
	// helps to improve privacy by making it harder to distinguish change
	// outputs from other outputs.
	if tx.ChangeIndex >= 0 {
		tx.RandomizeChangePosition()
	}

	return tx, nil
}

// authorError gives an authoring failure a wallet-facing identity without
// restating it. Its message is the originating error's alone, while errors.Is
// resolves both the wallet sentinel, through Is, and everything the originating
// error already matched, through Unwrap. Wrapping with a second %w verb would
// match both too, but would render the wallet sentinel's text and the txauthor
// error's text one after the other, and for most of these classes those say the
// same thing twice.
//
// This mirrors AmbiguousTxCommitError in wallet/internal/db/runtime.
type authorError struct {
	// sentinel is the wallet-facing identity this failure reports as.
	sentinel error

	// cause is the originating txauthor error, which supplies the message.
	cause error
}

// Error returns the originating error's message.
func (e *authorError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the originating txauthor error.
func (e *authorError) Unwrap() error {
	return e.cause
}

// Is reports whether target is the wallet sentinel this failure carries.
func (e *authorError) Is(target error) bool {
	return errors.Is(e.sentinel, target)
}

// translateAuthorError maps the checked-arithmetic errors the txauthor module
// reports onto the wallet's own error vocabulary, so callers of the public
// wrappers match on one set of sentinels. It is the single translation point
// for both CreateTransaction and FundPsbt.
//
// Conditions validateTxIntent already names keep that identity, which costs no
// new API and leaves one wallet-level error per condition however it was
// reached: the txrules errors for an output value, and ErrMissingFeeRate for a
// rate that is not positive. Only the output total has no intent-level
// counterpart and needs a sentinel of its own.
//
// Everything else is returned untouched: an InputSourceError, so "cannot fund
// this" stays distinguishable from "will not author this", and the checked
// arithmetic classes no caller can observe. A nil output cannot occur, because
// selectTxInputs takes its outputs by value; the add and subtract guards
// cannot fire, because CheckOutputsAmount bounds the target before every
// addition and the sufficiency checks bound the rest. Naming those in the
// wallet would be exported API with nothing behind it.
func translateAuthorError(err error) error {
	switch {
	case errors.Is(err, txauthor.ErrOutputValueNegative):
		return &authorError{txrules.ErrAmountNegative, err}

	case errors.Is(err, txauthor.ErrOutputValueExceedsMax):
		return &authorError{txrules.ErrAmountExceedsMax, err}

	case errors.Is(err, txauthor.ErrOutputTotalExceedsMax):
		return &authorError{ErrOutputTotalExceedsMax, err}

	case errors.Is(err, txauthor.ErrFeeRateNotPositive):
		return &authorError{ErrMissingFeeRate, err}

	case errors.Is(err, txauthor.ErrFeeOverflow),
		errors.Is(err, txauthor.ErrFeeOutOfRange):

		return &authorError{ErrFeeOutOfRange, err}

	default:
		return err
	}
}

// determineChangeSource determines the source for the transaction's change
// output. If a source is specified in the intent, it is used. Otherwise, a
// default is determined based on the input source or the wallet's default
// account. When falling back to the default account, the P2TR (Taproot) key
// scope is used.
func (w *Wallet) determineChangeSource(intent *TxIntent) *ScopedAccount {
	// If a change source is specified in the intent, use it.
	if intent.ChangeSource != nil {
		return intent.ChangeSource
	}

	// If the inputs are from a specific account, use that for change.
	if policy, ok := intent.Inputs.(*InputsPolicy); ok {
		switch account := policy.Source.(type) {
		case ScopedAccount:
			return &account

		case *ScopedAccount:
			return account
		}
	}

	// Otherwise, use the default account.
	// TODO(yy): The default key scope is currently hardcoded to P2TR
	// (Taproot). This should be made configurable.
	return &ScopedAccount{
		AccountName: waddrmgr.DefaultAccountName,
		KeyScope:    waddrmgr.KeyScopeBIP0086,
	}
}

// createInputSource creates a txauthor.InputSource that will be used to select
// inputs for a transaction. It acts as a dispatcher, delegating to either the
// manual or policy-based input source creator based on the type of the intent's
// Inputs field.
//
// TODO(yy): We use customized queries here to make the utxo lookups atomic
// inside a big tx that's created in `CreateTransaction`, however, we should
// instead have methods made on the `txStore`, which takes a db tx and use them
// here, as the logic will be largely overlapped with the interface methods used
// in `wallet/utxo_manager.go`.
func (w *Wallet) createInputSource(ctx context.Context, intent *TxIntent) (
	txauthor.InputSource, error) {

	var (
		source txauthor.InputSource
		err    error
	)

	switch inputs := intent.Inputs.(type) {
	// If the inputs are manually specified, we create a "constant" input
	// source that will only ever return the specified UTXOs.
	case *InputsManual:
		source, err = w.createManualInputSource(ctx, inputs)

	// If the inputs are policy-based, we create an input source that will
	// perform coin selection.
	case *InputsPolicy:
		source, err = w.createPolicyInputSource(
			ctx, inputs, intent.FeeRate,
		)

	// Any other type is unsupported.
	default:
		return nil, ErrUnsupportedTxInputs
	}

	if err != nil {
		return nil, err
	}

	// Validate whichever source was built before handing it to authoring.
	// This is the one boundary every maintained caller crosses -
	// CreateTransaction and FundPsbt both prepare their sources here - so
	// wrapping it once covers automatic, manual, and selected results
	// without each adapter having to remember to.
	return checkInputSource(source), nil
}

// createManualInputSource creates an input source from a list of manually
// specified UTXOs. It fetches the UTXOs directly from the database and ensures
// that they are eligible for spending.
func (w *Wallet) createManualInputSource(ctx context.Context,
	inputs *InputsManual) (
	txauthor.InputSource, error) {

	// Match listing's processed tip: the chain cache can lag Wallet state.
	// Read once so every coin uses the same maturity height, including a
	// lower processed tip after rollback.
	bs, err := w.sync.syncedTo(ctx)
	if err != nil {
		return nil, err
	}

	// Create a slice to hold the eligible UTXOs.
	eligibleSelectedUtxo := make(
		[]db.UtxoInfo, 0, len(inputs.UTXOs),
	)

	// Iterate through the manually specified UTXOs and ensure that each
	// one is eligible for spending.
	for _, outpoint := range inputs.UTXOs {
		// Fetch the UTXO from the database.
		credit, err := w.store.GetUtxo(
			ctx, db.GetUtxoQuery{
				WalletID: w.id,
				OutPoint: outpoint,
			},
		)

		// Keep the store's cause, so a failure that is not about
		// this outpoint, such as an unavailable UTXO cache, stays
		// visible to errors.Is.
		if err != nil {
			return nil, fmt.Errorf("%w: %v: %w",
				ErrUtxoNotEligible, outpoint, err)
		}

		// Trust the store's enriched lock state rather than scanning
		// the full lease set ourselves.
		if credit.IsLocked {
			return nil, fmt.Errorf("%w: %v", ErrUtxoNotEligible,
				outpoint)
		}

		// Reject an immature coinbase, matching account-based
		// selection: spending it before maturity would produce an
		// invalid transaction.
		if !w.txCreatorCoinbaseMature(credit, bs.Height) {
			return nil, fmt.Errorf("%w: %v", ErrUtxoNotEligible,
				outpoint)
		}

		eligibleSelectedUtxo = append(eligibleSelectedUtxo, *credit)
	}

	// Only selected outputs with known competing transactions need the
	// history walk; ordinary manual inputs keep the existing point-read path.
	if slices.ContainsFunc(
		eligibleSelectedUtxo, func(credit db.UtxoInfo) bool {
			return credit.HasConflictingTx
		},
	) {

		err := w.checkManualInputCompatibility(ctx, inputs.UTXOs)
		if err != nil {
			return nil, err
		}
	}

	// Return a constant input source that will only provide the selected
	// UTXOs.
	return constantInputSource(eligibleSelectedUtxo), nil
}

// checkManualInputCompatibility rejects a selected set that requires competing
// transactions. Load active unconfirmed wallet history, decode its inputs and
// reuse the DB branch check; confirmed or unknown ancestors end the walk.
func (w *Wallet) checkManualInputCompatibility(ctx context.Context,
	inputs []wire.OutPoint) error {

	// History retains terminal rows too; only active unconfirmed facts
	// can be required ancestors of an explicitly selected live branch.
	rows, err := w.store.ListTxns(
		ctx, db.ListTxnsQuery{
			WalletID: w.id, UnminedOnly: true,
		},
	)
	if err != nil {
		return fmt.Errorf("load selected input ancestry: %w", err)
	}

	// Discard terminal history from this local snapshot so the ancestry
	// walk considers only current unconfirmed candidates.
	live := slices.DeleteFunc(
		rows, func(row db.TxInfo) bool {
			return !db.IsUnminedStatus(row.Status)
		},
	)

	// The pure walk uses hashes rather than SQL IDs, so reuse the raw
	// decoder with an unused ID instead of adding another graph type.
	records, err := db.BuildUnminedTxRecords(
		live,
		func(row db.TxInfo) (int64, []byte, []byte) {
			return 0, row.Hash[:], row.SerializedTx
		},
	)
	if err != nil {
		return fmt.Errorf("decode selected input ancestry: %w", err)
	}

	err = db.ValidateInputBranchCompatibility(inputs, records)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUtxoNotEligible, err)
	}

	return nil
}

// createPolicyInputSource creates an input source that will perform automatic
// coin selection based on the provided policy.
func (w *Wallet) createPolicyInputSource(ctx context.Context,
	policy *InputsPolicy, feeRate btcunit.SatPerKVByte) (
	txauthor.InputSource, error) {

	// Fall back to the default coin selection strategy if none is supplied.
	strategy := policy.Strategy
	if strategy == nil {
		strategy = CoinSelectionLargest
	}

	// Get the full set of eligible UTXOs based on the policy's source
	// and confirmation requirements.
	eligible, err := w.getEligibleUTXOs(
		ctx, policy.Source, policy.MinConfs,
	)
	if err != nil {
		return nil, err
	}

	// Wrap our wtxmgr.Credit coins in a `Coin` type that implements the
	// SelectableCoin interface. This allows the coin selection strategy
	// to operate on them.
	//
	// TODO(yy): unify the types here - we should use `Utxo` instead of
	// `Credit` or `Coin`.
	wrappedEligible := make([]Coin, len(eligible))
	for i := range eligible {
		wrappedEligible[i] = Coin{
			TxOut: wire.TxOut{
				Value: int64(
					eligible[i].Amount,
				),
				PkScript: eligible[i].PkScript,
			},
			OutPoint: eligible[i].OutPoint,
		}
	}

	// Arrange the eligible coins according to the chosen strategy (e.g.,
	// sort by largest first, or shuffle for random selection).
	feeSatPerKb := feeRate.Val()

	arrangedCoins, err := strategy.ArrangeCoins(
		wrappedEligible, feeSatPerKb,
	)
	if err != nil {
		return nil, err
	}

	// Return an input source that will dispense the arranged coins one by
	// one as requested by the txauthor.
	return makeInputSource(arrangedCoins), nil
}

// getEligibleUTXOs returns a slice of eligible UTXOs that can be used as
// inputs for a transaction, based on the specified source and confirmation
// requirements. A UTXO is considered ineligible if it is not found in the
// wallet's transaction store or if it does not meet the minimum confirmation
// requirements.
func (w *Wallet) getEligibleUTXOs(ctx context.Context,
	source CoinSource, minconf uint32) ([]db.UtxoInfo, error) {

	// Match listing's processed tip rather than a lagging chain cache.
	// All eligibility predicates share this snapshot, including a lower
	// processed height after rollback.
	bs, err := w.sync.syncedTo(ctx)
	if err != nil {
		return nil, err
	}

	// Dispatch based on the type of the coin source.
	switch source := source.(type) {
	// If the source is nil, we'll use the default account.
	case nil:
		return w.getEligibleUTXOsFromDefaultAccount(ctx, minconf, &bs)

	// If the source is a scoped account, we find all eligible outputs for
	// that specific account and key scope.
	case ScopedAccount:
		return w.getEligibleUTXOsFromAccount(ctx, &source, minconf, &bs)

	case *ScopedAccount:
		return w.getEligibleUTXOsFromAccount(ctx, source, minconf, &bs)

	// If the source is a list of UTXOs, we validate and fetch each UTXO
	// from the provided list.
	case CoinSourceUTXOs:
		return w.getEligibleUTXOsFromList(ctx, &source, minconf, &bs)

	case *CoinSourceUTXOs:
		return w.getEligibleUTXOsFromList(ctx, source, minconf, &bs)

	// Any other source type is unsupported.
	default:
		return nil, ErrUnsupportedCoinSource
	}
}

// getEligibleUTXOsFromDefaultAccount returns the eligible UTXOs of the BIP86
// default account for implicit coin selection (a nil coin source). The default
// account may be renamed, so we resolve account number 0 to its current name
// through the store before filtering ListUTXOs by name; filtering by the
// literal "default" name would miss account-0 UTXOs after a rename.
func (w *Wallet) getEligibleUTXOsFromDefaultAccount(ctx context.Context,
	minconf uint32, bs *waddrmgr.BlockStamp) ([]db.UtxoInfo, error) {

	account := uint32(waddrmgr.DefaultAccountNum)

	info, err := w.cache.GetAccount(
		ctx, db.GetAccountQuery{
			WalletID:      w.id,
			Scope:         db.KeyScope(waddrmgr.KeyScopeBIP0086),
			AccountNumber: &account,
			SkipBalance:   true,
		},
	)
	if errors.Is(err, db.ErrAccountNotFound) {
		return nil, fmt.Errorf("%w: account %d", ErrAccountNotFound,
			account)
	}

	if err != nil {
		return nil, fmt.Errorf("get account %d: %w", account, err)
	}

	return w.filterEligibleOutputs(
		ctx, &waddrmgr.KeyScopeBIP0086, info.AccountName,
		account, minconf, bs,
	)
}

// getEligibleUTXOsFromAccount returns a slice of eligible UTXOs for a specific
// account and key scope.
func (w *Wallet) getEligibleUTXOsFromAccount(ctx context.Context,
	source *ScopedAccount, minconf uint32, bs *waddrmgr.BlockStamp) (
	[]db.UtxoInfo, error) {

	// The GetAccount call below exists only to reject an unknown account
	// name up front; for the reserved imported alias it would always fail.
	// Raw imported addresses deliberately use this alias with no account
	// row (db.DefaultImportedAccountName), so skip the existence check for
	// the alias. filterEligibleOutputs will select raw imports by their
	// accountless enriched metadata instead of a SQL account alias.
	if source.AccountName != db.DefaultImportedAccountName {
		_, err := w.cache.GetAccount(
			ctx, db.GetAccountQuery{
				WalletID:    w.id,
				Scope:       db.KeyScope(source.KeyScope),
				Name:        &source.AccountName,
				SkipBalance: true,
			},
		)
		if errors.Is(err, db.ErrAccountNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrAccountNotFound,
				source.AccountName)
		}

		if err != nil {
			return nil, fmt.Errorf("get account %q: %w",
				source.AccountName, err)
		}
	}

	return w.filterEligibleOutputs(
		ctx, &source.KeyScope, source.AccountName, 0,
		minconf, bs,
	)
}

// getEligibleUTXOsFromList returns a slice of eligible UTXOs from a specified
// list of outpoints.
func (w *Wallet) getEligibleUTXOsFromList(ctx context.Context,
	source *CoinSourceUTXOs, minconf uint32, bs *waddrmgr.BlockStamp) (
	[]db.UtxoInfo, error) {

	// Resolve every listed outpoint from one view of the UTXO set rather
	// than one store read per outpoint.
	credits, err := w.store.GetUtxos(
		ctx, db.GetUtxosQuery{
			WalletID:  w.id,
			OutPoints: source.UTXOs,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUtxoNotEligible, err)
	}

	// Create a slice to hold the eligible UTXOs.
	eligible := make([]db.UtxoInfo, 0, len(source.UTXOs))

	// Iterate through the manually specified UTXOs in order and ensure
	// that each one is eligible for spending.
	for i, outpoint := range source.UTXOs {
		credit := credits[i]
		if credit == nil {
			return nil, fmt.Errorf("%w: %v",
				ErrUtxoNotEligible, outpoint)
		}

		// Trust the store's enriched lock state rather than scanning
		// the full lease set ourselves.
		if credit.IsLocked {
			return nil, fmt.Errorf("%w: %v",
				ErrUtxoNotEligible, outpoint)
		}

		// A supplied policy pool remains automatic selection. Naming an
		// outpoint does not make its contingent change safe to use.
		if credit.HasConflictingTx {
			continue
		}

		// A UTXO is only eligible if it has reached the required
		// number of confirmations.
		if !txCreatorHasMinConfs(minconf, credit.Height, bs.Height) {
			// Calculate the number of confirmations for the
			// warning message.
			confs := txCreatorConf(credit.Height, bs.Height)

			log.Warnf("Skipping user-specified UTXO %v "+
				"because it has %d confs but needs %d",
				credit.OutPoint, confs, minconf)

			continue
		}

		// Coinbase outputs are only spendable once they reach maturity,
		// matching account-based selection; skip an immature coinbase
		// even when MinConfs is otherwise satisfied.
		if !w.txCreatorCoinbaseMature(credit, bs.Height) {
			log.Warnf("Skipping user-specified coinbase UTXO %v "+
				"because it has not reached maturity (%d)",
				credit.OutPoint,
				w.cfg.ChainParams.CoinbaseMaturity)

			continue
		}

		// If the UTXO is eligible, add it to the list.
		eligible = append(eligible, *credit)
	}

	return eligible, nil
}

// makeInputSource creates an input source that spends arranged coins until the
// requested target amount is reached.
//
// The running total is accumulated through the checked add, so a coin whose
// stored value cannot be added is reported rather than wrapping the total it
// would have funded.
func makeInputSource(eligible []Coin) txauthor.InputSource {
	// Current inputs and their total value. These are closed over by the
	// returned input source and reused across multiple calls.
	currentTotal := btcutil.Amount(0)
	currentInputs := make([]*wire.TxIn, 0, len(eligible))
	currentScripts := make([][]byte, 0, len(eligible))
	currentInputValues := make([]btcutil.Amount, 0, len(eligible))

	return func(target btcutil.Amount) (btcutil.Amount, []*wire.TxIn,
		[]btcutil.Amount, [][]byte, error) {

		for currentTotal < target && len(eligible) != 0 {
			nextCredit := eligible[0]
			prevOut := nextCredit.TxOut
			outpoint := nextCredit.OutPoint

			// Take the coin only once its value is known to be
			// addable. This state outlives the call, so a failed
			// add must neither record an input against a total that
			// never took it, nor drop the offending coin and let a
			// later call succeed without it.
			nextTotal, err := addInputAmounts(
				currentTotal, btcutil.Amount(prevOut.Value),
			)
			if err != nil {
				return 0, nil, nil, nil, err
			}

			eligible = eligible[1:]

			nextInput := wire.NewTxIn(&outpoint, nil, nil)
			currentTotal = nextTotal

			currentInputs = append(currentInputs, nextInput)
			currentScripts = append(
				currentScripts, prevOut.PkScript,
			)
			currentInputValues = append(
				currentInputValues,
				btcutil.Amount(prevOut.Value),
			)
		}

		return currentTotal, currentInputs, currentInputValues,
			currentScripts, nil
	}
}

// constantInputCredit is a wallet-owned output usable by constantInputSource.
type constantInputCredit interface {
	db.UtxoInfo | wtxmgr.Credit
}

// constantInputSource creates an input source function that always returns the
// static set of user-selected UTXOs.
func constantInputSource[T constantInputCredit](
	eligible []T) txauthor.InputSource {

	switch eligible := any(eligible).(type) {
	case []db.UtxoInfo:
		return constantUtxoInputSource(eligible)

	case []wtxmgr.Credit:
		return constantCreditInputSource(eligible)
	}

	return constantUtxoInputSource(nil)
}

// constantUtxoInputSource adapts static UTXO info into an input source.
//
// The total is accumulated through the checked add. The sum is formed once
// here rather than per call, so a failure to form it is held until the source
// is asked, which is the first moment there is a caller to report it to.
func constantUtxoInputSource(eligible []db.UtxoInfo) txauthor.InputSource {
	// Current inputs and their total value. These won't change over
	// different invocations as we want our inputs to remain static since
	// they're selected by the user.
	currentTotal := btcutil.Amount(0)
	currentInputs := make([]*wire.TxIn, 0, len(eligible))
	currentScripts := make([][]byte, 0, len(eligible))
	currentInputValues := make([]btcutil.Amount, 0, len(eligible))

	var sourceErr error

	for _, credit := range eligible {
		nextTotal, err := addInputAmounts(currentTotal, credit.Amount)
		if err != nil {
			sourceErr = err

			break
		}

		nextInput := wire.NewTxIn(&credit.OutPoint, nil, nil)
		currentTotal = nextTotal

		currentInputs = append(currentInputs, nextInput)
		currentScripts = append(currentScripts, credit.PkScript)
		currentInputValues = append(currentInputValues, credit.Amount)
	}

	return func(_ btcutil.Amount) (btcutil.Amount, []*wire.TxIn,
		[]btcutil.Amount, [][]byte, error) {

		// The selection is fixed, so a partial one is never offered:
		// the failure is reported instead of the coins that preceded
		// it.
		if sourceErr != nil {
			return 0, nil, nil, nil, sourceErr
		}

		return currentTotal, currentInputs, currentInputValues,
			currentScripts, nil
	}
}

// constantCreditInputSource adapts static legacy credits into an input source.
func constantCreditInputSource(eligible []wtxmgr.Credit) txauthor.InputSource {
	utxos := make([]db.UtxoInfo, len(eligible))
	for i := range eligible {
		height := db.UnminedHeight
		if eligible[i].Height >= 0 {
			confirmedHeight, err := nonNegativeHeightToUint32(
				eligible[i].Height,
			)
			if err != nil {
				continue
			}

			height = confirmedHeight
		}

		utxos[i] = db.UtxoInfo{
			OutPoint:     eligible[i].OutPoint,
			Amount:       eligible[i].Amount,
			PkScript:     eligible[i].PkScript,
			Received:     eligible[i].Received,
			FromCoinBase: eligible[i].FromCoinBase,
			Height:       height,
		}
	}

	return constantUtxoInputSource(utxos)
}

// nonNegativeHeightToUint32 converts a non-negative block height to uint32.
func nonNegativeHeightToUint32(height int32) (uint32, error) {
	if height < 0 {
		return 0, fmt.Errorf("%w: %d", errNegativeHeight, height)
	}

	return uint32(height), nil
}

// filterEligibleOutputs finds eligible outputs for the given key scope and
// account name. The numeric account argument is retained for caller-side
// symmetry. Real accounts use the store's (Scope, AccountName) filter, while
// the reserved imported alias is filtered locally by accountless raw-import
// metadata because raw imports have no SQL account identity.
func (w *Wallet) filterEligibleOutputs(ctx context.Context,
	keyScope *waddrmgr.KeyScope, accountName string, _ uint32,
	minconf uint32, bs *waddrmgr.BlockStamp) ([]db.UtxoInfo, error) {

	rawImported := accountName == db.DefaultImportedAccountName
	query := db.ListUtxosQuery{WalletID: w.id}

	if !rawImported {
		scope := db.KeyScope(*keyScope)
		query.Scope = &scope
		query.AccountName = &accountName
	}

	unspent, err := w.store.ListUTXOs(ctx, query)
	if err != nil {
		return nil, err
	}

	// For real accounts, the ListUTXOs query above already narrows results to
	// the requested (Scope, AccountName), and the store enriches each UTXO
	// with its authoritative KeyScope and lock state. For raw imports, the
	// wallet-wide query is narrowed below using the accountless metadata that
	// SQL exposes for raw imported addresses.
	eligible := make([]db.UtxoInfo, 0, len(unspent))
	for i := range unspent {
		output := &unspent[i]

		eligibleOutput := w.outputEligibleForSelection(
			rawImported, keyScope, output, minconf, bs.Height,
		)
		if !eligibleOutput {
			continue
		}

		eligible = append(eligible, *output)
	}

	return eligible, nil
}

// outputEligibleForSelection reports whether one wallet UTXO may be used by
// automatic coin selection for the requested source.
func (w *Wallet) outputEligibleForSelection(rawImported bool,
	keyScope *waddrmgr.KeyScope, output *db.UtxoInfo, minconf uint32,
	currentHeight int32) bool {

	if rawImported && !outputMatchesImportedAlias(output, keyScope) {
		return false
	}

	// Only include this output if it meets the required number of
	// confirmations. Coinbase transactions must have reached maturity before
	// their outputs may be spent.
	if !txCreatorHasMinConfs(minconf, output.Height, currentHeight) {
		return false
	}

	if !w.txCreatorCoinbaseMature(output, currentHeight) {
		return false
	}

	// Automatic selection excludes leases and change that has competing
	// ancestry; explicit compatible branch selection has its own path.
	if output.IsLocked || output.HasConflictingTx {
		return false
	}

	// ListUTXOs reports outputs the wallet *owns* (it resolves a script through
	// its first extracted address), but ownership of one member key is not the
	// same as being able to *spend* the output. For a bare multisig script the
	// wallet may hold only one of several required pubkeys, yet ListUTXOs would
	// still surface it. Automatic coin selection must only draw on outputs the
	// wallet can actually sign, so we restrict it to single-address scripts:
	// ExtractPkScriptAddrs returning exactly one address covers the standard
	// P2PKH/P2WPKH/P2SH/P2WSH cases and excludes multi-address / bare-multisig
	// scripts whose spendability this path cannot guarantee.
	_, addrs, _, err := txscript.ExtractPkScriptAddrs(
		output.PkScript, w.cfg.ChainParams,
	)

	return err == nil && len(addrs) == 1
}

// outputMatchesImportedAlias reports whether one enriched UTXO row belongs to
// the wallet-facing imported alias. SQL raw imports are accountless and
// scopeless; kvdb's legacy raw imports still carry the reserved imported
// account name and their owning key scope.
func outputMatchesImportedAlias(output *db.UtxoInfo,
	keyScope *waddrmgr.KeyScope) bool {

	if output.AccountName == "" && output.KeyScope == (db.KeyScope{}) {
		return true
	}

	if output.AccountName != db.DefaultImportedAccountName {
		return false
	}

	if keyScope == nil {
		return true
	}

	return output.KeyScope == db.KeyScope(*keyScope)
}

// txCreatorHasMinConfs reports whether an output height satisfies a minimum
// confirmation requirement at the current chain height.
func txCreatorHasMinConfs(minconf uint32, height uint32,
	currentHeight int32) bool {

	return int64(txCreatorConf(height, currentHeight)) >= int64(minconf)
}

// txCreatorCoinbaseMature reports whether a coinbase output has reached the
// network's coinbase maturity at the current chain height. Non-coinbase
// outputs are always mature. This is the same gate account-based selection
// applies, shared so the selected/manual UTXO paths reject an immature
// coinbase rather than producing an invalid spend.
func (w *Wallet) txCreatorCoinbaseMature(utxo *db.UtxoInfo,
	currentHeight int32) bool {

	if !utxo.FromCoinBase {
		return true
	}

	maturity := uint32(w.cfg.ChainParams.CoinbaseMaturity)

	return txCreatorHasMinConfs(maturity, utxo.Height, currentHeight)
}

// txCreatorConf returns the number of confirmations for an output height.
func txCreatorConf(height uint32, currentHeight int32) int32 {
	if height == db.UnminedHeight || height > uint32(math.MaxInt32) {
		return 0
	}

	return calcConf(int32(height), currentHeight)
}

// inputYieldsPositively returns a boolean indicating whether this input yields
// positively if added to a transaction. This determination is based on the
// best-case added virtual size. For edge cases this function can return true
// while the input is yielding slightly negative as part of the final
// transaction.
func inputYieldsPositively(credit *wire.TxOut,
	feeRatePerKb btcutil.Amount) bool {

	inputSize := txsizes.GetMinInputVirtualSize(credit.PkScript)
	feeRate := btcunit.NewSatPerKVByte(feeRatePerKb)
	inputFee := feeRate.FeeForVByte(btcunit.NewVByte(inputSize))

	return inputFee < btcutil.Amount(credit.Value)
}

// sortByAmount is a generic sortable type for sorting coins by their amount.
type sortByAmount []Coin

// Len returns the number of sortable coins.
func (s sortByAmount) Len() int { return len(s) }

// Less reports whether one coin has a smaller value than another.
func (s sortByAmount) Less(i, j int) bool {
	return s[i].Value < s[j].Value
}

// Swap exchanges two coins in the sortable slice.
func (s sortByAmount) Swap(i, j int) { s[i], s[j] = s[j], s[i] }

// LargestFirstCoinSelector is an implementation of the CoinSelectionStrategy
// that always selects the largest coins first.
type LargestFirstCoinSelector struct{}

// ArrangeCoins takes a list of coins and arranges them according to the
// specified coin selection strategy and fee rate.
func (*LargestFirstCoinSelector) ArrangeCoins(eligible []Coin,
	_ btcutil.Amount) ([]Coin, error) {

	sort.Sort(sort.Reverse(sortByAmount(eligible)))

	return eligible, nil
}

// RandomCoinSelector is an implementation of the CoinSelectionStrategy that
// selects coins at random. This prevents the creation of ever smaller UTXOs
// over time that may never become economical to spend.
type RandomCoinSelector struct{}

// ArrangeCoins takes a list of coins and arranges them according to the
// specified coin selection strategy and fee rate.
func (*RandomCoinSelector) ArrangeCoins(eligible []Coin,
	feeSatPerKb btcutil.Amount) ([]Coin, error) {

	// Skip inputs that do not raise the total transaction output
	// value at the requested fee rate.
	positivelyYielding := make([]Coin, 0, len(eligible))
	for _, output := range eligible {
		if !inputYieldsPositively(&output.TxOut, feeSatPerKb) {
			continue
		}

		positivelyYielding = append(positivelyYielding, output)
	}

	rand.Shuffle(len(positivelyYielding), func(i, j int) {
		positivelyYielding[i], positivelyYielding[j] =
			positivelyYielding[j], positivelyYielding[i]
	})

	return positivelyYielding, nil
}
