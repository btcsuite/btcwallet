// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/signing"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var errDb = errors.New("db error")

// expectFundingLease registers the single atomic set lease a FundPsbt attempt
// makes for its complete input set under a non-zero, wallet-generated lease ID
// and the fixed funding duration. A nil result returns one lease per outpoint.
// The returned pointer receives the lease ID the attempt reserved under, so a
// test can check the FundResult reports that same ID.
func expectFundingLease(w *Wallet, mocks *mockWalletDeps,
	outPoints []wire.OutPoint, result error) *wtxmgr.LockID {

	leaseID := new(wtxmgr.LockID)
	matches := func(params db.LeaseOutputsParams) bool {
		return params.WalletID == w.id &&
			params.ID != (db.LockID{}) &&
			slices.Equal(params.OutPoints, outPoints) &&
			params.Duration == fundLeaseDuration
	}

	leases := make([]db.LeasedOutput, 0, len(outPoints))
	for _, outPoint := range outPoints {
		leases = append(leases, db.LeasedOutput{OutPoint: outPoint})
	}

	call := mocks.store.On(
		"LeaseOutputs", mock.Anything, mock.MatchedBy(matches),
	).Run(func(args mock.Arguments) {
		params, ok := args.Get(1).(db.LeaseOutputsParams)
		if !ok {
			return
		}

		*leaseID = wtxmgr.LockID(params.ID)
		for i := range leases {
			leases[i].LockID = params.ID
		}
	}).Once()

	if result != nil {
		call.Return(nil, result)

		return leaseID
	}

	call.Return(leases, nil)

	return leaseID
}

// expectFundingRelease registers one ownership-checked Store release of
// outPoint under the lease ID the funding attempt reserved under, which
// expectFundingLease records into leaseID before any release is matched.
func expectFundingRelease(w *Wallet, mocks *mockWalletDeps,
	leaseID *wtxmgr.LockID, outPoint wire.OutPoint, result error) *mock.Call {

	matches := func(params db.ReleaseOutputParams) bool {
		return params.WalletID == w.id &&
			params.ID == [32]byte(*leaseID) &&
			params.OutPoint == outPoint
	}

	return mocks.store.On(
		"ReleaseOutput", mock.Anything, mock.MatchedBy(matches),
	).Return(result).Once()
}

// TestDecorateInputsPartialError preserves the first input's enrichment when
// a later input fails, including nested lookups during graceful shutdown.
func TestDecorateInputsPartialError(t *testing.T) {
	t.Parallel()

	// Arrange: The first input belongs to the wallet and the second
	// fails lookup. Pause the first lookup so its nested address
	// resolution and partial enrichment both happen after Stop begins.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)
	deps.vault.On("Lock").Return().Once()

	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	t.Cleanup(key.Zero)
	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(key.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	outpoint := wire.OutPoint{Hash: chainhash.Hash{1}}
	other := wire.OutPoint{Hash: chainhash.Hash{2}}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outpoint})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: other})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	output := wire.NewTxOut(1000, script)
	enteredChan := make(chan struct{})
	releaseChan := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseChan) })
	t.Cleanup(unblock)
	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outpoint,
	}).Run(func(mock.Arguments) {
		close(enteredChan)
		<-releaseChan
	}).Return(testStoreUtxoInfo(outpoint, output), nil).Once()
	deps.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     outpoint.Hash,
	}).Return(testStoreTxDetail(outpoint.Hash, output), nil).Once()
	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: other,
	}).Return((*db.UtxoInfo)(nil), errDb).Once()
	expectSignerDerivedAddressInfo(
		t, w, deps, addr, db.WitnessPubKey, key.PubKey(),
	)
	deps.store.ExpectedCalls[len(deps.store.ExpectedCalls)-1].Once()

	resultChan := make(chan error, 1)
	go func() {
		_, err := w.DecorateInputs(t.Context(), packet, false)
		resultChan <- err
	}()

	<-enteredChan

	// Act: Begin Stop before releasing the first dependency. The nested
	// address lookup must finish inside the already admitted operation.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	<-w.lifetimeCtx.Done()
	unblock()

	// Assert: After completion and joined shutdown, the first input retains
	// its enrichment and the second reports the original lookup failure.
	require.ErrorIs(t, <-resultChan, errDb)

	require.NoError(t, <-stoppedChan)
	require.Same(t, tx, packet.UnsignedTx)

	require.Equal(t, output, packet.Inputs[0].WitnessUtxo)
	require.Len(t, packet.Inputs[0].Bip32Derivation, 1)
	require.Nil(t, packet.Inputs[1].WitnessUtxo)
}

// TestFundPsbtPopulationError verifies that completed funding errors retain
// partial population in the original packet after the operation completes.
func TestFundPsbtPopulationError(t *testing.T) {
	t.Parallel()

	// Arrange: Reuse the existing authoring fixture, then stop funding
	// in its first decoration lookup, once it is well past the point where
	// it used to have rewritten the caller's packet. Return a real Store
	// error.
	w, deps := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.vault.On("Lock").Return().Once()
	fixture := expectDefaultAuthoringSources(t, w, deps)

	tx := wire.NewMsgTx(2)
	tx.AddTxOut(&fixture.payment)
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Outputs[0].RedeemScript = []byte{7}

	before := packetSnapshot(t, packet)

	enteredChan := make(chan struct{})
	releaseChan := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseChan) })
	t.Cleanup(unblock)
	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: fixture.utxo.OutPoint,
	}).Run(func(mock.Arguments) {
		close(enteredChan)
		<-releaseChan
	}).Return((*db.UtxoInfo)(nil), errDb).Once()

	resultChan := make(chan error, 1)
	go func() {
		_, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			Policy:  &InputsPolicy{},
			FeeRate: defaultFeeRate,
		})
		resultChan <- err
	}()

	<-enteredChan

	// Act: Start shutdown while funding is paused, then let the Store
	// report its error so accepted work can complete before vault teardown.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	<-w.lifetimeCtx.Done()
	unblock()

	// Assert: Once funding and Stop complete, the caller's packet is
	// exactly what it handed over. Funding got as far as its first store
	// lookup and then failed, and none of that reached the caller: the
	// transaction is still the caller's own object, no input was added,
	// and the caller's own output record survived untouched.
	require.ErrorIs(t, <-resultChan, errDb)

	require.NoError(t, <-stoppedChan)

	require.Same(t, tx, packet.UnsignedTx)
	require.Empty(t, packet.UnsignedTx.TxIn)
	require.Equal(t, []byte{7}, packet.Outputs[0].RedeemScript)
	require.Equal(t, before, packetSnapshot(t, packet))
}

// testStoreTxDetail builds a store transaction detail for a parent tx.
func testStoreTxDetail(txHash chainhash.Hash,
	txOuts ...*wire.TxOut) *db.TxDetailInfo {

	return &db.TxDetailInfo{
		Hash:  txHash,
		MsgTx: &wire.MsgTx{TxOut: txOuts},
	}
}

// testStoreUtxoInfo builds a store UTXO record from an outpoint and output.
func testStoreUtxoInfo(outPoint wire.OutPoint,
	txOut *wire.TxOut) *db.UtxoInfo {

	return &db.UtxoInfo{
		OutPoint: outPoint,
		Amount:   btcutil.Amount(txOut.Value),
		PkScript: txOut.PkScript,
	}
}

// TestFetchAndValidateUtxoSuccess tests that fetchAndValidateUtxo correctly
// retrieves wallet-owned UTXO and transaction details.
func TestFetchAndValidateUtxoSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Create a transaction input (txHash:0) and mock the store to
	// return the corresponding wallet-owned UTXO.
	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	txOut := &wire.TxOut{Value: 1000}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)

	txDetail := testStoreTxDetail(txHash, txOut)

	w, mocks := createStartedWalletWithMocks(t)
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)

	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	}).Return(txDetail, nil)

	// Act: Call fetchAndValidateUtxo with the valid input.
	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)

	// Assert: Verify that no error occurred and that the returned
	// transaction and UTXO match the expected values from the store.
	require.NoError(t, err)
	require.NotNil(t, tx)
	require.NotNil(t, utxo)
	require.Equal(t, txOut, utxo)
}

// TestFetchAndValidateUtxoUtxoNotFound verifies that missing store UTXOs map to
// ErrNotMine.
func TestFetchAndValidateUtxoUtxoNotFound(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	w, mocks := createStartedWalletWithMocks(t)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(nil, db.ErrUtxoNotFound)

	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)
	require.ErrorIs(t, err, ErrNotMine)
	require.Nil(t, tx)
	require.Nil(t, utxo)
}

// TestFetchAndValidateUtxoUtxoStoreError verifies that unexpected store UTXO
// lookup errors are returned to the caller.
func TestFetchAndValidateUtxoUtxoStoreError(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	w, mocks := createStartedWalletWithMocks(t)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(nil, errDb)

	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)
	require.ErrorIs(t, err, errDb)
	require.Nil(t, tx)
	require.Nil(t, utxo)
}

// TestFetchAndValidateUtxoTxNotFound verifies that missing store parent
// transactions map to ErrNotMine.
func TestFetchAndValidateUtxoTxNotFound(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	txOut := &wire.TxOut{Value: 1000}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)
	w, mocks := createStartedWalletWithMocks(t)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	}).Return(nil, db.ErrTxNotFound)

	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)
	require.ErrorIs(t, err, ErrNotMine)
	require.Nil(t, tx)
	require.Nil(t, utxo)
}

// TestFetchAndValidateUtxoTxStoreError verifies that unexpected parent lookup
// errors are returned to the caller.
func TestFetchAndValidateUtxoTxStoreError(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	txOut := &wire.TxOut{Value: 1000}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)
	w, mocks := createStartedWalletWithMocks(t)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	}).Return(nil, errDb)

	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)
	require.ErrorIs(t, err, errDb)
	require.Nil(t, tx)
	require.Nil(t, utxo)
}

// TestFetchAndValidateUtxoLocked verifies that the store-backed IsLocked flag
// prevents strict funding decoration when allowLocked is false.
func TestFetchAndValidateUtxoLocked(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 1}
	txIn := &wire.TxIn{PreviousOutPoint: outPoint}
	txOut := &wire.TxOut{Value: 1000}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)
	utxoInfo.IsLocked = true
	w, mocks := createStartedWalletWithMocks(t)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)

	tx, utxo, err := w.fetchAndValidateUtxo(t.Context(), txIn, false)
	require.ErrorIs(t, err, ErrUtxoLocked)
	require.Nil(t, tx)
	require.Nil(t, utxo)
}

// TestValidatePsbtParentOutputSuccess verifies that a matching store UTXO row
// returns the corresponding parent transaction output.
func TestValidatePsbtParentOutputSuccess(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{2}, Index: 0}
	txOut := &wire.TxOut{Value: 1000, PkScript: []byte{0x51}}
	tx := &wire.MsgTx{TxOut: []*wire.TxOut{txOut}}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)

	utxo, err := validatePsbtParentOutput(outPoint, utxoInfo, tx)
	require.NoError(t, err)
	require.Equal(t, txOut, utxo)
}

// TestValidatePsbtParentOutputIndexOutOfRange verifies that a missing parent
// output is rejected before indexing the transaction output slice.
func TestValidatePsbtParentOutputIndexOutOfRange(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{3}, Index: 1}
	txOut := &wire.TxOut{Value: 1000, PkScript: []byte{0x51}}
	tx := &wire.MsgTx{TxOut: []*wire.TxOut{txOut}}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)

	utxo, err := validatePsbtParentOutput(outPoint, utxoInfo, tx)
	require.ErrorIs(t, err, errTxOutputIndexOutOfRange)
	require.Nil(t, utxo)
}

// TestValidatePsbtParentOutputMismatch verifies that a store UTXO row whose
// value disagrees with the parent transaction output is rejected.
func TestValidatePsbtParentOutputMismatch(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{4}, Index: 0}
	txOut := &wire.TxOut{Value: 1000, PkScript: []byte{0x51}}
	tx := &wire.MsgTx{TxOut: []*wire.TxOut{txOut}}
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)
	utxoInfo.Amount--

	utxo, err := validatePsbtParentOutput(outPoint, utxoInfo, tx)
	require.ErrorIs(t, err, errUtxoParentMismatch)
	require.Nil(t, utxo)
}

// TestValidatePsbtParentOutputMemberOwnedBareMultisig verifies that a
// wallet-owned bare-multisig (member-owned) credit is decorated against the
// parent transaction output even though the store UTXO row records the matched
// member address script rather than the full multisig script. The value still
// matches, so the parent output (carrying the canonical on-chain script) must
// be returned instead of being rejected as a parent mismatch.
func TestValidatePsbtParentOutputMemberOwnedBareMultisig(t *testing.T) {
	t.Parallel()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{5}, Index: 0}

	// The parent transaction output carries the full bare-multisig script
	// (1-of-1 here: OP_1 <33-byte pubkey> OP_1 OP_CHECKMULTISIG).
	multisigScript := append([]byte{
		txscript.OP_1, txscript.OP_DATA_33,
	}, bytes.Repeat([]byte{0x02}, 33)...)
	multisigScript = append(
		multisigScript, txscript.OP_1, txscript.OP_CHECKMULTISIG,
	)
	txOut := &wire.TxOut{Value: 1000, PkScript: multisigScript}
	tx := &wire.MsgTx{TxOut: []*wire.TxOut{txOut}}

	// The store keys the UTXO row against the matched member address
	// script (a P2PKH script here), which differs from the parent output
	// script above.
	memberScript := append([]byte{
		txscript.OP_DUP, txscript.OP_HASH160, txscript.OP_DATA_20,
	}, bytes.Repeat([]byte{0x03}, 20)...)
	memberScript = append(
		memberScript, txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG,
	)
	utxoInfo := testStoreUtxoInfo(
		outPoint, &wire.TxOut{Value: 1000, PkScript: memberScript},
	)

	utxo, err := validatePsbtParentOutput(outPoint, utxoInfo, tx)
	require.NoError(t, err)
	require.Equal(t, txOut, utxo)
	require.Equal(t, multisigScript, utxo.PkScript)
}

// TestDecorateInputSegWitV0 tests that decorateInput correctly populates
// PSBT input fields for a SegWit v0 (P2WKH) input.
func TestDecorateInputSegWitV0(t *testing.T) {
	t.Parallel()

	// Arrange: Setup private and public keys for a P2WKH address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	// Arrange: Create a P2WKH address and its corresponding script.
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock the address manager to return our P2WKH address as a
	// ManagedPubKeyAddress when `Address` is called with the P2WKH
	// address.
	expectSignerDerivedAddressInfo(
		t, w, mocks, p2wkhAddr, db.WitnessPubKey, pubKey,
	)

	// Arrange: Mock the ManagedPubKeyAddress methods to return relevant
	// derivation and public key information.

	// Arrange: Create a UTXO with the P2WKH script and an empty PSBT input.
	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: p2wkhScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Call decorateInput to populate the PSBT input.
	spend, err := w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Verify no error occurred and that the PSBT input is correctly
	// populated with WitnessUtxo, NonWitnessUtxo, SighashType, and BIP32
	// derivation info.
	require.NoError(t, err)
	require.Equal(t, waddrmgr.SpendTypeWitnessKey, spend)
	require.Equal(t, utxo, pInput.WitnessUtxo)
	require.Equal(t, tx, pInput.NonWitnessUtxo)
	require.Equal(t, txscript.SigHashAll, pInput.SighashType)
	require.Len(t, pInput.Bip32Derivation, 1)
	require.Equal(
		t, pubKey.SerializeCompressed(),
		pInput.Bip32Derivation[0].PubKey,
	)
}

// TestDecorateInputTaproot tests that decorateInput correctly populates
// PSBT input fields for a Taproot (SegWit v1) input.
func TestDecorateInputTaproot(t *testing.T) {
	t.Parallel()

	// Arrange: Resolve a known-origin Taproot key from the Store while
	// leaving the caller input empty, including its optional internal key.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	taprootAddr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(pubKey), &chainParams,
	)
	require.NoError(t, err)

	taprootScript, err := txscript.PayToAddrScript(taprootAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	expectSignerDerivedAddressInfo(
		t, w, mocks, taprootAddr, db.TaprootPubKey, pubKey,
	)
	mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].Once()

	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: taprootScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Decorate from the Wallet's output and address facts without
	// relying on any caller-supplied internal key or derivation record.
	spend, err := w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Known-origin decoration supplies the real internal key as
	// well as the UTXO, default sighash, and unambiguous Taproot derivation.
	require.NoError(t, err)
	require.Equal(t, waddrmgr.SpendTypeTaprootKeyPath, spend)
	require.Equal(t, utxo, pInput.WitnessUtxo)
	require.Equal(t, txscript.SigHashDefault, pInput.SighashType)
	require.Equal(
		t, schnorr.SerializePubKey(pubKey), pInput.TaprootInternalKey,
	)
	// Taproot inputs carry only the taproot derivation (no Bip32Derivation),
	// otherwise the wallet's own signer rejects them as ambiguous.
	require.Empty(t, pInput.Bip32Derivation)
	require.Len(t, pInput.TaprootBip32Derivation, 1)
	require.Equal(
		t, schnorr.SerializePubKey(pubKey),
		pInput.TaprootBip32Derivation[0].XOnlyPubKey,
	)
}

// TestDecorateInputErrExtractAddr tests that decorateInput returns
// ErrUnableToExtractAddress when the pkScript does not contain a valid
// address.
func TestDecorateInputErrExtractAddr(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Arrange: Create a UTXO with an OP_RETURN script, which cannot be
	// parsed into a valid address.
	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: []byte{0x6a}, // OP_RETURN
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Call decorateInput.
	_, err := w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Verify the error.
	require.ErrorIs(t, err, ErrUnableToExtractAddress)
}

// TestDecorateInputErrAddrInfo tests that decorateInput returns an error when
// the address lookup fails.
func TestDecorateInputErrAddrInfo(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys and address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress to return an error.
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return((*db.AddressInfo)(nil), errDb)

	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: p2wkhScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Call decorateInput.
	_, err = w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Verify the error.
	require.ErrorIs(t, err, errDb)
}

// TestDecorateInputErrNotPubKey tests that decorateInput returns
// ErrNotPubKeyAddress when the address is not a ManagedPubKeyAddress.
func TestDecorateInputErrNotPubKey(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys and address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress to return an AddressInfo without
	// a PubKey so buildScriptsForAddressInfo errors with ErrNotPubKeyAddress.
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return(&db.AddressInfo{
			ScriptPubKey:      p2wkhScript,
			AddrType:          db.WitnessPubKey,
			HasDerivationPath: true,
		}, nil)

	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: p2wkhScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Call decorateInput.
	_, err = w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Verify the error.
	require.ErrorIs(t, err, ErrNotPubKeyAddress)
}

// TestDecorateInputImportedOmitsOrigin checks that a raw imported public key
// supplies UTXO facts without an invented root fingerprint or account path.
func TestDecorateInputImportedOmitsOrigin(t *testing.T) {
	t.Parallel()

	// Arrange: Build a raw imported public-key output whose known key
	// establishes ownership without supplying any HD origin metadata.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// The Store retains the raw key without HD child or root identity.
	expectStoreAddressInfo(
		t, w, mocks, p2wkhAddr, importedPubKeyAddressInfoFromAddr(
			t, p2wkhAddr, waddrmgr.KeyScope{}, pubKey,
		),
	)

	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: p2wkhScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Decorate the owned raw input using its known output and key.
	_, err = w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: The output and parent remain available for external signing,
	// while both unknown derivation families remain absent.
	require.NoError(t, err)
	require.Equal(t, utxo, pInput.WitnessUtxo)
	require.Equal(t, tx, pInput.NonWitnessUtxo)
	require.Empty(t, pInput.Bip32Derivation)
	require.Empty(t, pInput.TaprootBip32Derivation)
}

// TestDecorateInputErrDerivationScopeMissing guards that a present derivation
// with zero key scope still fails; only an absent origin may be omitted.
func TestDecorateInputErrDerivationScopeMissing(t *testing.T) {
	t.Parallel()

	// Arrange: Build a derived public-key output with an explicitly known
	// account and fingerprint, but no usable purpose/coin scope.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// The Store supplies the origin fields, including an invalid zero scope,
	// so the conversion retains a present derivation rather than omitting it.
	expectStoreAddressInfo(
		t, w, mocks, p2wkhAddr, derivedAddressInfoFromAddr(
			t, p2wkhAddr, db.WitnessPubKey, waddrmgr.KeyScope{},
			false, 0, 1, pubKey,
		),
	)

	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: p2wkhScript,
	}
	tx := &wire.MsgTx{}
	pInput := &psbt.PInput{}

	// Act: Decorate using the present, malformed derivation metadata.
	_, err = w.decorateInput(t.Context(), pInput, tx, utxo)

	// Assert: Missing-origin support must not hide a present invalid scope.
	require.ErrorIs(t, err, ErrDerivationPathNotFound)
}

// TestDecorateInputNestedWitnessUsesRedeemScript verifies that nested witness
// PSBT decoration stores the inner witness program in the PSBT redeem script
// field.
func TestDecorateInputNestedWitnessUsesRedeemScript(t *testing.T) {
	t.Parallel()

	// Arrange: Create a nested witness UTXO and matching managed address
	// metadata.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	witnessProgram, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_0).
		AddData(address.Hash160(pubKey.SerializeCompressed())).
		Script()
	require.NoError(t, err)

	nestedAddr, err := address.NewAddressScriptHash(
		witnessProgram, &chainParams,
	)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(nestedAddr)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)
	expectSignerDerivedAddressInfo(
		t, w, mocks, nestedAddr, db.NestedWitnessPubKey, pubKey,
	)

	pInput := &psbt.PInput{}
	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}

	// Act: Decorate the nested witness input.
	spend, err := w.decorateInput(
		t.Context(), pInput, wire.NewMsgTx(1), utxo,
	)
	require.NoError(t, err)

	// Assert: The PSBT redeem script stores the inner witness program.
	require.Equal(t, witnessProgram, pInput.RedeemScript)
	require.Equal(t, waddrmgr.SpendTypeNestedWitnessKey, spend)
}

// TestDecorateInputsInternalKey refuses a conflicting caller key even when
// the owned Taproot address has a complete Wallet origin.
func TestDecorateInputsInternalKey(t *testing.T) {
	t.Parallel()

	// Arrange: The Store knows the input's key and full derivation, while
	// the caller supplies a different valid x-only key on the same input.
	w, mocks := createStartedSQLWalletWithMocks(t)
	inputAddr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.TaprootPubKey, false, 0,
	)
	utxo := wire.NewTxOut(1_000_000, stored.ScriptPubKey)
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: validUTXO,
	}).Return(testStoreUtxoInfo(validUTXO, utxo), nil).Once()
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     validUTXO.Hash,
	}).Return(testStoreTxDetail(validUTXO.Hash, utxo), nil).Once()
	expectStoreAddressInfo(t, w, mocks, inputAddr, &stored)
	// Script ownership is probed before ordinary key-path validation.
	mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].Twice()

	packet := testFundingPacket(validUTXO)
	packet.Inputs[0].TaprootInternalKey = schnorr.SerializePubKey(testKey(1))

	// Act: Use the public decoration entrypoint with the conflicting key,
	// so agreement must be enforced before any caller field is overwritten.
	result, err := w.DecorateInputs(t.Context(), packet, false)

	// Assert: A complete origin cannot authorize contradicting the known
	// internal key; decoration reports the same conflict as funding.
	require.ErrorIs(t, err, ErrConflictingInputMetadata)
	require.Nil(t, result)
}

// TestDecorateInputsRejectsNilDerivation guards the public admission boundary
// against nil origin records that originless decoration would dereference.
// Rejection must leave all caller records intact.
func TestDecorateInputsRejectsNilDerivation(t *testing.T) {
	t.Parallel()

	// Arrange: Both derivation families are pointer-bearing caller lists;
	// malformed entries must fail before consulting any Wallet dependency.
	tests := []struct {
		name  string
		input psbt.PInput
	}{
		{
			name: "nil native derivation",
			input: psbt.PInput{
				Bip32Derivation: []*psbt.Bip32Derivation{nil},
			},
		},
		{
			name: "nil taproot derivation",
			input: psbt.PInput{
				TaprootBip32Derivation: []*psbt.TaprootBip32Derivation{nil},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Leave Store calls unconfigured so reaching input
			// lookup instead of rejecting the shape fails the mock contract.
			w, _ := createStartedWalletWithMocks(t)
			packet := testFundingPacket(validUTXO)
			packet.Inputs[0] = test.input
			// JSON preserves malformed records without PSBT serialization.
			before, err := json.Marshal(packet)
			require.NoError(t, err)

			// Act: Submit the malformed list through public decoration,
			// without relying on funding's separate packet validation.
			result, err := w.DecorateInputs(t.Context(), packet, false)

			// Assert: The caller receives the stable malformed-packet
			// error and no result, rather than crashing the Wallet worker.
			require.ErrorIs(t, err, ErrPacketMalformed)
			require.Nil(t, result)

			after, err := json.Marshal(packet)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

// TestDecorateInputsOriginlessKey refuses a foreign key through decoration,
// which has no later funding reconciliation to reject the caller record.
func TestDecorateInputsOriginlessKey(t *testing.T) {
	t.Parallel()

	// Arrange: The owned native output has a public key but no Wallet
	// origin, and the caller names another key in a native derivation record.
	w, mocks := createStartedSQLWalletWithMocks(t)
	inputAddr, stored := storeChild(
		t, storeDerivationAccountPubKey(t), db.WitnessPubKey, false, 0,
	)
	stored.AccountNumber = nil
	stored.MasterKeyFingerprint = nil
	utxo := wire.NewTxOut(1_000_000, stored.ScriptPubKey)
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: validUTXO,
	}).Return(testStoreUtxoInfo(validUTXO, utxo), nil).Once()
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     validUTXO.Hash,
	}).Return(testStoreTxDetail(validUTXO.Hash, utxo), nil).Once()
	expectStoreAddressInfo(t, w, mocks, inputAddr, &stored)

	packet := testFundingPacket(validUTXO)
	packet.Inputs[0].Bip32Derivation = testWalletDerivation()

	// Act: Use the public decoration API without funding's restoration
	// step, so decoration itself must enforce the known spending key.
	result, err := w.DecorateInputs(t.Context(), packet, false)

	// Assert: An absent origin cannot make a foreign key applicable to
	// this input, even on the standalone decoration path.
	require.ErrorIs(t, err, ErrConflictingInputMetadata)
	require.Nil(t, result)
}

// TestDecorateInputsSuccess tests that DecorateInputs decorates both unlocked
// and leased wallet UTXOs while skipping unknown inputs when skipUnknown is
// true.
func TestDecorateInputsSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys and address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	// Arrange: Define 3 inputs.
	// Input 0: Known unlocked (TxHash0)
	// Input 1: Unknown (TxHash1)
	// Input 2: Known leased (TxHash2)
	txHash0 := chainhash.Hash{0}
	txHash1 := chainhash.Hash{1}
	txHash2 := chainhash.Hash{2}
	outPoint0 := wire.OutPoint{Hash: txHash0, Index: 0}
	outPoint1 := wire.OutPoint{Hash: txHash1, Index: 0}
	outPoint2 := wire.OutPoint{Hash: txHash2, Index: 0}

	unsignedTx := &wire.MsgTx{
		TxIn: []*wire.TxIn{
			{PreviousOutPoint: outPoint0},
			{PreviousOutPoint: outPoint1},
			{PreviousOutPoint: outPoint2},
		},
	}

	packet, err := psbt.NewFromUnsignedTx(unsignedTx)
	require.NoError(t, err)

	// Arrange: Setup parent transactions for known inputs.
	txOut0 := &wire.TxOut{Value: 1000, PkScript: p2wkhScript}
	txOut2 := &wire.TxOut{Value: 2000, PkScript: p2wkhScript}
	txDetail0 := testStoreTxDetail(txHash0, txOut0)
	txDetail2 := testStoreTxDetail(txHash2, txOut2)
	utxoInfo0 := testStoreUtxoInfo(outPoint0, txOut0)
	utxoInfo2 := testStoreUtxoInfo(outPoint2, txOut2)
	utxoInfo2.IsLocked = true

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock store lookups.
	// Input 0 -> Found
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint0,
	}).Return(utxoInfo0, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash0,
	}).Return(txDetail0, nil)

	// Input 1 -> Not Found
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint1,
	}).Return(nil, db.ErrUtxoNotFound)

	// Input 2 -> Found
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint2,
	}).Return(utxoInfo2, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash2,
	}).Return(txDetail2, nil)

	// Arrange: Mock Address lookup (common for both known inputs).
	expectSignerDerivedAddressInfo(
		t, w, mocks, p2wkhAddr, db.WitnessPubKey, pubKey,
	)

	// Arrange: Mock ManagedPubKeyAddress methods.

	// Act: Call DecorateInputs with skipUnknown=true.
	decorated, err := w.DecorateInputs(t.Context(), packet, true)
	require.NoError(t, err)

	// Assert: The caller's packet is the one decorated and returned.
	require.Same(t, packet, decorated)

	// Assert: Input 0 is decorated.
	require.NotNil(t, packet.Inputs[0].WitnessUtxo)
	require.Equal(t, int64(1000), packet.Inputs[0].WitnessUtxo.Value)
	require.Len(t, packet.Inputs[0].Bip32Derivation, 1)

	// Assert: Input 1 is NOT decorated.
	require.Nil(t, packet.Inputs[1].WitnessUtxo)
	require.Nil(t, packet.Inputs[1].NonWitnessUtxo)
	require.Empty(t, packet.Inputs[1].Bip32Derivation)

	// Assert: Input 2 is decorated.
	require.NotNil(t, packet.Inputs[2].WitnessUtxo)
	require.Equal(t, int64(2000), packet.Inputs[2].WitnessUtxo.Value)
	require.Len(t, packet.Inputs[2].Bip32Derivation, 1)
}

// TestDecorateInputsTaprootScript preserves imported spending metadata through
// public funding, whose field validation depends on the actual spend type.
func TestDecorateInputsTaprootScript(t *testing.T) {
	t.Parallel()

	// Arrange: Commit two real signature leaves and retain caller internal
	// key metadata. The owned script import has no single root origin.
	key, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	t.Cleanup(key.Zero)

	alternate, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	t.Cleanup(alternate.Zero)

	firstScript, err := txscript.NewScriptBuilder().
		AddData(schnorr.SerializePubKey(key.PubKey())).
		AddOp(txscript.OP_CHECKSIG).Script()
	require.NoError(t, err)

	secondScript, err := txscript.NewScriptBuilder().
		AddData(schnorr.SerializePubKey(alternate.PubKey())).
		AddOp(txscript.OP_CHECKSIG).Script()
	require.NoError(t, err)

	tree := txscript.AssembleTaprootScriptTree(
		txscript.NewBaseTapLeaf(firstScript),
		txscript.NewBaseTapLeaf(secondScript),
	)
	rootHash := tree.RootNode.TapHash()
	root := rootHash[:]
	outputKey := txscript.ComputeTaprootOutputKey(key.PubKey(), root)
	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(outputKey), &chainParams,
	)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	w, deps := createStartedSQLWalletWithMocks(t)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()

	outpoint := wire.OutPoint{
		Hash: chainhash.Hash{1},
	}
	inputRead := len(deps.store.ExpectedCalls)
	output := expectFundingSourcesForAddress(t, w, deps, outpoint, addr)

	// The fixture arranges UTXO and parent reads first, then change. This
	// run needs two UTXO reads, one parent read and one change registration.
	deps.store.ExpectedCalls[inputRead].Twice()
	deps.store.ExpectedCalls[inputRead+1].Once()
	deps.store.ExpectedCalls[len(deps.store.ExpectedCalls)-1].Once()
	deps.syncer.ExpectedCalls[len(deps.syncer.ExpectedCalls)-1].Once()

	packet := testFundingPacket(outpoint)
	packet.UnsignedTx.AddTxOut(wire.NewTxOut(400_000, script))
	packet.Outputs = make([]psbt.POutput, 1)

	origin := &psbt.TaprootBip32Derivation{
		XOnlyPubKey: schnorr.SerializePubKey(key.PubKey()),
		LeafHashes:  [][]byte{},
		Bip32Path:   []uint32{1, 0},
	}
	packet.Inputs[0].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{origin}
	packet.Inputs[0].TaprootMerkleRoot = root
	packet.Inputs[0].TaprootInternalKey = origin.XOnlyPubKey

	deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID:     w.id,
		ScriptPubKey: script,
	}).Return(&db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		HasScript:    true,
		ScriptPubKey: script,
	}, nil).Once()

	expectFundingLease(w, deps, []wire.OutPoint{outpoint}, nil)

	// Budget either leaf's complete signature witness without asking the
	// wallet to select a leaf or decrypt an imported script to estimate it.
	control := tree.LeafMerkleProofs[0].ToControlBlock(key.PubKey())
	controlBytes, err := control.ToBytes()
	require.NoError(t, err)

	witnessSize := wire.TxWitness{
		make([]byte, 65), firstScript, controlBytes,
	}.SerializeSize()

	// Act: Fund publicly so decoration's spend classification reaches the
	// existing caller-field checks without selecting or loading a leaf.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
		InputWitnessSizes: map[wire.OutPoint]uint32{
			outpoint: uint32(witnessSize),
		},
	})

	// Assert: Funding accepts script-path metadata and preserves the real
	// UTXO and caller signing facts. Fixture cleanup checks the Store calls.
	require.NoError(t, err)

	input := result.Packet.Inputs[0]
	require.Equal(t, output, input.WitnessUtxo)
	require.Empty(t, input.Bip32Derivation)
	require.Equal(
		t, []*psbt.TaprootBip32Derivation{origin},
		input.TaprootBip32Derivation,
	)
	require.Equal(t, root, input.TaprootMerkleRoot)
	require.Equal(t, origin.XOnlyPubKey, input.TaprootInternalKey)
}

// TestFundPsbtTaprootScriptWitnessFee verifies that public funding pays for
// the caller's script-path satisfaction rather than a key-path signature.
func TestFundPsbtTaprootScriptWitnessFee(t *testing.T) {
	t.Parallel()

	// Arrange: A valid 1,034-byte leaf produces a 422-vB transaction with
	// one input and two P2TR outputs. The old key-path estimate charged
	// only 155 sats at 1,000 sat/kvB. Reuse real keys and a committed leaf.
	keys := testAuthKeys()
	checkSigScript, err := txscript.NewScriptBuilder().
		AddData(schnorr.SerializePubKey(keys[0].PubKey())).
		AddOp(txscript.OP_CHECKSIG).Script()
	require.NoError(t, err)

	script := append(
		bytes.Repeat([]byte{txscript.OP_NOP}, 1_000),
		checkSigScript...,
	)
	prevOut, leaf, leafScript := testOneLeafOutput(
		t, keys, txscript.BaseLeafVersion, script,
	)
	addr := extractAddrFromPKScript(prevOut.PkScript, &chainParams)
	outpoint := wire.OutPoint{Hash: chainhash.Hash{1}}

	w, deps := createStartedSQLWalletWithMocks(t)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	inputRead := len(deps.store.ExpectedCalls)
	utxo := expectFundingSourcesForAddress(t, w, deps, outpoint, addr)

	// The fixture arranges UTXO and parent reads first, then change. This
	// run needs two UTXO reads, one parent read and one change registration.
	deps.store.ExpectedCalls[inputRead].Twice()
	deps.store.ExpectedCalls[inputRead+1].Once()
	deps.store.ExpectedCalls[len(deps.store.ExpectedCalls)-1].Once()
	deps.syncer.ExpectedCalls[len(deps.syncer.ExpectedCalls)-1].Once()

	deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID: w.id, ScriptPubKey: utxo.PkScript,
	}).Return(&db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		HasScript:    true,
		ScriptPubKey: utxo.PkScript,
	}, nil).Once()
	expectFundingLease(w, deps, []wire.OutPoint{outpoint}, nil)

	packet := testFundingPacket(outpoint)
	packet.UnsignedTx.AddTxOut(wire.NewTxOut(400_000, utxo.PkScript))
	packet.Outputs = make([]psbt.POutput, 1)
	packet.Inputs[0].TaprootLeafScript =
		[]*psbt.TaprootTapLeafScript{leafScript}
	original := clonePacket(packet)

	// A maximum-length signature slot bounds the witness before funding
	// changes the transaction that the actual signature will commit to.
	witnessSize := wire.TxWitness{
		make([]byte, 65), script, leafScript.ControlBlock,
	}.SerializeSize()

	// Act: Fund through the public API, then satisfy the committed leaf
	// against the returned transaction to measure an executable spend.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: btcunit.NewSatPerKVByte(1_000),
		InputWitnessSizes: map[wire.OutPoint]uint32{
			outpoint: uint32(witnessSize),
		},
	})
	require.NoError(t, err)

	tx := result.Packet.UnsignedTx.Copy()
	prevOuts := txscript.NewCannedPrevOutputFetcher(utxo.PkScript, utxo.Value)
	sigHashes := txscript.NewTxSigHashes(tx, prevOuts)
	sig, err := txscript.RawTxInTapscriptSignature(
		tx, sigHashes, 0, utxo.Value, utxo.PkScript, leaf,
		txscript.SigHashDefault, keys[0],
	)
	require.NoError(t, err)

	tx.TxIn[0].Witness = wire.TxWitness{
		sig, script, leafScript.ControlBlock,
	}

	// Assert: Execute the exact witness used for the fee comparison, so a
	// padded but invalid transaction cannot make the regression pass.
	vm, err := txscript.NewEngine(
		utxo.PkScript, tx, 0, txscript.StandardVerifyFlags, nil,
		sigHashes, utxo.Value, prevOuts,
	)
	require.NoError(t, err)
	require.NoError(t, vm.Execute())

	weight := blockchain.GetTransactionWeight(btcutil.NewTx(tx))
	vsize := (weight + blockchain.WitnessScaleFactor - 1) /
		blockchain.WitnessScaleFactor

	fee := utxo.Value
	for _, output := range tx.TxOut {
		fee -= output.Value
	}

	require.EqualValues(t, 422, vsize)
	require.GreaterOrEqual(t, fee, vsize)
	require.Equal(t, original, packet)
}

// TestFundPsbtRejectsTaprootWitnessSize checks that funding cannot accept an
// imported script with a missing or demonstrably too small witness budget.
func TestFundPsbtRejectsTaprootWitnessSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		size    uint32
		wantErr error
	}{
		{
			name:    "missing bound",
			size:    0,
			wantErr: ErrMissingInputWitnessSize,
		},
		{
			name:    "bound below revealed leaf",
			size:    1,
			wantErr: ErrConflictingInputMetadata,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Both budgets use the same imported leaf and
			// leave 200 sats after payment. The ordinary estimate drops
			// dust change, so no address allocation or lease is expected.
			keys := testAuthKeys()
			prevOut, _, leafScript := testTapscriptFixture(t, keys)
			addr := extractAddrFromPKScript(prevOut.PkScript, &chainParams)
			outpoint := wire.OutPoint{Hash: chainhash.Hash{1}}
			w, deps := createStartedSQLWalletWithMocks(t)
			deps.syncer.On("syncState").Return(syncStateSynced).Once()
			deps.syncer.On("syncedTo", mock.Anything).Return(
				waddrmgr.BlockStamp{Height: 100}, nil,
			).Once()
			inputRead := len(deps.store.ExpectedCalls)
			utxo := expectFundingInputForAddress(
				t, w, deps, outpoint, addr,
			)

			// The fixture arranges UTXO then parent reads. Validation
			// follows both UTXO reads and the sole parent read.
			deps.store.ExpectedCalls[inputRead].Twice()
			deps.store.ExpectedCalls[inputRead+1].Once()

			accountNumber := uint32(waddrmgr.DefaultAccountNum)
			scope := db.KeyScope(waddrmgr.KeyScopeBIP0086)
			deps.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
				WalletID: w.id, Scope: scope, Name: &defaultAccountName,
				SkipBalance: true,
			}).Return(&db.AccountInfo{
				AccountNumber: &accountNumber,
				AccountName:   defaultAccountName,
				AddrSchema:    db.ScopeAddrMap[scope],
			}, nil).Once()
			deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
				WalletID: w.id, ScriptPubKey: utxo.PkScript,
			}).Return(&db.AddressInfo{
				AddrType:     db.TaprootPubKey,
				HasScript:    true,
				ScriptPubKey: utxo.PkScript,
			}, nil).Once()

			packet := testFundingPacket(outpoint)
			packet.UnsignedTx.AddTxOut(wire.NewTxOut(
				utxo.Value-200, utxo.PkScript,
			))
			packet.Outputs = make([]psbt.POutput, 1)
			packet.Inputs[0].TaprootLeafScript =
				[]*psbt.TaprootTapLeafScript{leafScript}

			// Act: Request funding with a budget that supplies no
			// usable bound for the script-path witness.
			result, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet:  packet,
				FeeRate: defaultFeeRate,
				InputWitnessSizes: map[wire.OutPoint]uint32{
					outpoint: tc.size,
				},
			})

			// Assert: Stable identities distinguish a missing bound
			// from conflicting metadata without matching diagnostics.
			// No packet or lease escapes; fixture cleanup checks calls.
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, result)
		})
	}
}

// TestDecorateInputsPreservesTaprootScriptSighash checks that decorating an
// imported script input keeps its existing signature valid for public signing.
func TestDecorateInputsPreservesTaprootScriptSighash(t *testing.T) {
	t.Parallel()

	// Arrange: Sign a real Taproot leaf with an explicit SINGLE|ANYONECANPAY
	// policy. The imported output is known, but has no wallet key origin.
	keys := testAuthKeys()
	t.Cleanup(keys[0].Zero)
	t.Cleanup(keys[1].Zero)
	utxo, leaf, leafScript := testTapscriptFixture(t, keys)
	hashType := txscript.SigHashSingle | txscript.SigHashAnyOneCanPay
	packet, _, _ := testAuthPacket(t, utxo, hashType)
	packet.UnsignedTx.TxIn[0].PreviousOutPoint.Index = 0
	packet.Inputs[0].TaprootLeafScript =
		[]*psbt.TaprootTapLeafScript{leafScript}

	// Recompute the digest after choosing the parent output that the mock
	// store will return, so the signature commits to this exact transaction.
	prevOuts := txscript.NewCannedPrevOutputFetcher(
		utxo.PkScript, utxo.Value,
	)
	sig, err := txscript.RawTxInTapscriptSignature(
		packet.UnsignedTx,
		txscript.NewTxSigHashes(packet.UnsignedTx, prevOuts), 0,
		utxo.Value, utxo.PkScript, leaf, hashType, keys[0],
	)
	require.NoError(t, err)

	// PSBT script signatures store the sighash separately from the 64-byte
	// Schnorr signature; both must survive the public decoration call.
	leafHash := leaf.TapHash()
	packet.Inputs[0].TaprootScriptSpendSig =
		[]*psbt.TaprootScriptSpendSig{
			{
				XOnlyPubKey: schnorr.SerializePubKey(keys[0].PubKey()),
				LeafHash:    leafHash[:],
				Signature:   sig[:schnorr.SignatureSize],
				SigHash:     hashType,
			},
		}
	before := clonePacket(packet).Inputs[0]
	w, deps := createUnlockedSQLWalletWithMocks(t)
	outpoint := packet.UnsignedTx.TxIn[0].PreviousOutPoint

	// Decoration reads only the owned output, its parent and the imported
	// address. The existing fixture cleanup verifies each mock once.
	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outpoint,
	}).Return(testStoreUtxoInfo(outpoint, utxo), nil).Once()
	deps.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     outpoint.Hash,
	}).Return(testStoreTxDetail(outpoint.Hash, utxo), nil).Once()
	deps.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID:     w.id,
		ScriptPubKey: utxo.PkScript,
	}).Return(&db.AddressInfo{
		AddrType:     db.TaprootPubKey,
		HasScript:    true,
		ScriptPubKey: utxo.PkScript,
	}, nil).Once()

	// Act: Decorate through the standalone API, then let public signing
	// validate the existing signature without fetching any private key.
	decorated, err := w.DecorateInputs(t.Context(), packet, false)
	require.NoError(t, err)
	result, err := w.SignPsbt(
		t.Context(), &SignPsbtParams{Packet: decorated},
	)

	// Assert: The signer accepts the original explicit policy and signature,
	// and no signature or input metadata is replaced during either operation.
	require.NoError(t, err)
	require.Same(t, packet, decorated)
	require.Empty(t, result.SignedInputs)
	require.Equal(t, hashType, packet.Inputs[0].SighashType)
	require.Equal(t, before, packet.Inputs[0])
}

// TestDecorateInputsErrUnknownRequired tests that DecorateInputs returns
// ErrNotMine when an input is unknown and skipUnknown is false.
func TestDecorateInputsErrUnknownRequired(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	unsignedTx := &wire.MsgTx{
		TxIn: []*wire.TxIn{{
			PreviousOutPoint: outPoint,
		}},
	}
	packet, err := psbt.NewFromUnsignedTx(unsignedTx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock the UTXO lookup to return ErrUtxoNotFound.
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(nil, db.ErrUtxoNotFound)

	// Act: Call DecorateInputs with skipUnknown=false.
	_, err = w.DecorateInputs(t.Context(), packet, false)

	// Assert: Error is ErrNotMine.
	require.ErrorIs(t, err, ErrNotMine)
}

// TestDecorateInputsErrFetchFailed tests that DecorateInputs returns an error
// when fetching/validating a UTXO fails with a non-ErrNotMine error.
func TestDecorateInputsErrFetchFailed(t *testing.T) {
	t.Parallel()

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	unsignedTx := &wire.MsgTx{
		TxIn: []*wire.TxIn{{
			PreviousOutPoint: outPoint,
		}},
	}
	packet, err := psbt.NewFromUnsignedTx(unsignedTx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock the UTXO lookup to return a database error.
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(nil, errDb)

	// Act: Call DecorateInputs (skipUnknown irrelevant for other errors).
	_, err = w.DecorateInputs(t.Context(), packet, true)

	// Assert: Error is errDb.
	require.ErrorIs(t, err, errDb)
}

// TestDecorateInputsErrDecorationFailed tests that DecorateInputs returns an
// error when the internal decorateInput call fails.
func TestDecorateInputsErrDecorationFailed(t *testing.T) {
	t.Parallel()

	// Arrange: Setup valid key/address/script for a known input.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	unsignedTx := &wire.MsgTx{
		TxIn: []*wire.TxIn{{
			PreviousOutPoint: outPoint,
		}},
	}
	packet, err := psbt.NewFromUnsignedTx(unsignedTx)
	require.NoError(t, err)

	txOut := &wire.TxOut{Value: 1000, PkScript: p2wkhScript}
	txDetail := testStoreTxDetail(txHash, txOut)
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock store UTXO and parent transaction lookups.
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	}).Return(txDetail, nil)

	// Arrange: Mock Store.GetAddress to fail (causing decorateInput to fail).
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return((*db.AddressInfo)(nil), errDb)

	// Act: Call DecorateInputs.
	_, err = w.DecorateInputs(t.Context(), packet, true)

	// Assert: Error is errDb.
	require.ErrorIs(t, err, errDb)
}

// TestFundPsbtImportedAccountSchema verifies BIP49 change from imported
// XPub accounts preserves script facts alongside complete-only BIP32 origins
// across numberless and partial inputs.
func TestFundPsbtImportedAccountSchema(t *testing.T) {
	t.Parallel()

	// Arrange shared public change keys and origin values so each case can
	// supply exact expected PSBT derivations without branching in the loop.
	accountPubKey := storeDerivationAccountPubKey(t)
	_, _, nestedPubKey := expectedStoreAddress(
		t, accountPubKey, db.NestedWitnessPubKey, 1, 0,
	)

	var (
		accountFive uint32 = 5
		zeroFP      uint32
	)

	// Both nested and native cases share this flow while verifying distinct
	// combinations of internal script facts and optional root origins.
	tests := []struct {
		name              string
		addrType          db.AddressType
		accountNumber     *uint32
		masterFingerprint *uint32
		scriptClass       txscript.ScriptClass
		redeemClass       txscript.ScriptClass
		wantDerivations   []*psbt.Bip32Derivation
	}{
		{
			name:        "preserve strict change",
			addrType:    db.NestedWitnessPubKey,
			scriptClass: txscript.ScriptHashTy,
			redeemClass: txscript.WitnessV0PubKeyHashTy,
		},
		{
			name:        "preserve hybrid change",
			addrType:    db.WitnessPubKey,
			scriptClass: txscript.WitnessV0PubKeyHashTy,
			redeemClass: txscript.NonStandardTy,
		},
		{
			name:              "complete origin nested change",
			addrType:          db.NestedWitnessPubKey,
			accountNumber:     &accountFive,
			masterFingerprint: &zeroFP,
			scriptClass:       txscript.ScriptHashTy,
			redeemClass:       txscript.WitnessV0PubKeyHashTy,
			wantDerivations: []*psbt.Bip32Derivation{{
				PubKey:               nestedPubKey,
				MasterKeyFingerprint: 0,
				Bip32Path: []uint32{
					49 + hdkeychain.HardenedKeyStart,
					0 + hdkeychain.HardenedKeyStart,
					5 + hdkeychain.HardenedKeyStart,
					1,
					0,
				},
			}},
		},
		{
			name:          "partial origin nested change omits derivation",
			addrType:      db.NestedWitnessPubKey,
			accountNumber: &accountFive,
			scriptClass:   txscript.ScriptHashTy,
			redeemClass:   txscript.WitnessV0PubKeyHashTy,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Use a mature known-origin input so input decoration
			// remains outside this regression. The imported change account
			// selects its optional number/fingerprint and branch address type
			// from the test case.
			w, deps := createStartedSQLWalletWithMocks(t)
			deps.syncer.On("syncState").Return(syncStateSynced).Once()

			var stamp waddrmgr.BlockStamp

			stamp.Height = 100
			deps.syncer.On("syncedTo", t.Context()).Return(
				stamp, nil,
			).Once()

			inputAddr, inputScript, inputKey := expectedStoreAddress(
				t, storeDerivationAccountPubKey(t), db.WitnessPubKey,
				0, 0,
			)
			pubKey, err := btcec.ParsePubKey(inputKey)
			require.NoError(t, err)

			input := wire.NewTxOut(100_000, inputScript)
			utxo := testStoreUtxoInfo(validUTXO, input)
			deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
				WalletID: w.id,
				OutPoint: validUTXO,
			}).Return(utxo, nil).Times(2)
			deps.store.On("GetTxDetail", mock.Anything,
				db.GetTxDetailQuery{
					WalletID: w.id,
					Txid:     validUTXO.Hash,
				},
			).Return(testStoreTxDetail(validUTXO.Hash, input), nil).
				Once()
			expectSignerDerivedAddressInfo(
				t, w, deps, inputAddr, db.WitnessPubKey, pubKey,
			)
			deps.store.ExpectedCalls[len(deps.store.ExpectedCalls)-1].
				Once()

			accountName := "schema change"
			scope := waddrmgr.KeyScopeBIP0049Plus
			account := new(db.AccountInfo)
			account.AccountName = accountName
			account.AccountNumber = test.accountNumber
			account.MasterKeyFingerprint = test.masterFingerprint
			account.IsImported = true
			account.KeyScope = db.KeyScope(scope)
			account.AddrSchema = db.ScopeAddrSchema{
				ExternalAddrType: db.NestedWitnessPubKey,
				InternalAddrType: test.addrType,
			}

			deps.store.On("GetAccount", mock.Anything,
				db.GetAccountQuery{
					WalletID:      w.id,
					Scope:         db.KeyScope(scope),
					Name:          &accountName,
					AccountNumber: nil,
					SkipBalance:   true,
				},
			).Return(account, nil).Once()
			changeScript := expectFreshChangeAddress(
				t, w, deps, accountName, scope, test.addrType,
			)
			changeAddr, _, changeKey := expectedStoreAddress(
				t, storeDerivationAccountPubKey(t), test.addrType, 1, 0,
			)
			// The funded packet keeps this change, so FundPsbt
			// registers it before returning.
			deps.syncer.On(
				"watchAddrs", w.lifetimeCtx,
				[]address.Address{changeAddr},
			).Return(nil).Once()

			changeInfo := new(db.AddressInfo)
			changeInfo.AddrType = test.addrType
			changeInfo.HasDerivationPath = true
			changeInfo.KeyScope = db.KeyScope(scope)
			changeInfo.AccountNumber = test.accountNumber
			changeInfo.MasterKeyFingerprint = test.masterFingerprint
			changeInfo.Branch = 1
			changeInfo.ScriptPubKey = changeScript
			changeInfo.PubKey = changeKey

			deps.store.On("GetAddress", mock.Anything,
				db.GetAddressQuery{
					WalletID:     w.id,
					ScriptPubKey: changeScript,
				},
			).Return(changeInfo, nil).Once()

			tx := wire.NewMsgTx(wire.TxVersion)
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: validUTXO,
				SignatureScript:  nil,
				Witness:          nil,
				Sequence:         0,
			})
			tx.AddTxOut(wire.NewTxOut(50_000, inputScript))
			packet, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

			expectFundingLease(w, deps, []wire.OutPoint{validUTXO}, nil)

			// Act: Fund the selected input through the public API and
			// direct its remaining value to the configured imported
			// change account.
			result, err := w.FundPsbt(t.Context(),
				&FundIntent{
					Packet:  packet,
					FeeRate: defaultFeeRate,
					Policy:  nil,
					Label:   "",
					ChangeSource: &ScopedAccount{
						AccountName: accountName,
						KeyScope:    scope,
					},
				},
			)

			// Assert: Verify the allocated change output preserves its
			// script/redeem facts alongside complete-only PSBT
			// derivations matching the test case. The input retains
			// its known UTXO/origin.
			require.NoError(t, err)

			funded, changeIndex := result.Packet, result.ChangeIndex

			require.GreaterOrEqual(t, changeIndex, int32(0))
			change := funded.UnsignedTx.TxOut[changeIndex]
			require.Equal(t, changeScript, change.PkScript)
			require.Equal(t, test.scriptClass,
				txscript.GetScriptClass(change.PkScript))

			output := funded.Outputs[changeIndex]
			require.Equal(t, test.redeemClass,
				txscript.GetScriptClass(output.RedeemScript))
			require.Equal(
				t, test.wantDerivations, output.Bip32Derivation,
			)
			require.Empty(t, output.TaprootBip32Derivation)
			require.Equal(t, input, funded.Inputs[0].WitnessUtxo)
			require.Len(t, funded.Inputs[0].Bip32Derivation, 1)
		})
	}
}

// TestFundPsbtDefaultPolicy verifies the public PSBT wrapper prepares sources,
// authors the transaction, and publishes the funded packet itself. An omitted
// policy must select from the default account, as an empty one does.
func TestFundPsbtDefaultPolicy(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		policy *InputsPolicy
	}{
		{name: "omitted policy", policy: nil},
		{name: "empty policy", policy: &InputsPolicy{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Prepare a synced wallet whose default
			// BIP0086 account has one mature 100,000-sat UTXO, then
			// build a packet requesting the fixture's 99,700-sat
			// payment. Register the store metadata needed to
			// decorate that selected P2WPKH input in the funded
			// PSBT.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").Return(syncStateSynced).Once()

			fixture := expectDefaultAuthoringSources(t, w, mocks)

			tx := wire.NewMsgTx(wire.TxVersion)
			tx.AddTxOut(&fixture.payment)
			packet, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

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

			expectSignerDerivedAddressInfo(
				t, w, mocks, fixture.inputAddr, db.WitnessPubKey,
				fixture.inputKey.PubKey(),
			)

			leaseID := expectFundingLease(
				w, mocks, []wire.OutPoint{fixture.utxo.OutPoint}, nil,
			)

			// Act: Fund the packet through FundPsbt with the row's
			// policy and the fixture's fee rate.
			result, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet:  packet,
				Policy:  tc.policy,
				FeeRate: defaultFeeRate,
			})

			// Assert: FundPsbt must return a funded packet of its
			// own and leave the caller's alone, select exactly the
			// fixture UTXO, preserve the 99,700-sat payment,
			// decorate the input with that UTXO, and report -1
			// because no change survived. The result names the
			// wallet-generated lease ID the input was reserved
			// under.
			require.NoError(t, err)
			require.Equal(t, *leaseID, result.LeaseID)

			funded, changeIndex := result.Packet, result.ChangeIndex

			require.NotSame(t, packet, funded)
			require.Equal(t, int32(-1), changeIndex)
			require.Len(t, funded.UnsignedTx.TxIn, 1)
			require.Equal(t, fixture.utxo.OutPoint,
				funded.UnsignedTx.TxIn[0].PreviousOutPoint)
			require.Len(t, funded.UnsignedTx.TxOut, 1)
			require.Equal(t, fixture.payment, *funded.UnsignedTx.TxOut[0])
			require.NotNil(t, funded.Inputs[0].WitnessUtxo)
			require.Equal(t, int64(fixture.utxo.Amount),
				funded.Inputs[0].WitnessUtxo.Value)
			require.Equal(t, fixture.utxo.PkScript,
				funded.Inputs[0].WitnessUtxo.PkScript)
		})
	}
}

// TestFundPsbtInvalidTxIntent verifies wrapper rewiring preserves transaction
// validation errors without mutating the caller's packet.
func TestFundPsbtInvalidTxIntent(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a packet with one 10,000-sat output and retain its
	// unsigned transaction pointer. A zero fee rate must fail TxIntent
	// validation before source preparation or packet population can run.
	w, mocks := createStartedWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	script := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: script})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	originalTx := packet.UnsignedTx

	// Act: Attempt to fund the packet with the invalid zero fee rate.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet: packet, Policy: &InputsPolicy{},
		FeeRate: btcunit.ZeroSatPerKVByte,
	})

	// Assert: FundPsbt must return ErrMissingFeeRate, no funded packet, and
	// the error-path change index. The original transaction object and its
	// sole 10,000-sat output must remain untouched.
	require.ErrorIs(t, err, ErrMissingFeeRate)
	require.Nil(t, result)
	require.Same(t, originalTx, packet.UnsignedTx)
	require.Equal(t, int64(10_000), packet.UnsignedTx.TxOut[0].Value)
}

// TestFundPsbtTranslatesAmountError verifies that a checked-arithmetic failure
// raised inside transaction authoring reaches a FundPsbt caller under the
// wallet's own error, not the nested module's.
//
// The aggregate output total is the one such condition a public wrapper can
// reach: validateTxIntent bounds each output on its own but never sums them, so
// two individually payable outputs can still overflow the maximum. Asserting it
// here rather than only through CreateTransaction is what pins translation to
// the shared authoring boundary, where both wrappers pick it up.
func TestFundPsbtTranslatesAmountError(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet and a packet whose two outputs are
	// each below the maximum but together exceed it.
	w, mocks := createStartedWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	script := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(&wire.TxOut{
		Value: btcutil.MaxSatoshi - 1e8, PkScript: script,
	})
	tx.AddTxOut(&wire.TxOut{Value: 1e8 + 1, PkScript: script})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	originalTx := packet.UnsignedTx

	// Arrange: Register only the lookups source preparation performs. The
	// change script is never requested, because authoring rejects the
	// output set before it reaches the change callback, so registering
	// NewDerivedAddresses would leave an unmet expectation at cleanup.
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
	mocks.syncer.On("syncedTo", t.Context()).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()
	mocks.store.On("ListUTXOs", mock.Anything, db.ListUtxosQuery{
		WalletID: w.id, Scope: &scope, AccountName: &defaultAccountName,
	}).Return([]db.UtxoInfo{}, nil).Once()

	// Act: Fund the packet with an otherwise valid intent.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		Policy:  &InputsPolicy{},
		FeeRate: defaultFeeRate,
	})

	// Assert: The wallet's own sentinel identifies the violation, the
	// originating txauthor error stays in the chain, and the caller's packet
	// is left as it arrived.
	require.ErrorIs(t, err, ErrOutputTotalExceedsMax)
	require.ErrorIs(t, err, txauthor.ErrOutputTotalExceedsMax)
	require.Nil(t, result)
	require.Same(t, originalTx, packet.UnsignedTx)
	require.Len(t, packet.UnsignedTx.TxOut, 2)
}

// TestValidateFundIntentSuccess tests that validateFundIntent returns no error
// for valid funding intents.
func TestValidateFundIntentSuccess(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Arrange: Create a valid PSBT packet with one output (for auto
	// selection).
	tx := wire.NewMsgTx(2)
	tx.AddTxOut(&wire.TxOut{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Arrange: Create a FundIntent for automatic coin selection (no inputs
	// in packet).
	intentAuto := &FundIntent{
		Packet: packet,
	}

	// Arrange: Create a valid PSBT packet with one input and one output
	// (for manual selection).
	txWithInputs := wire.NewMsgTx(2)
	txWithInputs.AddTxIn(&wire.TxIn{})
	txWithInputs.AddTxOut(&wire.TxOut{})
	packetWithInputs, err := psbt.NewFromUnsignedTx(txWithInputs)
	require.NoError(t, err)

	// Arrange: Create a FundIntent for manual coin selection (inputs
	// present in packet).
	intentManual := &FundIntent{
		Packet: packetWithInputs,
	}

	// Act & Assert: Validate the auto selection intent. Expect no error.
	err = w.validateFundIntent(intentAuto)
	require.NoError(t, err)

	// Act & Assert: Validate the manual selection intent. Expect no error.
	err = w.validateFundIntent(intentManual)
	require.NoError(t, err)
}

// TestValidateFundIntentError tests that validateFundIntent returns expected
// errors for invalid funding intents.
func TestValidateFundIntentError(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Arrange: Helper function to create a PSBT packet with specified
	// inputs and outputs.
	createPacket := func(numInputs, numOutputs int) *psbt.Packet {
		tx := wire.NewMsgTx(2)
		for range numInputs {
			tx.AddTxIn(&wire.TxIn{})
		}

		for range numOutputs {
			tx.AddTxOut(&wire.TxOut{})
		}

		p, err := psbt.NewFromUnsignedTx(tx)
		require.NoError(t, err)

		return p
	}

	// Arrange: Define test cases for various error scenarios.
	testCases := []struct {
		name        string
		intent      *FundIntent
		expectedErr error
	}{
		{
			name:        "nil intent",
			intent:      nil,
			expectedErr: ErrNilArguments,
		}, {
			name:        "nil packet",
			intent:      &FundIntent{Packet: nil},
			expectedErr: ErrNilTxIntent,
		},
		{
			name:        "no inputs and no outputs",
			intent:      &FundIntent{Packet: createPacket(0, 0)},
			expectedErr: ErrPacketOutputsMissing,
		},
		{
			name: "inputs and policy conflict",
			intent: &FundIntent{
				Packet: createPacket(1, 1),
				Policy: &InputsPolicy{},
			},
			expectedErr: ErrInputsAndPolicy,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Call validateFundIntent with the configured
			// invalid intent.
			err := w.validateFundIntent(tc.intent)

			// Assert: Verify that the returned error matches the
			// expected error.
			require.ErrorIs(t, err, tc.expectedErr)
		})
	}
}

// TestCreateTxIntentAuto tests that createTxIntent correctly converts
// FundIntent to TxIntent for automatic coin selection.
func TestCreateTxIntentAuto(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Arrange: Create a PSBT packet with two outputs and no inputs,
	// which signals automatic coin selection.
	tx := wire.NewMsgTx(2)
	tx.AddTxOut(&wire.TxOut{Value: 1})
	tx.AddTxOut(&wire.TxOut{Value: 2})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Arrange: Define the fee rate, coin selection policy, and change
	// source.
	feeRate := btcunit.NewSatPerKVByte(1000)
	policy := &InputsPolicy{
		MinConfs: 1,
	}
	changeSource := &ScopedAccount{}

	// Arrange: Create the FundIntent with the above parameters.
	intent := &FundIntent{
		Packet:       packet,
		Policy:       policy,
		FeeRate:      feeRate,
		Label:        "test",
		ChangeSource: changeSource,
	}

	// Act: Call createTxIntent to convert the FundIntent.
	txIntent := w.createTxIntent(intent.Packet, intent)

	// Assert: Verify that the basic fields of the resulting TxIntent
	// match the input FundIntent.
	expectedOutputs := []wire.TxOut{{Value: 1}, {Value: 2}}
	require.Equal(t, expectedOutputs, txIntent.Outputs)
	require.Equal(t, feeRate, txIntent.FeeRate)
	require.Equal(t, "test", txIntent.Label)
	require.Equal(t, changeSource, txIntent.ChangeSource)

	// Assert: Verify that the Inputs field of TxIntent is of type
	// *InputsPolicy and matches the expected policy for auto selection.
	inputsPolicy, ok := txIntent.Inputs.(*InputsPolicy)
	require.True(t, ok)
	require.Equal(t, policy, inputsPolicy)
}

// TestCreateTxIntentManual tests that createTxIntent correctly converts
// FundIntent to TxIntent for manual coin selection.
func TestCreateTxIntentManual(t *testing.T) {
	t.Parallel()

	w, _ := createStartedWalletWithMocks(t)

	// Arrange: Create a PSBT packet with two inputs and one output,
	// which signals manual coin selection.
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 0},
	})
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 1},
	})
	tx.AddTxOut(&wire.TxOut{Value: 1})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Arrange: Define the fee rate and change source. Policy is not needed
	// for manual selection.
	feeRate := btcunit.NewSatPerKVByte(1000)
	changeSource := &ScopedAccount{}

	// Arrange: Create the FundIntent with the above parameters.
	intent := &FundIntent{
		Packet:       packet,
		FeeRate:      feeRate,
		Label:        "manual",
		ChangeSource: changeSource,
	}

	// Act: Call createTxIntent to convert the FundIntent.
	txIntent := w.createTxIntent(intent.Packet, intent)

	// Assert: Verify that the basic fields of the resulting TxIntent
	// match the input FundIntent.
	expectedOutputs := []wire.TxOut{{Value: 1}}
	require.Equal(t, expectedOutputs, txIntent.Outputs)
	require.Equal(t, feeRate, txIntent.FeeRate)
	require.Equal(t, "manual", txIntent.Label)
	require.Equal(t, changeSource, txIntent.ChangeSource)

	// Assert: Verify that the Inputs field of TxIntent is of type
	// *InputsManual and contains the expected UTXOs from the packet inputs.
	inputsManual, ok := txIntent.Inputs.(*InputsManual)
	require.True(t, ok)

	expectedUTXOs := []wire.OutPoint{{Index: 0}, {Index: 1}}
	require.Equal(t, expectedUTXOs, inputsManual.UTXOs)
}

// TestAddChangeOutputInfoSuccess tests that addChangeOutputInfo correctly adds
// derivation information to the change output.
func TestAddChangeOutputInfoSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys and address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	// Arrange: Create an AuthoredTx with a change output at index 0.
	changeOut := &wire.TxOut{
		Value:    500,
		PkScript: p2wkhScript,
	}
	authoredTx := &txauthor.AuthoredTx{
		Tx: &wire.MsgTx{
			TxOut: []*wire.TxOut{changeOut},
		},
		ChangeIndex: 0,
	}

	// Arrange: Create a PSBT packet with a corresponding output.
	packet, err := psbt.NewFromUnsignedTx(authoredTx.Tx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress for the change address.
	expectSignerDerivedAddressInfo(
		t, w, mocks, p2wkhAddr, db.WitnessPubKey, pubKey,
	)

	// Act: Call addChangeOutputInfo.
	err = w.addChangeOutputInfo(t.Context(), packet, authoredTx)

	// Assert: Verify success and that derivation info is added.
	require.NoError(t, err)
	require.Len(t, packet.Outputs[0].Bip32Derivation, 1)
	require.Equal(
		t, pubKey.SerializeCompressed(),
		packet.Outputs[0].Bip32Derivation[0].PubKey,
	)
}

// TestAddChangeOutputInfoErrScriptFail tests that addChangeOutputInfo returns
// an error if the script cannot be resolved (e.g. address lookup fails).
func TestAddChangeOutputInfoErrScriptFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys/address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	// Arrange: Create authoredTx with change output.
	authoredTx := &txauthor.AuthoredTx{
		Tx: &wire.MsgTx{
			TxOut: []*wire.TxOut{{
				Value: 500, PkScript: p2wkhScript,
			}},
		},
		ChangeIndex: 0,
	}
	packet, err := psbt.NewFromUnsignedTx(authoredTx.Tx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress to fail.
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return((*db.AddressInfo)(nil), errDb)

	// Act: Call addChangeOutputInfo.
	err = w.addChangeOutputInfo(t.Context(), packet, authoredTx)

	// Assert: Verify error (from ScriptForOutput).
	require.ErrorIs(t, err, errDb)
}

// TestAddChangeOutputInfoErrNotPubKey tests that addChangeOutputInfo returns
// ErrChangeAddressNotManagedPubKey if the change address is not a pubkey addr.
func TestAddChangeOutputInfoErrNotPubKey(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys/address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	authoredTx := &txauthor.AuthoredTx{
		Tx: &wire.MsgTx{
			TxOut: []*wire.TxOut{{
				Value: 500, PkScript: p2wkhScript,
			}},
		},
		ChangeIndex: 0,
	}
	packet, err := psbt.NewFromUnsignedTx(authoredTx.Tx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress to return an AddressInfo with no
	// PubKey so buildScriptsForAddressInfo returns ErrNotPubKeyAddress.
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return(&db.AddressInfo{
			ScriptPubKey:      p2wkhScript,
			AddrType:          db.WitnessPubKey,
			HasDerivationPath: true,
		}, nil)

	// Act: Call addChangeOutputInfo.
	err = w.addChangeOutputInfo(t.Context(), packet, authoredTx)

	// Assert: Verify error (ErrNotPubKeyAddress from ScriptForOutput
	// check).
	require.ErrorIs(t, err, ErrNotPubKeyAddress)
}

// TestAddChangeOutputInfoErrDerivationUnknown tests that addChangeOutputInfo
// returns an error if the change address has no derivation info.
func TestAddChangeOutputInfoErrDerivationUnknown(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys/address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	authoredTx := &txauthor.AuthoredTx{
		Tx: &wire.MsgTx{
			TxOut: []*wire.TxOut{{
				Value: 500, PkScript: p2wkhScript,
			}},
		},
		ChangeIndex: 0,
	}
	packet, err := psbt.NewFromUnsignedTx(authoredTx.Tx)
	require.NoError(t, err)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock Store.GetAddress to return an imported AddressInfo
	// so addChangeOutputInfo fails (change addr cannot be imported).
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return(&db.AddressInfo{
			ScriptPubKey: p2wkhScript,
			AddrType:     db.WitnessPubKey,
			IsImported:   true,
			PubKey:       pubKey.SerializeCompressed(),
		}, nil)

	// Act: Call addChangeOutputInfo.
	err = w.addChangeOutputInfo(t.Context(), packet, authoredTx)

	// Assert: Verify error.
	require.ErrorContains(t, err, "change addr is an imported addr")
}

// TestPopulatePsbtPacketErrors tests error paths in populatePsbtPacket.
func TestPopulatePsbtPacketErrors(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()

	// Input Address (Valid)
	addrIn, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	scriptIn, err := txscript.PayToAddrScript(addrIn)
	require.NoError(t, err)

	// Output Address (Valid struct, but will mock failure)
	addrOut, err := address.NewAddressWitnessPubKeyHash(
		make([]byte, 20), &chainParams,
	)
	require.NoError(t, err)
	scriptOut, err := txscript.PayToAddrScript(addrOut)
	require.NoError(t, err)

	txHash := chainhash.Hash{1}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	// populatePsbtPacket takes ownership of the authored transaction and
	// rewrites it in place, so every parallel subtest below needs one of
	// its own rather than a share in a fixture.
	newAuthoredTx := func() *txauthor.AuthoredTx {
		return &txauthor.AuthoredTx{
			Tx: &wire.MsgTx{
				TxIn: []*wire.TxIn{{
					PreviousOutPoint: outPoint,
				}},
				TxOut: []*wire.TxOut{{
					Value:    500,
					PkScript: scriptOut,
				}},
			},
			ChangeIndex: 0, // Output 0 is change
		}
	}

	t.Run("DecorateInputs fails", func(t *testing.T) {
		t.Parallel()
		w, mocks := createStartedWalletWithMocks(t)
		packet := testFundingPacket()

		// Mock store UTXO failure (DecorateInputs ->
		// fetchAndValidateUtxo).
		mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
			WalletID: w.id,
			OutPoint: outPoint,
		}).Return(nil, errDb)

		_, _, err := w.populatePsbtPacket(
			t.Context(), packet, newAuthoredTx(), nil,
		)
		require.ErrorIs(t, err, errDb)
	})

	t.Run("addChangeOutputInfo fails", func(t *testing.T) {
		t.Parallel()
		w, mocks := createStartedWalletWithMocks(t)
		packet := testFundingPacket()

		// Mock store UTXO and parent transaction lookups.
		txOut := &wire.TxOut{Value: 1000, PkScript: scriptIn}
		txDetail := testStoreTxDetail(txHash, txOut)
		utxoInfo := testStoreUtxoInfo(outPoint, txOut)
		mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
			WalletID: w.id,
			OutPoint: outPoint,
		}).Return(utxoInfo, nil)
		mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
			WalletID: w.id,
			Txid:     txHash,
		}).Return(txDetail, nil)

		// Mock Address lookup for Input.
		expectSignerDerivedAddressInfo(
			t, w, mocks, addrIn, db.WitnessPubKey, pubKey,
		)

		// Mock Store.GetAddress for Output (Fail)
		scriptOut2, err := txscript.PayToAddrScript(addrOut)
		require.NoError(t, err)
		mocks.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
			WalletID:     w.id,
			ScriptPubKey: scriptOut2,
		}).Return((*db.AddressInfo)(nil), errDb)

		_, _, err = w.populatePsbtPacket(
			t.Context(), packet, newAuthoredTx(), nil,
		)
		require.ErrorIs(t, err, errDb)
	})
}

// TestPopulatePsbtPacketSuccess tests that populatePsbtPacket correctly
// updates the packet with the transaction, decorates inputs, adds change info,
// and sorts the packet.
func TestPopulatePsbtPacketSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Setup keys/address.
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubKey := privKey.PubKey()
	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKey.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	// Arrange: Create AuthoredTx with 1 input and 2 outputs.
	// Output 0: Change (Value 1001)
	// Output 1: Payment (Value 1000)
	txHash := chainhash.Hash{}
	outPoint := wire.OutPoint{Hash: txHash, Index: 0}
	changeOut := &wire.TxOut{
		Value:    1001,
		PkScript: p2wkhScript,
	}
	paymentOut := &wire.TxOut{
		Value:    1000,
		PkScript: []byte{0x00}, // Simple script
	}

	authoredTx := &txauthor.AuthoredTx{
		Tx: &wire.MsgTx{
			TxIn: []*wire.TxIn{{
				PreviousOutPoint: outPoint,
			}},
			TxOut: []*wire.TxOut{changeOut, paymentOut},
		},
		ChangeIndex: 0,
	}

	// Arrange: Create empty packet (will be overwritten).
	// The caller asked for the payment output and left the input to coin
	// selection. Authoring appended its change output and swapped it to
	// the front, which is what ChangeIndex 0 above records.
	packet := testFundingPacket()
	packet.UnsignedTx.AddTxOut(&wire.TxOut{
		Value:    paymentOut.Value,
		PkScript: paymentOut.PkScript,
	})
	packet.Outputs = make([]psbt.POutput, 1)

	w, mocks := createStartedWalletWithMocks(t)

	// Arrange: Mock store lookups for input decoration.
	txOut := &wire.TxOut{Value: 1000, PkScript: p2wkhScript}
	txDetail := testStoreTxDetail(txHash, txOut)
	utxoInfo := testStoreUtxoInfo(outPoint, txOut)
	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	}).Return(utxoInfo, nil)
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	}).Return(txDetail, nil)

	// Arrange: Mock Address lookup (used for both input decoration and
	// change output info).
	accountNumber := uint32(0)
	fingerprint := uint32(1)
	mocks.store.On("GetAddress", mock.Anything, mock.Anything).
		Return(&db.AddressInfo{
			ScriptPubKey:         p2wkhScript,
			AddrType:             db.WitnessPubKey,
			AccountNumber:        &accountNumber,
			KeyScope:             db.KeyScope(waddrmgr.KeyScopeBIP0084),
			MasterKeyFingerprint: &fingerprint,
			HasDerivationPath:    true,
			PubKey:               pubKey.SerializeCompressed(),
		}, nil)

	// Act: Call populatePsbtPacket.
	updatedPacket, changeIdx, err := w.populatePsbtPacket(
		t.Context(), packet, authoredTx, nil,
	)

	// Assert: Verify success.
	require.NoError(t, err)
	require.NotNil(t, updatedPacket)

	// Assert: Verify that the returned changeIdx points to the change
	// output. We know the change output has Value 1001.
	require.GreaterOrEqual(t, changeIdx, int32(0))
	require.Less(t, changeIdx, int32(len(updatedPacket.UnsignedTx.TxOut)))
	require.Equal(
		t, int64(1001), updatedPacket.UnsignedTx.TxOut[changeIdx].Value,
	)

	// Assert: Verify that the decorated output is indeed the change
	// output. The test setup ensures only the change address (p2wkhAddr)
	// returns derivation info in the mock. The payment output (simple
	// script) won't trigger address lookup that leads to derivation info
	// in this specific mock setup.
	require.Len(t, updatedPacket.Outputs[changeIdx].Bip32Derivation, 1)
	require.Equal(
		t, pubKey.SerializeCompressed(),
		updatedPacket.Outputs[changeIdx].Bip32Derivation[0].PubKey,
	)

	// Assert: Input decorated.
	require.Len(t, updatedPacket.Inputs, 1)
	require.NotNil(t, updatedPacket.Inputs[0].WitnessUtxo)
}

// TestParseBip32Path tests that parseBip32Path correctly parses valid BIP32
// paths and returns the appropriate KeyScope and DerivationPath, while also
// flagging invalid paths.
func TestParseBip32Path(t *testing.T) {
	t.Parallel()

	// Arrange: Use mainnet address parameters while including an explicit
	// coin-1 account scope. A stored scope need not use the address network's
	// default coin type; malformed path prefixes must still be rejected.
	chainParams := &chaincfg.MainNetParams
	w := &Wallet{
		cfg: Config{
			ChainParams: chainParams,
		},
		walletDeprecated: &walletDeprecated{
			chainParams: chainParams,
		},
	}

	hardened := func(i uint32) uint32 {
		return i + hdkeychain.HardenedKeyStart
	}

	tests := []struct {
		name        string
		path        []uint32
		wantPath    BIP32Path
		expectedErr error // Use error type for require.ErrorIs
	}{
		{
			name: "valid BIP44",
			path: []uint32{
				hardened(44), hardened(0), hardened(0), 0, 0,
			},
			wantPath: BIP32Path{
				KeyScope: waddrmgr.KeyScopeBIP0044,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 0,
					Account:         0,
					Branch:          0,
					Index:           0,
				},
			},
		},
		{
			name: "valid BIP84",
			path: []uint32{
				hardened(84), hardened(0), hardened(1), 0, 5,
			},
			wantPath: BIP32Path{
				KeyScope: waddrmgr.KeyScopeBIP0084,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 1,
					Account:         1,
					Branch:          0,
					Index:           5,
				},
			},
		},
		{
			name:        "invalid length",
			path:        []uint32{hardened(84)},
			expectedErr: ErrInvalidBip32Path,
		},
		{
			name: "unhardened purpose",
			path: []uint32{
				84, hardened(0), hardened(0), 0, 0,
			},
			expectedErr: ErrInvalidBip32Path,
		},
		{
			name: "unhardened coin type",
			path: []uint32{
				hardened(84), 0, hardened(0), 0, 0,
			},
			expectedErr: ErrInvalidBip32Path,
		},
		{
			name: "unhardened account",
			path: []uint32{
				hardened(84), hardened(0), 0, 0, 0,
			},
			expectedErr: ErrInvalidBip32Path,
		},
		{
			name: "explicit account coin scope",
			path: []uint32{
				hardened(84), hardened(1), hardened(0), 0, 0,
			},
			wantPath: BIP32Path{
				KeyScope: waddrmgr.KeyScope{
					Purpose: 84,
					Coin:    1,
				},
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 0,
					Account:         0,
					Branch:          0,
					Index:           0,
				},
			},
		},
		{
			name: "unknown purpose (now allowed in parseBip32Path)",
			path: []uint32{
				hardened(999), hardened(0), hardened(0), 0, 0,
			},
			wantPath: BIP32Path{
				KeyScope: waddrmgr.KeyScope{
					Purpose: 999, Coin: 0,
				},
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 0,
					Account:         0,
					Branch:          0,
					Index:           0,
				},
			},
			expectedErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Parse the supplied path before any Store account lookup.
			gotPath, err := w.parseBip32Path(tc.path)

			// Assert: Verify that the function returns the expected
			// error (if any) or that the parsed path components
			// (KeyScope, DerivationPath) match the expected
			// structure.
			require.ErrorIs(t, err, tc.expectedErr)
			require.Equal(t, tc.wantPath, gotPath)
		})
	}
}

// TestShouldSkipInput tests that shouldSkipInput correctly identifies inputs
// that should be skipped during signing (e.g., finalized inputs, inputs with
// no derivation info) and those that should be processed.
func TestShouldSkipInput(t *testing.T) {
	t.Parallel()

	// Define shared variables for long literals to satisfy linter.
	taprootDerivation := []*psbt.TaprootBip32Derivation{{
		XOnlyPubKey: []byte{0x01},
	}}

	tests := []struct {
		name     string
		pInput   *psbt.PInput
		expected bool
	}{
		{
			name: "finalized input should be skipped",
			pInput: &psbt.PInput{
				FinalScriptWitness: []byte{1, 2, 3},
			},
			expected: true,
		},
		{
			name: "final script sig should be skipped",
			pInput: &psbt.PInput{
				FinalScriptSig: []byte{},
				Bip32Derivation: []*psbt.Bip32Derivation{{
					PubKey: []byte{0x01},
				}},
			},
			expected: true,
		},
		{
			name: "no derivation info should be skipped",
			pInput: &psbt.PInput{
				FinalScriptWitness:     nil,
				Bip32Derivation:        nil,
				TaprootBip32Derivation: nil,
			},
			expected: true,
		},
		{
			name: "valid BIP32 derivation, not skipped",
			pInput: &psbt.PInput{
				Bip32Derivation: []*psbt.Bip32Derivation{{
					PubKey: []byte{0x01},
				}},
			},
			expected: false,
		},
		{
			name: "valid Taproot derivation, not skipped",
			pInput: &psbt.PInput{
				TaprootBip32Derivation: taprootDerivation,
			},
			expected: false,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Call shouldSkipInput with the configured PSBT
			// input.
			result := shouldSkipInput(tc.pInput, i)

			// Assert: Verify that the returned boolean matches the
			// expectation (true for skippable inputs, false
			// otherwise).
			require.Equal(t, tc.expected, result)
		})
	}
}

// TestShouldSkipSigningError tests that shouldSkipSigningError correctly
// determines whether a signing error is non-critical (and thus the input can
// be skipped) or critical.
func TestShouldSkipSigningError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "already signed error should be skipped",
			err:      errAlreadySigned,
			expected: true,
		},
		{
			name: "missing account should be skipped",
			err: fmt.Errorf(
				"%w: %w", errComputeRawSig,
				ErrAccountNotInStore,
			),
			expected: true,
		},
		{
			name: "watch only account should be skipped",
			err: fmt.Errorf(
				"%w: %w", errComputeRawSig,
				ErrWatchOnlyAccount,
			),
			expected: true,
		},
		{
			name: "store error should not be skipped",
			err: fmt.Errorf(
				"%w: %w", errComputeRawSig, errDb,
			),
			expected: false,
		},
		{
			name: "cancellation should not be skipped",
			err: fmt.Errorf(
				"%w: %w", errComputeRawSig,
				context.Canceled,
			),
			expected: false,
		},
		{
			name:     "generic error should not be skipped",
			err:      errDb,
			expected: false,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Call shouldSkipSigningError with the test error.
			result := shouldSkipSigningError(tc.err, i)

			// Assert: Verify that the function correctly identifies
			// whether the error should cause the input to be
			// skipped (true) or treated as a failure (false).
			require.Equal(t, tc.expected, result)
		})
	}
}

// TestValidateDerivation tests that validateDerivation correctly identifies the
// derivation type (Taproot vs. BIP32) and validates that there are no
// conflicting or multiple derivation paths.
func TestValidateDerivation(t *testing.T) {
	t.Parallel()

	// Define shared variables for long literals.
	taprootDerivation := []*psbt.TaprootBip32Derivation{{}}
	multiTapDerivation := []*psbt.TaprootBip32Derivation{{}, {}}
	multiBip32Derivation := []*psbt.Bip32Derivation{{}, {}}
	singleBip32Derivation := []*psbt.Bip32Derivation{{}}

	// Arrange: Define test cases for derivation validation.
	tests := []struct {
		name      string
		pInput    *psbt.PInput
		isTaproot bool
		err       error
	}{
		{
			name: "single BIP32 derivation",
			pInput: &psbt.PInput{
				Bip32Derivation: []*psbt.Bip32Derivation{{}},
			},
			isTaproot: false,
			err:       nil,
		},
		{
			name: "single Taproot derivation",
			pInput: &psbt.PInput{
				TaprootBip32Derivation: taprootDerivation,
			},
			isTaproot: true,
			err:       nil,
		},
		{
			name: "multiple BIP32 derivations error",
			pInput: &psbt.PInput{
				Bip32Derivation: multiBip32Derivation,
			},
			isTaproot: false,
			err:       ErrUnsupportedMultipleBip32Derivation,
		},
		{
			name: "multiple Taproot derivations error",
			pInput: &psbt.PInput{
				TaprootBip32Derivation: multiTapDerivation,
			},
			isTaproot: false,
			err:       ErrUnsupportedMultipleTaprootDerivation,
		},
		{
			name: "ambiguous derivation",
			pInput: &psbt.PInput{
				Bip32Derivation:        singleBip32Derivation,
				TaprootBip32Derivation: taprootDerivation,
			},
			isTaproot: false,
			err:       ErrAmbiguousDerivation,
		},
		{
			name:      "no derivation info (valid)",
			pInput:    &psbt.PInput{},
			isTaproot: false,
			err:       nil,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Act: Call validateDerivation with the configured
			// input to check for validity and determine if it's a
			// Taproot input.
			isTaproot, err := validateDerivation(tc.pInput, i)

			// Assert: Verify that the returned error matches the
			// expected error (e.g., for ambiguous or multiple
			// derivations) and that the Taproot flag is set
			// correctly for valid inputs.
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.isTaproot, isTaproot)
		})
	}
}

// TestFetchPsbtUtxo tests that fetchPsbtUtxo correctly prioritizes WitnessUtxo
// over NonWitnessUtxo when retrieving the UTXO for a PSBT input, and safely
// handles missing data.
func TestFetchPsbtUtxo(t *testing.T) {
	t.Parallel()

	// Arrange: Create dummy UTXOs for testing.
	witnessUtxo := &wire.TxOut{Value: 1000, PkScript: []byte{0x00}}
	nonWitnessUtxo := &wire.TxOut{Value: 2000, PkScript: []byte{0x01}}

	// Arrange: Create a transaction that has the nonWitnessUtxo at index 0
	tx := wire.NewMsgTx(2)
	tx.AddTxOut(nonWitnessUtxo)

	// Arrange: Define test cases for fetching UTXOs.
	tests := []struct {
		name        string
		packet      *psbt.Packet
		inputIdx    int
		expected    *wire.TxOut
		expectedErr error
	}{
		{
			name: "prioritize WitnessUtxo",
			// Arrange: PSBT input with both WitnessUtxo and
			// NonWitnessUtxo.
			packet: &psbt.Packet{
				UnsignedTx: &wire.MsgTx{
					TxIn: []*wire.TxIn{{}},
				},
				Inputs: []psbt.PInput{{
					WitnessUtxo:    witnessUtxo,
					NonWitnessUtxo: tx,
				}},
			},
			inputIdx: 0,
			// Assert: Expect WitnessUtxo to be returned.
			expected:    witnessUtxo,
			expectedErr: nil,
		},
		{
			name: "fallback to NonWitnessUtxo",
			// Arrange: PSBT input with only NonWitnessUtxo.
			packet: &psbt.Packet{
				UnsignedTx: &wire.MsgTx{
					TxIn: []*wire.TxIn{{
						PreviousOutPoint: wire.OutPoint{
							Index: 0,
						},
					}},
				},
				Inputs: []psbt.PInput{{
					WitnessUtxo:    nil,
					NonWitnessUtxo: tx,
				}},
			},
			inputIdx: 0,
			// Assert: Expect NonWitnessUtxo to be returned.
			expected:    nonWitnessUtxo,
			expectedErr: nil,
		},
		{
			name: "missing all utxo info",
			packet: &psbt.Packet{
				UnsignedTx: &wire.MsgTx{
					TxIn: []*wire.TxIn{{}},
				},
				Inputs: []psbt.PInput{{
					WitnessUtxo:    nil,
					NonWitnessUtxo: nil,
				}},
			},
			inputIdx:    0,
			expected:    nil,
			expectedErr: ErrInputMissingUtxoInfo,
		},
		{
			name: "input index out of bounds",
			packet: &psbt.Packet{
				UnsignedTx: &wire.MsgTx{
					TxIn: []*wire.TxIn{},
				},
				Inputs: []psbt.PInput{},
			},
			inputIdx:    0,
			expected:    nil,
			expectedErr: ErrIndexOutOfBounds,
		},
		{
			name: "prevout index out of bounds",
			packet: &psbt.Packet{
				UnsignedTx: &wire.MsgTx{
					TxIn: []*wire.TxIn{{
						PreviousOutPoint: wire.OutPoint{
							Index: 99,
						},
					}},
				},
				Inputs: []psbt.PInput{{
					NonWitnessUtxo: tx,
				}},
			},
			inputIdx:    0,
			expected:    nil,
			expectedErr: ErrIndexOutOfBounds,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Act: Call fetchPsbtUtxo with the configured packet
			// and input index.
			got, err := fetchPsbtUtxo(tc.packet, tc.inputIdx)

			// Assert: Verify that the function returns the correct
			// UTXO (or nil on error) and the expected error
			// status.
			require.ErrorIs(t, err, tc.expectedErr)
			require.Equal(t, tc.expected, got)
		})
	}
}

// TestCheckTaprootScriptSpendSig tests that an input counts as signed only when
// it holds a script-path signature by one of the signing keys for the same
// leaf.
func TestCheckTaprootScriptSpendSig(t *testing.T) {
	t.Parallel()

	xOnlyPubKey := bytes.Repeat([]byte{0x01}, 32)
	otherKey := bytes.Repeat([]byte{0x03}, 32)
	leafHash := bytes.Repeat([]byte{0x02}, 32)
	otherLeaf := bytes.Repeat([]byte{0x04}, 32)

	tests := []struct {
		name    string
		records []*psbt.TaprootScriptSpendSig
		err     error
	}{{
		name: "no existing signature",
	}, {
		name: "existing signature for a different key",
		records: []*psbt.TaprootScriptSpendSig{{
			XOnlyPubKey: otherKey,
			LeafHash:    leafHash,
		}},
	}, {
		name: "existing signature for a different leaf",
		records: []*psbt.TaprootScriptSpendSig{{
			XOnlyPubKey: xOnlyPubKey,
			LeafHash:    otherLeaf,
		}},
	}, {
		name: "existing signature for the same key and leaf",
		records: []*psbt.TaprootScriptSpendSig{{
			XOnlyPubKey: xOnlyPubKey,
			LeafHash:    leafHash,
		}},
		err: errAlreadySigned,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pInput := &psbt.PInput{
				TaprootScriptSpendSig: tc.records,
			}

			err := checkTaprootScriptSpendSig(
				pInput, xOnlyPubKey, leafHash,
			)

			require.ErrorIs(t, err, tc.err)
		})
	}
}

// TestAddTaprootSigToPInput tests that addTaprootSigToPInput correctly adds a
// generated Taproot signature to the PSBT input, handling both Key Spend and
// Script Spend paths. A signature made with a non-default sighash already ends
// in its sighash byte, so the byte must not be added a second time.
func TestAddTaprootSigToPInput(t *testing.T) {
	t.Parallel()

	// Arrange: Define dummy signatures, public key, and leaf hash.
	sig := bytes.Repeat([]byte{0x01}, schnorr.SignatureSize)
	sigWithHash := append(slices.Clone(sig), byte(txscript.SigHashAll))
	xOnlyPubKey := bytes.Repeat([]byte{0x03}, 32)
	leafHash := bytes.Repeat([]byte{0x04}, 32)

	// Arrange: Define test cases for adding Taproot signatures.
	tests := []struct {
		name           string
		sig            []byte
		sighashType    txscript.SigHashType
		details        TaprootSpendDetails
		key            []byte
		leafHash       []byte
		expectedPInput *psbt.PInput
	}{
		{
			name:        "key path spend default sighash",
			sig:         sig,
			sighashType: txscript.SigHashDefault,
			details: TaprootSpendDetails{
				SpendPath: KeyPathSpend,
			},
			expectedPInput: &psbt.PInput{
				TaprootKeySpendSig: sig,
			},
		},
		{
			name:        "key path spend non-default sighash",
			sig:         sigWithHash,
			sighashType: txscript.SigHashAll,
			details: TaprootSpendDetails{
				SpendPath: KeyPathSpend,
			},
			expectedPInput: &psbt.PInput{
				TaprootKeySpendSig: sigWithHash,
			},
		},
		{
			name:        "script path spend default sighash",
			sig:         sig,
			sighashType: txscript.SigHashDefault,
			details: TaprootSpendDetails{
				SpendPath: ScriptPathSpend,
			},
			key:      xOnlyPubKey,
			leafHash: leafHash,
			expectedPInput: &psbt.PInput{
				TaprootScriptSpendSig: []*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: xOnlyPubKey,
					LeafHash:    leafHash,
					Signature:   sig,
					SigHash:     txscript.SigHashDefault,
				}},
			},
		},
		{
			name:        "script path spend non-default sighash",
			sig:         sigWithHash,
			sighashType: txscript.SigHashAll,
			details: TaprootSpendDetails{
				SpendPath: ScriptPathSpend,
			},
			key:      xOnlyPubKey,
			leafHash: leafHash,
			expectedPInput: &psbt.PInput{
				TaprootScriptSpendSig: []*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: xOnlyPubKey,
					LeafHash:    leafHash,
					Signature:   sig,
					SigHash:     txscript.SigHashAll,
				}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pInput := &psbt.PInput{}

			addTaprootSigToPInput(
				pInput, tc.sig, tc.sighashType, tc.details,
				tc.key, tc.leafHash,
			)

			require.Equal(t, tc.expectedPInput, pInput)
		})
	}
}

// TestAddBip32SigToPInput tests that addBip32SigToPInput correctly adds a
// generated BIP32 signature to the PSBT input's partial signatures, appending
// the sighash type if necessary.
func TestAddBip32SigToPInput(t *testing.T) {
	t.Parallel()

	// Arrange: Define dummy signature and public key.
	sig := []byte{0x01, 0x02}
	pubKey := bytes.Repeat([]byte{0x03}, 33)

	// Helper to create signature with appended sighash
	sigWithHash := append(slices.Clone(sig), byte(txscript.SigHashAll))

	// Arrange: Define test cases for adding BIP32 signatures.
	tests := []struct {
		name           string
		initialPInput  *psbt.PInput
		sighashType    txscript.SigHashType
		witness        bool
		expectedPInput *psbt.PInput
	}{
		{
			name: "legacy p2pkh (no sighash append)",
			// Arrange: Initial empty PSBT input.
			initialPInput: &psbt.PInput{},
			sighashType:   txscript.SigHashAll,
			// Assert: Expect PartialSigs to be appended with raw
			// sig.
			expectedPInput: &psbt.PInput{
				PartialSigs: []*psbt.PartialSig{{
					PubKey:    pubKey,
					Signature: sig,
				}},
			},
		},
		{
			name: "segwit p2wkh (append sighash)",
			// Arrange: Initial empty PSBT input.
			initialPInput: &psbt.PInput{},
			sighashType:   txscript.SigHashAll,
			// Arrange: A segwit v0 spend.
			witness: true,
			// Assert: Expect PartialSigs to be appended with sig +
			// sighash.
			expectedPInput: &psbt.PInput{
				PartialSigs: []*psbt.PartialSig{{
					PubKey:    pubKey,
					Signature: sigWithHash,
				}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Arrange: Create a copy of the initial input to ensure
			// test isolation.
			pInput := *tc.initialPInput

			// Act: Call addBip32SigToPInput to add the signature
			// to the PSBT input.
			addBip32SigToPInput(
				&pInput, sig, tc.sighashType, pubKey,
				tc.witness,
			)

			// Assert: Verify that the resulting PSBT input matches
			// the expected state.
			require.Equal(t, tc.expectedPInput, &pInput)
		})
	}
}

// TestCreateTaprootSpendDetails tests that createTaprootSpendDetails correctly
// constructs the TaprootSpendDetails required for signing, handling both Key
// Path and Script Path spends.
func TestCreateTaprootSpendDetails(t *testing.T) {
	t.Parallel()

	// Helpers
	xOnlyPubKey := bytes.Repeat([]byte{0x01}, 32)
	leafHash := bytes.Repeat([]byte{0x02}, 32)
	leafScript := []byte{0x51} // OP_TRUE
	merkleRoot := bytes.Repeat([]byte{0x03}, 32)

	// Calculate expected hash for success case
	tapLeaf := txscript.NewBaseTapLeaf(leafScript)
	tapHash := tapLeaf.TapHash()
	leafHashCalculated := tapHash[:]

	// Define slice literals.
	tapLeafScriptSuccess := []*psbt.TaprootTapLeafScript{{
		LeafVersion: txscript.BaseLeafVersion,
		Script:      leafScript,
	}}

	tests := []struct {
		name          string
		pInput        *psbt.PInput
		tapDerivation *psbt.TaprootBip32Derivation
		expected      TaprootSpendDetails
		err           error
	}{
		{
			name: "key path spend success",
			pInput: &psbt.PInput{
				TaprootMerkleRoot: merkleRoot,
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  nil, // Empty -> Key Path
			},
			expected: TaprootSpendDetails{
				SpendPath: KeyPathSpend,
				Tweak:     merkleRoot,
			},
			err: nil,
		},
		{
			name: "key path spend invalid merkle root length",
			pInput: &psbt.PInput{
				// Invalid length
				TaprootMerkleRoot: []byte{0x01},
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  nil,
			},
			expected: TaprootSpendDetails{},
			err:      ErrInvalidTaprootMerkleRootLength,
		},
		{
			name: "key path spend already signed",
			pInput: &psbt.PInput{
				// Already signed
				TaprootKeySpendSig: []byte{0x01},
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  nil,
			},
			expected: TaprootSpendDetails{
				SpendPath: KeyPathSpend,
				Tweak:     nil,
			},
			err: errAlreadySigned,
		},
		{
			name: "script path spend success",
			pInput: &psbt.PInput{
				TaprootLeafScript: tapLeafScriptSuccess,
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  [][]byte{leafHashCalculated},
			},
			expected: TaprootSpendDetails{
				SpendPath:     ScriptPathSpend,
				WitnessScript: leafScript,
			},
			err: nil,
		},
		{
			name: "script path spend mismatch hash",
			pInput: &psbt.PInput{
				TaprootLeafScript: tapLeafScriptSuccess,
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  [][]byte{leafHash}, // Mismatch
			},
			expected: TaprootSpendDetails{},
			err:      ErrTaprootLeafHashMismatch,
		},
		{
			name: "script path spend missing script",
			pInput: &psbt.PInput{
				TaprootLeafScript: nil, // Missing
			},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  [][]byte{leafHash},
			},
			expected: TaprootSpendDetails{},
			err:      ErrMissingTaprootLeafScript,
		},
		{
			name:   "script path spend multiple leaves unsupported",
			pInput: &psbt.PInput{},
			tapDerivation: &psbt.TaprootBip32Derivation{
				XOnlyPubKey: xOnlyPubKey,
				LeafHashes:  [][]byte{leafHash, leafHash},
			},
			expected: TaprootSpendDetails{},
			err:      ErrUnsupportedTaprootLeafCount,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Call createTaprootSpendDetails with the
			// configured input and derivation.
			details, err := createTaprootSpendDetails(
				tc.pInput, tc.tapDerivation,
				tc.tapDerivation.XOnlyPubKey,
			)

			// Assert: Verify that the returned spend details match
			// the expected values (SpendPath, Tweak, or
			// WitnessScript) and that any expected errors are
			// returned.
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.expected, details)
		})
	}
}

// TestCreateBip32SpendDetails tests that the spend details sign over the
// resolved script, by the spend's segwit version, and that an input already
// signed by the key is reported.
func TestCreateBip32SpendDetails(t *testing.T) {
	t.Parallel()

	pubKey := bytes.Repeat([]byte{0x02}, 33)
	script := []byte{0x03}

	tests := []struct {
		name      string
		pInput    *psbt.PInput
		scriptCtx ecdsaScriptContext
		expected  SpendDetails
		err       error
	}{
		{
			name:   "segwit v0",
			pInput: &psbt.PInput{},
			scriptCtx: ecdsaScriptContext{
				script: script, witness: true,
			},
			expected: SegwitV0SpendDetails{WitnessScript: script},
		},
		{
			name:      "legacy",
			pInput:    &psbt.PInput{},
			scriptCtx: ecdsaScriptContext{script: script},
			expected:  LegacySpendDetails{RedeemScript: script},
		},
		{
			name: "already signed",
			pInput: &psbt.PInput{
				PartialSigs: []*psbt.PartialSig{{
					PubKey:    pubKey,
					Signature: []byte{0x01},
				}},
			},
			scriptCtx: ecdsaScriptContext{script: script},
			err:       errAlreadySigned,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			details, err := createBip32SpendDetails(
				tc.pInput, tc.scriptCtx, pubKey,
			)

			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.expected, details)
		})
	}
}

// TestSignPsbtFailNilParams tests that SignPsbt returns ErrNilArguments and no
// result when provided with nil parameters.
func TestSignPsbtFailNilParams(t *testing.T) {
	t.Parallel()

	// Arrange: Create a mock wallet.
	w, _ := createUnlockedWalletWithMocks(t)

	// Act: Call SignPsbt with nil params.
	result, err := w.SignPsbt(t.Context(), nil)

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrNilArguments)
	require.Nil(t, result)
}

// TestSignPsbt tests the high-level SignPsbt method, ensuring it correctly
// orchestrates the signing process for a PSBT packet with valid inputs.
func TestSignPsbt(t *testing.T) {
	t.Parallel()

	// The store account-secret lookup keys on InternalAccount, so a path
	// that leaves it unset would silently resolve account 0 and sign with
	// the wrong key. Exercise both account selection and a stored coin-0
	// scope on regtest, whose address network defaults to coin 1.
	tests := []struct {
		name    string
		account uint32
		coin    uint32
	}{
		{
			name:    "default account",
			account: 0,
			coin:    1,
		},
		{
			name:    "non-zero account",
			account: 2,
			coin:    1,
		},
		{
			name:    "stored coin scope differs from network",
			account: 0,
			coin:    0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Setup keys. The mocked store returns one
			// account key for every account.
			_, pubKey := deriveLeafKeys(
				t, testAccountXPrv(t), 0, 0,
			)
			pubKeyBytes := pubKey.SerializeCompressed()

			// Arrange: Define the BIP32 derivation path for the
			// input key, using its stored coin scope on regtest.
			derivationPath := []uint32{
				hdkeychain.HardenedKeyStart + 84,
				hdkeychain.HardenedKeyStart + test.coin,
				hdkeychain.HardenedKeyStart + test.account,
				0, 0,
			}
			derivation := &psbt.Bip32Derivation{
				PubKey:    pubKeyBytes,
				Bip32Path: derivationPath,
			}

			// Arrange: Create a P2WKH UTXO matching that path.
			p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
				address.Hash160(pubKeyBytes), &chainParams,
			)
			require.NoError(t, err)
			p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
			require.NoError(t, err)

			utxo := &wire.TxOut{
				Value:    1000,
				PkScript: p2wkhScript,
			}

			// Arrange: Create the PSBT packet to be signed.
			tx := wire.NewMsgTx(2)
			tx.AddTxIn(&wire.TxIn{})
			tx.AddTxOut(&wire.TxOut{
				Value: 1000, PkScript: []byte{},
			})
			packet, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

			packet.Inputs[0].WitnessUtxo = utxo
			packet.Inputs[0].Bip32Derivation =
				[]*psbt.Bip32Derivation{derivation}
			packet.Inputs[0].SighashType = txscript.SigHashAll

			signParams := &SignPsbtParams{Packet: packet}
			w, mocks := createUnlockedWalletWithMocks(t)

			// Arrange: Serve the resolved account's key through the
			// mock vault.
			_, _ = expectVaultSigner(
				t, mocks,
				waddrmgr.KeyScope{Purpose: 84, Coin: test.coin},
				waddrmgr.DerivationPath{
					InternalAccount: test.account,
					Branch:          0,
					Index:           0,
				},
			)

			// Act: Sign through public admission using the declared
			// stored account scope, including coin 0 on regtest.
			result, err := w.SignPsbt(t.Context(), signParams)

			// Assert: the input is reported signed and the packet
			// carries the generated signature.
			require.NoError(t, err)
			require.Same(t, packet, result.Packet)
			require.Len(t, result.SignedInputs, 1)
			require.Equal(t, uint32(0), result.SignedInputs[0])
			require.Len(t, packet.Inputs[0].PartialSigs, 1)
		})
	}
}

// TestSignPsbtInputsNotReady tests that SignPsbt fails if inputs are not ready
// (missing WitnessUtxo/NonWitnessUtxo), returning no result and leaving the
// caller's packet unchanged.
func TestSignPsbtInputsNotReady(t *testing.T) {
	t.Parallel()

	// Arrange: Packet with input but no UTXO info.
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	signParams := &SignPsbtParams{Packet: packet}
	w, _ := createUnlockedWalletWithMocks(t)

	// JSON keeps the transaction witnesses PSBT serialization drops.
	before, err := json.Marshal(packet)
	require.NoError(t, err)

	// Act: Sign the packet.
	result, err := w.SignPsbt(t.Context(), signParams)

	// Assert: The refusal returns nothing and leaves the packet intact.
	require.ErrorContains(t, err, "psbt inputs not ready")
	require.Nil(t, result)

	after, err := json.Marshal(packet)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// TestSignPsbtSkipsInvalidDerivationPath tests that SignPsbt skips an input
// whose derivation path is non-BIP44 without calling the vault, leaving the
// caller's packet unchanged.
func TestSignPsbtSkipsInvalidDerivationPath(t *testing.T) {
	t.Parallel()

	// Arrange: Packet with valid UTXO and a non-BIP44 derivation path.
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{}})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Inputs[0].WitnessUtxo = &wire.TxOut{
		Value:    1000,
		PkScript: []byte{0x00, 0x14},
	}
	packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{{
		Bip32Path: []uint32{1, 2, 3},
		PubKey:    testValidKey().SerializeCompressed(),
	}}

	signParams := &SignPsbtParams{Packet: packet}
	w, mocks := createUnlockedWalletWithMocks(t)
	before := clonePacket(packet)

	// Act: Sign the packet containing only a non-BIP44 foreign origin.
	result, err := w.SignPsbt(t.Context(), signParams)

	// Assert: The foreign-path input is skipped without vault access and
	// the packet remains unchanged.
	require.NoError(t, err)
	require.Empty(t, result.SignedInputs)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// signKeyRead is an input whose signing reads the wallet's key from the
// vault at a distinct point.
type signKeyRead struct {
	name   string
	packet *psbt.Packet
	tweaks map[int]KeyTweak
}

// signKeyReads returns the two inputs whose signing reads a key from the
// vault: a P2WPKH input, whose key is read when it is signed, and a tweaked
// Taproot input, whose base key is read while it is planned.
func signKeyReads(t *testing.T) []signKeyRead {
	t.Helper()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	tweak, err := NewAddTweak([32]byte{31: 7})
	require.NoError(t, err)

	return []signKeyRead{
		{
			name:   "key lookup",
			packet: testP2WPKHSignPacket(t, 0),
		},
		{
			name: "taproot base key read",
			packet: testTaprootSignPacket(
				t, testBip86Output(
					t, testTweakedKey(t, tweak, walletPub),
				), nil,
			),
			tweaks: map[int]KeyTweak{0: tweak},
		},
	}
}

// TestSignPsbtSkipsMissingAccount tests that SignPsbt skips an input whose
// account the Store lacks as another signer's, whether the vault reports the
// missing account at the key lookup before a P2WPKH signature or at the base
// key read a tweaked Taproot input makes while it is planned.
func TestSignPsbtSkipsMissingAccount(t *testing.T) {
	t.Parallel()

	for _, read := range signKeyReads(t) {
		t.Run(read.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an input of an account the Store lacks. The
			// vault reports it once, and nothing is signed.
			w, mocks := createUnlockedWalletWithMocks(t)
			packet := clonePacket(read.packet)

			mocks.vault.On(
				"PubKey", mock.Anything, mock.Anything,
			).Return(
				nil, fmt.Errorf("get account secret: %w",
					db.ErrAccountNotFound),
			).Once()

			// Act: sign the packet.
			result, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet: packet, InputTweaks: read.tweaks,
			})

			// Assert: the input is skipped without an error.
			require.NoError(t, err)
			require.Empty(t, result.SignedInputs)
		})
	}
}

// TestSignPsbtReturnsKeyReadError tests that SignPsbt returns cancellation and
// operational Store errors the vault reports, rather than skipping the input,
// from both the key lookup before a P2WPKH signature and the base key read a
// tweaked Taproot input makes while it is planned.
func TestSignPsbtReturnsKeyReadError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		storeErr error
	}{
		{name: "canceled context", storeErr: context.Canceled},
		{name: "store failure", storeErr: errDb},
	}

	for _, read := range signKeyReads(t) {
		for _, tc := range tests {
			t.Run(read.name+" "+tc.name, func(t *testing.T) {
				t.Parallel()

				// Arrange: an input of the wallet's account
				// whose vault key read fails with the case's
				// Store error. A failed read must stop before
				// any signature, so only that read is
				// programmed, once.
				w, mocks := createUnlockedWalletWithMocks(t)
				packet := clonePacket(read.packet)

				storeErr := fmt.Errorf("get account secret: %w",
					tc.storeErr)
				mocks.vault.On(
					"PubKey", mock.Anything, mock.Anything,
				).Return(nil, storeErr).Once()

				// Act: Deliver the Store's error through the
				// vault in an admitted public call. A
				// pre-canceled context could reject before
				// reaching the vault.
				params := &SignPsbtParams{
					Packet:      packet,
					InputTweaks: read.tweaks,
				}
				result, err := w.SignPsbt(t.Context(), params)

				// Assert: the error is returned, not skipped.
				require.ErrorIs(t, err, tc.storeErr)
				require.Nil(t, result)
			})
		}
	}
}

// testP2WPKHSignPacket returns a packet with one P2WPKH input per account,
// each paying the test account's key at branch 0, index 0, which
// expectVaultSigner serves for that BIP-84 account.
func testP2WPKHSignPacket(t *testing.T, accounts ...uint32) *psbt.Packet {
	t.Helper()

	_, pubKey := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	pubKeyBytes := pubKey.SerializeCompressed()

	p2wkhAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(pubKeyBytes), &chainParams,
	)
	require.NoError(t, err)
	p2wkhScript, err := txscript.PayToAddrScript(p2wkhAddr)
	require.NoError(t, err)

	tx := wire.NewMsgTx(2)
	for i := range accounts {
		tx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{Index: uint32(i)},
		})
	}

	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: p2wkhScript})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	for i, account := range accounts {
		packet.Inputs[i].WitnessUtxo = &wire.TxOut{
			Value: 1000, PkScript: p2wkhScript,
		}
		packet.Inputs[i].SighashType = txscript.SigHashAll
		packet.Inputs[i].Bip32Derivation = []*psbt.Bip32Derivation{{
			PubKey: pubKeyBytes,
			Bip32Path: []uint32{
				hdkeychain.HardenedKeyStart + 84,
				hdkeychain.HardenedKeyStart + 1,
				hdkeychain.HardenedKeyStart + account,
				0, 0,
			},
		}}
	}

	return packet
}

// TestSignPsbtLeavesCallerPacketOnSignError tests that a signing failure on a
// later input leaves the caller's packet unchanged, even though an earlier
// input was already signed.
func TestSignPsbtLeavesCallerPacketOnSignError(t *testing.T) {
	t.Parallel()

	// Arrange two local inputs whose origins resolve to the same fixture
	// key. Let input 0's signature succeed and input 1's signing fail
	// after both keys have been found.
	packet := testP2WPKHSignPacket(t, 0, 1)
	before := clonePacket(packet)
	priv, pub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	t.Cleanup(priv.Zero)

	w, mocks := createUnlockedWalletWithMocks(t)
	firstKey := signing.DerivedKey{
		KeyScope: waddrmgr.KeyScope{
			Purpose: 84,
			Coin:    1,
		},
	}
	secondKey := firstKey
	secondKey.DerivationPath.InternalAccount = 1
	secondKey.DerivationPath.Account = 1

	mocks.vault.On("PubKey", mock.Anything, firstKey).Return(pub, nil).Once()
	mocks.vault.On("PubKey", mock.Anything, secondKey).Return(pub, nil).Once()

	// Match signing requests by key, then require the signature before
	// the failure so a planning-stage error cannot satisfy this test.
	firstSign := mocks.vault.On("SignDigest", mock.Anything, mock.MatchedBy(
		func(req signing.DigestRequest) bool {
			return req.Key == firstKey
		},
	)).Return(func(req signing.DigestRequest) (Signature, error) {
		return signing.ECDSASignature{
			Signature: ecdsa.Sign(priv, req.Digest[:]),
		}, nil
	}).Once()
	secondSign := mocks.vault.On("SignDigest", mock.Anything, mock.MatchedBy(
		func(req signing.DigestRequest) bool {
			return req.Key == secondKey
		},
	)).Return(nil, errDb).Once()
	mock.InOrder(firstSign, secondSign)

	// Act through SignPsbt, which can apply the first signature to its
	// working packet before encountering the error on the second input.
	result, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert the signing error leaves no result and none of the changes
	// made to the working packet reached the caller's packet.
	require.ErrorIs(t, err, errDb)
	require.Nil(t, result)
	require.Equal(t, before, packet)
}

// TestSignPsbtCarriesUnknownFields tests that signing keeps fields the wallet
// cannot classify.
func TestSignPsbtCarriesUnknownFields(t *testing.T) {
	t.Parallel()

	// Arrange: a signable input carrying an unclassified field.
	packet := testP2WPKHSignPacket(t, 0)
	unknown := &psbt.Unknown{Key: []byte{0xfc}, Value: []byte{0x01}}
	packet.Inputs[0].Unknowns = []*psbt.Unknown{unknown}

	w, mocks := createUnlockedWalletWithMocks(t)
	_, _ = expectVaultSigner(
		t, mocks, waddrmgr.KeyScope{Purpose: 84, Coin: 1},
		waddrmgr.DerivationPath{InternalAccount: 0},
	)

	// Act: sign the packet.
	result, err := w.SignPsbt(
		t.Context(), &SignPsbtParams{Packet: packet},
	)

	// Assert: the input is signed and still carries the field.
	require.NoError(t, err)
	require.Equal(t, []uint32{0}, result.SignedInputs)
	require.Equal(t, []*psbt.Unknown{unknown}, packet.Inputs[0].Unknowns)
}

// TestSignPsbtRejectsNilTxInput tests that a packet whose transaction holds a
// nil input is rejected, rather than dereferenced while it is cloned.
func TestSignPsbtRejectsNilTxInput(t *testing.T) {
	t.Parallel()

	// Arrange: a packet with one nil transaction input.
	packet := &psbt.Packet{
		UnsignedTx: &wire.MsgTx{Version: 2, TxIn: []*wire.TxIn{nil}},
		Inputs:     make([]psbt.PInput, 1),
	}
	w, _ := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the packet is refused as malformed.
	require.ErrorIs(t, err, ErrPacketMalformed)
}

// TestSignPsbtRejectsInvalidRecordBeforeKeyLookup tests that an existing
// signature that does not verify fails the call before any key is looked up,
// including for a signable input ahead of it.
func TestSignPsbtRejectsInvalidRecordBeforeKeyLookup(t *testing.T) {
	t.Parallel()

	// Arrange: input 0 is signable, and input 1 carries a well-formed
	// signature for its own key that was made over nothing in particular.
	packet := testP2WPKHSignPacket(t, 0, 1)
	walletKey, _ := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)

	digest := chainhash.DoubleHashB([]byte("unrelated"))
	sig := ecdsa.Sign(walletKey, digest).Serialize()
	packet.Inputs[1].PartialSigs = []*psbt.PartialSig{{
		PubKey:    walletKey.PubKey().SerializeCompressed(),
		Signature: append(sig, byte(txscript.SigHashAll)),
	}}

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the record is refused, no key was looked up, and the
	// caller's packet is unchanged.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, packet)
}

// TestSignPsbtPlansEveryInputBeforeKeyLookup tests that a packet-local Pass-1
// defect on a later input fails before the wallet looks up a key or signs an
// earlier signable input, leaving the caller's packet unchanged.
func TestSignPsbtPlansEveryInputBeforeKeyLookup(t *testing.T) {
	t.Parallel()

	// Arrange: Input 0 is a signable P2WPKH input, while input 1 carries
	// disagreeing 1+1 BIP32 and Taproot origins rejected in Pass 1.
	packet := testP2WPKHSignPacket(t, 0, 1)
	bip := packet.Inputs[1].Bip32Derivation[0]
	packet.Inputs[1].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{{
			XOnlyPubKey:          bip.PubKey[1:],
			Bip32Path:            bip.Bip32Path,
			MasterKeyFingerprint: bip.MasterKeyFingerprint + 1,
		}}

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: Submit both inputs together so Pass 1 runs across all inputs
	// before Pass 2 can request input 0's key from the vault.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: ErrAmbiguousDerivation is reported with zero vault lookups
	// or signing calls, and the caller's packet is unchanged.
	require.ErrorIs(t, err, ErrAmbiguousDerivation)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	mocks.vault.AssertNotCalled(
		t, "SignDigest", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, packet)
}

// TestSignPsbtKeepsForeignRecord tests that a valid co-signer's signature is
// kept and does not stop the wallet adding its own.
func TestSignPsbtKeepsForeignRecord(t *testing.T) {
	t.Parallel()

	// Arrange: a 2-of-2 P2WSH input over the wallet's key and a foreign
	// key, already carrying the foreign signature.
	walletKey, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	foreignKey := testAuthKeys()[1]
	witnessScript, pkScript := testP2WSHMultisig(
		t, [2]*btcec.PrivateKey{walletKey, foreignKey},
	)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, _ := testAuthPacket(t, utxo, txscript.SigHashAll)
	packet.Inputs[0].WitnessScript = witnessScript
	packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{{
		PubKey: walletPub.SerializeCompressed(),
		Bip32Path: []uint32{
			hdkeychain.HardenedKeyStart + 84,
			hdkeychain.HardenedKeyStart + 1,
			hdkeychain.HardenedKeyStart + 0,
			0, 0,
		},
	}}

	foreignSig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, witnessScript,
		txscript.SigHashAll, foreignKey,
	)
	require.NoError(t, err)

	foreignRecord := &psbt.PartialSig{
		PubKey:    foreignKey.PubKey().SerializeCompressed(),
		Signature: foreignSig,
	}
	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{foreignRecord}
	derivations := clonePacket(packet).Inputs[0].Bip32Derivation

	w, mocks := createUnlockedWalletWithMocks(t)
	_, _ = expectVaultSigner(
		t, mocks, waddrmgr.KeyScope{Purpose: 84, Coin: 1},
		waddrmgr.DerivationPath{InternalAccount: 0},
	)

	// Act: sign the packet.
	result, err := w.SignPsbt(
		t.Context(), &SignPsbtParams{Packet: packet},
	)

	// Assert: the wallet signed next to the foreign record, which is
	// unchanged, and the derivation is byte-for-byte what it was.
	require.NoError(t, err)
	require.Equal(t, []uint32{0}, result.SignedInputs)
	require.Len(t, packet.Inputs[0].PartialSigs, 2)
	require.Equal(t, foreignRecord, packet.Inputs[0].PartialSigs[0])
	require.Equal(
		t, walletPub.SerializeCompressed(),
		packet.Inputs[0].PartialSigs[1].PubKey,
	)
	require.Equal(t, derivations, packet.Inputs[0].Bip32Derivation)
}

// TestSignPsbtRejectsLeafVersionMismatchBeforeKeyLookup tests that a script
// spend record whose leaf version disagrees with its control block fails the
// call before any key is looked up, including for a signable input ahead of
// it, and leaves the caller's packet unchanged.
func TestSignPsbtRejectsLeafVersionMismatchBeforeKeyLookup(t *testing.T) {
	t.Parallel()

	// Arrange: input 0 is signable. Input 1 spends a Taproot output whose
	// leaf script states version 0xc2 under its 0xc0 control block, with
	// a valid signature over that stated leaf.
	packet := testP2WPKHSignPacket(t, 0)

	keys := testAuthKeys()
	utxo, _, leafScript := testTapscriptFixture(t, keys)
	leafScript.LeafVersion = 0xc2

	packet.UnsignedTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 1},
	})
	packet.Inputs = append(packet.Inputs, psbt.PInput{
		WitnessUtxo:       utxo,
		TaprootLeafScript: []*psbt.TaprootTapLeafScript{leafScript},
	})

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	stated := txscript.TapLeaf{
		LeafVersion: leafScript.LeafVersion,
		Script:      leafScript.Script,
	}
	sig, err := txscript.RawTxInTapscriptSignature(
		packet.UnsignedTx,
		txscript.NewTxSigHashes(packet.UnsignedTx, prevOuts), 1,
		utxo.Value, utxo.PkScript, stated, txscript.SigHashDefault,
		keys[0],
	)
	require.NoError(t, err)

	leafHash := stated.TapHash()
	packet.Inputs[1].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{{
		XOnlyPubKey: schnorr.SerializePubKey(keys[0].PubKey()),
		LeafHash:    leafHash[:],
		Signature:   sig,
	}}

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	_, err = w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the record is refused, no key was looked up, and the
	// caller's packet is unchanged.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, packet)
}

// TestPlanTaprootPsbtInputErrors tests various error conditions in
// planTaprootPsbtInput.
func TestPlanTaprootPsbtInputErrors(t *testing.T) {
	t.Parallel()

	w, _ := createUnlockedWalletWithMocks(t)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Arrange: Add a dummy Witness UTXO to satisfy validity checks.
	packet.Inputs[0].WitnessUtxo = &wire.TxOut{}

	// Case 1: Invalid Derivation Path.
	tapDerivation := []*psbt.TaprootBip32Derivation{{
		Bip32Path: []uint32{1}, // Too short
	}}
	packet.Inputs[0].TaprootBip32Derivation = tapDerivation
	_, err = w.planTaprootPsbtInput(t.Context(), packet, 0, nil, KeyTweak{})
	require.ErrorIs(t, err, ErrInvalidBip32Path)

	// Case 2: CreateTaprootSpendDetails error (e.g. invalid merkle root).
	packet.Inputs[0].TaprootBip32Derivation[0].Bip32Path = []uint32{
		hdkeychain.HardenedKeyStart + 86,
		hdkeychain.HardenedKeyStart + 1,
		hdkeychain.HardenedKeyStart + 0,
		0, 0,
	}
	packet.Inputs[0].TaprootMerkleRoot = []byte{0x01} // Invalid length
	_, err = w.planTaprootPsbtInput(t.Context(), packet, 0, nil, KeyTweak{})
	require.ErrorIs(t, err, ErrInvalidTaprootMerkleRootLength)
}

// TestPlanBip32PsbtInputErrors tests various error conditions in
// planBip32PsbtInput.
func TestPlanBip32PsbtInputErrors(t *testing.T) {
	t.Parallel()

	w, _ := createUnlockedWalletWithMocks(t)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Arrange: Add a dummy Witness UTXO to satisfy validity checks.
	packet.Inputs[0].WitnessUtxo = &wire.TxOut{}

	// Case 1: Invalid Derivation Path.
	packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{{
		Bip32Path: []uint32{1}, // Too short
	}}
	_, err = w.planBip32PsbtInput(packet, 0, nil, KeyTweak{})
	require.ErrorIs(t, err, ErrInvalidBip32Path)

	// Case 2: Unparseable derivation key.
	packet.Inputs[0].Bip32Derivation[0].Bip32Path = []uint32{
		hdkeychain.HardenedKeyStart + 84,
		hdkeychain.HardenedKeyStart + 1,
		hdkeychain.HardenedKeyStart + 0,
		0, 0,
	}
	_, err = w.planBip32PsbtInput(packet, 0, nil, KeyTweak{})
	require.ErrorIs(t, err, ErrInvalidSignParam)
}

// testFinalizeTweak returns lnd's single tweak used by the FinalizePsbt tests,
// with the wallet's base key at account 0, branch 0, index 0 under it.
func testFinalizeTweak(t *testing.T) (*btcec.PrivateKey, *btcec.PublicKey) {
	t.Helper()

	tweak, err := NewAddTweak([32]byte{31: 7})
	require.NoError(t, err)

	basePriv, _ := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	tweaked, _ := btcec.PrivKeyFromBytes(basePriv.Serialize())
	require.NoError(t, tweak.Apply(tweaked))

	return tweaked, tweaked.PubKey()
}

// testPrependOwnedInput puts an owned P2WPKH input, which FinalizePsbt signs,
// before the packet's only input.
func testPrependOwnedInput(t *testing.T, packet *psbt.Packet) {
	t.Helper()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	owned := testEcdsaSignPacket(
		t, testP2WPKHScript(t, walletPub), nil, nil, 84,
	)

	txIn := owned.UnsignedTx.TxIn[0]
	txIn.PreviousOutPoint.Index = 4

	packet.UnsignedTx.TxIn = append(
		[]*wire.TxIn{txIn}, packet.UnsignedTx.TxIn...,
	)
	packet.Inputs = append([]psbt.PInput{owned.Inputs[0]}, packet.Inputs...)
}

// testAddP2WPKHSig adds key's SIGHASH_ALL signature to a P2WPKH input, signed
// over the given amount.
func testAddP2WPKHSig(t *testing.T, packet *psbt.Packet, idx int,
	key *btcec.PrivateKey, amount int64) {

	t.Helper()

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	tx := packet.UnsignedTx
	sig, err := txscript.RawTxInWitnessSignature(
		tx, txscript.NewTxSigHashes(tx, prevOuts), idx, amount,
		packet.Inputs[idx].WitnessUtxo.PkScript, txscript.SigHashAll,
		key,
	)
	require.NoError(t, err)

	packet.Inputs[idx].PartialSigs = append(
		packet.Inputs[idx].PartialSigs, &psbt.PartialSig{
			PubKey:    key.PubKey().SerializeCompressed(),
			Signature: sig,
		},
	)
}

// testAddTaprootKeySig adds key's default sighash key-path signature to a
// Taproot input paying key with no script tree.
func testAddTaprootKeySig(t *testing.T, packet *psbt.Packet, idx int,
	key *btcec.PrivateKey) {

	t.Helper()

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	tx := packet.UnsignedTx
	utxo := packet.Inputs[idx].WitnessUtxo
	sig, err := txscript.RawTxInTaprootSignature(
		tx, txscript.NewTxSigHashes(tx, prevOuts), idx, utxo.Value,
		utxo.PkScript, nil, txscript.SigHashDefault, key,
	)
	require.NoError(t, err)

	packet.Inputs[idx].TaprootKeySpendSig = sig
}

// expectFinalizeSignerKey expects FinalizePsbt to check the public key and
// then sign with the private key at account 0, branch 0, index 0 of the
// purpose's scope.
func expectFinalizeSignerKey(t *testing.T, mocks *mockWalletDeps,
	walletID uint32, purpose uint32) {

	t.Helper()

	scope := waddrmgr.KeyScope{Purpose: purpose, Coin: 1}
	expectStorePubKey(t, mocks, walletID, scope, waddrmgr.DerivationPath{})
	_, _ = expectVaultSigner(
		t, mocks, scope, waddrmgr.DerivationPath{},
	)
}

// testUtxoForm is how a finalize test's input describes the output it spends.
type testUtxoForm uint8

const (
	// testWitnessUtxo carries only the witness UTXO.
	testWitnessUtxo testUtxoForm = iota

	// testParentUtxo carries only the parent transaction, as BIP 174
	// allows for segwit inputs.
	testParentUtxo

	// testBothUtxos carries both, as DecorateInputs leaves every
	// non-Taproot input.
	testBothUtxos
)

// testSetUtxoForm gives input 0 the UTXO form, with a parent transaction
// paying its witness UTXO.
func testSetUtxoForm(packet *psbt.Packet, form testUtxoForm) {
	if form == testWitnessUtxo {
		return
	}

	pInput := &packet.Inputs[0]
	txIn := packet.UnsignedTx.TxIn[0]

	parent := wire.NewMsgTx(2)
	parent.AddTxIn(&wire.TxIn{})

	for range txIn.PreviousOutPoint.Index + 1 {
		parent.AddTxOut(wire.NewTxOut(
			pInput.WitnessUtxo.Value, pInput.WitnessUtxo.PkScript,
		))
	}

	txIn.PreviousOutPoint.Hash = parent.TxHash()
	pInput.NonWitnessUtxo = parent

	if form == testParentUtxo {
		pInput.WitnessUtxo = nil
	}
}

// TestAutoSignable tests how FinalizePsbt treats SignPsbt's plan for an
// input. Only an unsigned input paying the key directly is signed; a signed
// input is never signed again, and only an output paying another key, which
// that key's signature would satisfy, is reported as needing a signature.
func TestAutoSignable(t *testing.T) {
	t.Parallel()

	signed := psbt.PInput{FinalScriptSig: []byte{txscript.OP_TRUE}}
	direct := &psbtSignPlan{keyCommitted: true}
	notPaid := fmt.Errorf("%w: %w", ErrSigningKeyMismatch, errKeyNotPaid)

	tests := []struct {
		name     string
		pInput   psbt.PInput
		plan     *psbtSignPlan
		sign     bool
		planErr  error
		wantSign bool
		wantErr  error

		// needsSig is whether the error reports a missing signature.
		needsSig bool
	}{{
		name: "not planned",
	}, {
		name:     "direct key",
		plan:     direct,
		sign:     true,
		wantSign: true,
	}, {
		name:   "finalized direct key",
		pInput: signed,
		plan:   direct,
		sign:   true,
	}, {
		name:     "unsigned script spend",
		plan:     &psbtSignPlan{},
		sign:     true,
		wantErr:  ErrInputNeedsSignature,
		needsSig: true,
	}, {
		name:   "signed script spend",
		pInput: signed,
		plan:   &psbtSignPlan{},
		sign:   true,
	}, {
		name:     "unsigned output paying another key",
		planErr:  notPaid,
		wantErr:  errKeyNotPaid,
		needsSig: true,
	}, {
		name:    "signed output paying another key",
		pInput:  signed,
		planErr: notPaid,
	}, {
		name:    "unsigned forged script",
		planErr: ErrSigningKeyMismatch,
		wantErr: ErrSigningKeyMismatch,
	}, {
		name:    "unsigned unsupported record",
		planErr: ErrUnsupportedMultipleBip32Derivation,
		wantErr: ErrUnsupportedMultipleBip32Derivation,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: decide whether to sign the input.
			sign, err := autoSignable(
				&tc.pInput, tc.plan, tc.sign, tc.planErr,
			)

			// Assert: the decision, and only the expected errors.
			require.Equal(t, tc.wantSign, sign)

			if tc.wantErr == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(
				t, tc.needsSig,
				errors.Is(err, ErrInputNeedsSignature),
			)
		})
	}
}

// TestSetFinalizerUtxos tests that FinalizePsbt gives each unfinalized input
// carrying its parent the witness UTXO the psbt finalizer needs to build the
// right spend: the output for a segwit spend, including P2SH whose redeem
// script is a witness program, and none otherwise. Finalized
// inputs and inputs without a parent are left as they are.
func TestSetFinalizerUtxos(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	p2wpkh := testP2WPKHScript(t, walletPub)
	p2sh := testP2SHScript(t, p2wpkh)
	p2pkh := testScript(
		t, txscript.OP_DUP, txscript.OP_HASH160,
		address.Hash160(walletPub.SerializeCompressed()),
		txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG,
	)
	legacyP2sh := testP2SHScript(t, p2pkh)

	tests := []struct {
		name         string
		pkScript     []byte
		redeemScript []byte
		utxos        testUtxoForm
		finalized    bool

		// cleared is whether the witness UTXO is removed; otherwise
		// it is the spent output.
		cleared bool
	}{{
		name:     "segwit parent only",
		pkScript: p2wpkh,
		utxos:    testParentUtxo,
	}, {
		name:         "nested segwit parent only",
		pkScript:     p2sh,
		redeemScript: p2wpkh,
		utxos:        testParentUtxo,
	}, {
		name:         "legacy p2sh decorated",
		pkScript:     legacyP2sh,
		redeemScript: p2pkh,
		utxos:        testBothUtxos,
		cleared:      true,
	}, {
		name:     "legacy decorated",
		pkScript: p2pkh,
		utxos:    testBothUtxos,
		cleared:  true,
	}, {
		name:      "finalized legacy decorated",
		pkScript:  p2pkh,
		utxos:     testBothUtxos,
		finalized: true,
	}, {
		name:     "legacy without a parent",
		pkScript: p2pkh,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an input in the UTXO form.
			packet, _, _ := testAuthPacket(
				t, &wire.TxOut{Value: 1000, PkScript: tc.pkScript},
				txscript.SigHashAll,
			)
			packet.Inputs[0].RedeemScript = tc.redeemScript
			testSetUtxoForm(packet, tc.utxos)

			if tc.finalized {
				packet.Inputs[0].FinalScriptSig = []byte{
					txscript.OP_TRUE,
				}
			}

			witnessUtxo := packet.Inputs[0].WitnessUtxo
			if witnessUtxo == nil {
				witnessUtxo = &wire.TxOut{
					Value: 1000, PkScript: tc.pkScript,
				}
			}

			// Act: set the UTXOs the finalizer reads.
			setFinalizerUtxos(packet)

			// Assert: the witness UTXO is the spent output unless
			// cleared.
			if tc.cleared {
				require.Nil(t, packet.Inputs[0].WitnessUtxo)

				return
			}

			require.Equal(t, witnessUtxo, packet.Inputs[0].WitnessUtxo)
		})
	}
}

// TestFinalizePsbtAutoSignsUntweakedKeys tests that FinalizePsbt signs and
// finalizes an owned input whose output pays the derivation key directly. A
// segwit input carrying only its parent transaction must still get a witness,
// and a legacy input carrying a witness UTXO, as decorated, a script sig.
func TestFinalizePsbtAutoSignsUntweakedKeys(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	p2wpkh := testP2WPKHScript(t, walletPub)
	p2pkh := testScript(
		t, txscript.OP_DUP, txscript.OP_HASH160,
		address.Hash160(walletPub.SerializeCompressed()),
		txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG,
	)

	tests := []struct {
		name         string
		purpose      uint32
		pkScript     []byte
		redeemScript []byte
		taproot      bool

		// legacy is finalized with a script sig and no witness.
		legacy bool

		utxos testUtxoForm
	}{{
		name:     "p2wpkh",
		purpose:  84,
		pkScript: p2wpkh,
	}, {
		name:         "np2wpkh",
		purpose:      49,
		pkScript:     testP2SHScript(t, p2wpkh),
		redeemScript: p2wpkh,
	}, {
		name:     "taproot key path",
		purpose:  86,
		pkScript: testBip86Output(t, walletPub).PkScript,
		taproot:  true,
	}, {
		name:     "p2wpkh parent only",
		purpose:  84,
		pkScript: p2wpkh,
		utxos:    testParentUtxo,
	}, {
		name:         "np2wpkh parent only",
		purpose:      49,
		pkScript:     testP2SHScript(t, p2wpkh),
		redeemScript: p2wpkh,
		utxos:        testParentUtxo,
	}, {
		name:     "taproot key path parent only",
		purpose:  86,
		pkScript: testBip86Output(t, walletPub).PkScript,
		taproot:  true,
		utxos:    testParentUtxo,
	}, {
		name:     "p2pkh parent only",
		purpose:  44,
		pkScript: p2pkh,
		legacy:   true,
		utxos:    testParentUtxo,
	}, {
		name:     "p2pkh decorated",
		purpose:  44,
		pkScript: p2pkh,
		legacy:   true,
		utxos:    testBothUtxos,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an owned input with the wallet's derivation.
			packet := testEcdsaSignPacket(
				t, tc.pkScript, tc.redeemScript, nil, tc.purpose,
			)
			if tc.taproot {
				packet = testTaprootSignPacket(
					t, &wire.TxOut{
						Value: 1000, PkScript: tc.pkScript,
					}, nil,
				)
			}

			testSetUtxoForm(packet, tc.utxos)

			w, mocks := createUnlockedWalletWithMocks(t)
			expectFinalizeSignerKey(t, mocks, w.id, tc.purpose)

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the input is finalized.
			require.NoError(t, err)
			require.Equal(
				t, tc.legacy,
				len(packet.Inputs[0].FinalScriptWitness) == 0,
			)

			_, err = psbt.Extract(packet)
			require.NoError(t, err)
		})
	}
}

// TestFinalizePsbtEcdsaUnsetSighash tests that FinalizePsbt signs an owned
// ECDSA input that sets no sighash type with SIGHASH_ALL. The PSBT finalizer
// rejects a zero-byte signature on such an input, and the script engine checks
// the final input under standard policy.
func TestFinalizePsbtEcdsaUnsetSighash(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)

	// The finalizer checks the sighash byte separately for witness and
	// non-witness inputs, so one form of each is finalized.
	tests := []struct {
		name     string
		purpose  uint32
		pkScript []byte
	}{{
		name:     "p2wpkh",
		purpose:  84,
		pkScript: testP2WPKHScript(t, walletPub),
	}, {
		name:    "p2pkh",
		purpose: 44,
		pkScript: testScript(
			t, txscript.OP_DUP, txscript.OP_HASH160,
			address.Hash160(walletPub.SerializeCompressed()),
			txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG,
		),
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an owned input with no sighash type.
			packet := testEcdsaSignPacket(
				t, tc.pkScript, nil, nil, tc.purpose,
			)
			packet.Inputs[0].SighashType = txscript.SigHashDefault
			testSetUtxoForm(packet, testBothUtxos)

			// The finalizer drops the UTXO fields of a legacy
			// input, so the spend is checked against a copy.
			unsigned := clonePacket(packet)

			w, mocks := createUnlockedWalletWithMocks(t)
			expectFinalizeSignerKey(t, mocks, w.id, tc.purpose)

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)
			require.NoError(t, err)

			// Assert: the extracted input spends under standard
			// policy.
			tx, err := psbt.Extract(packet)
			require.NoError(t, err)

			requireInputSpends(
				t, unsigned, 0, tx.TxIn[0].SignatureScript,
				tx.TxIn[0].Witness,
			)
		})
	}
}

// TestFinalizePsbtRequiresSignatureBeforeKeyLookup tests that an input the
// wallet holds a derivation for but does not auto-sign, because it needs a
// tweak or spends a script, fails FinalizePsbt when unsigned. The call fails
// before any key is looked up, even for an owned input ahead of it, and leaves
// the caller's packet unchanged.
func TestFinalizePsbtRequiresSignatureBeforeKeyLookup(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	_, tweakedPub := testFinalizeTweak(t)

	checkSig := testScript(
		t, walletPub.SerializeCompressed(), txscript.OP_CHECKSIG,
	)
	leafOutput, _, leafScript := testOneLeafOutput(
		t, testAuthKeys(), txscript.BaseLeafVersion, testScript(
			t, schnorr.SerializePubKey(walletPub),
			txscript.OP_CHECKSIG,
		),
	)

	tests := []struct {
		name          string
		pkScript      []byte
		witnessScript []byte
		leafScript    *psbt.TaprootTapLeafScript
		taproot       bool
	}{{
		name:     "tweaked p2wpkh",
		pkScript: testP2WPKHScript(t, tweakedPub),
	}, {
		name:     "tweaked taproot key path",
		pkScript: testBip86Output(t, tweakedPub).PkScript,
		taproot:  true,
	}, {
		name:          "p2wsh",
		pkScript:      testP2WSHScript(t, checkSig),
		witnessScript: checkSig,
	}, {
		name:       "tapscript leaf",
		pkScript:   leafOutput.PkScript,
		leafScript: leafScript,
		taproot:    true,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an owned input ahead of an unsigned input
			// the wallet holds a derivation for.
			packet := testEcdsaSignPacket(
				t, tc.pkScript, nil, tc.witnessScript, 84,
			)
			if tc.taproot {
				packet = testTaprootSignPacket(
					t, &wire.TxOut{
						Value: 1000, PkScript: tc.pkScript,
					}, tc.leafScript,
				)
			}

			testPrependOwnedInput(t, packet)

			before := clonePacket(packet)
			w, mocks := createUnlockedWalletWithMocks(t)

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the input is refused, no key was looked up,
			// and the caller's packet is unchanged.
			require.ErrorIs(t, err, ErrInputNeedsSignature)
			mocks.vault.AssertNotCalled(
				t, "PubKey", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestFinalizePsbtRefusesRecordNamingAnotherKey tests that FinalizePsbt
// refuses an unsigned input whose output pays the key its record names when
// that key, such as a tweaked one, is not the wallet's key at the record's
// path. The public keys show the mismatch before the vault is asked for any
// key, and the caller's packet is unchanged.
func TestFinalizePsbtRefusesRecordNamingAnotherKey(t *testing.T) {
	t.Parallel()

	_, tweakedPub := testFinalizeTweak(t)

	tests := []struct {
		name     string
		pkScript []byte
		taproot  bool

		// purpose is the key scope of the record's path.
		purpose uint32
	}{{
		name:     "p2wpkh",
		pkScript: testP2WPKHScript(t, tweakedPub),
		purpose:  84,
	}, {
		name:     "taproot key path",
		pkScript: testBip86Output(t, tweakedPub).PkScript,
		taproot:  true,
		purpose:  86,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an owned input ahead of an unsigned input
			// whose record names the tweaked key at the wallet's
			// path.
			packet := testEcdsaSignPacket(
				t, tc.pkScript, nil, nil, tc.purpose,
			)
			if tc.taproot {
				packet = testTaprootSignPacket(
					t, &wire.TxOut{
						Value: 1000, PkScript: tc.pkScript,
					}, nil,
				)
				packet.Inputs[0].TaprootBip32Derivation[0].
					XOnlyPubKey = schnorr.SerializePubKey(
					tweakedPub,
				)
			} else {
				packet.Inputs[0].Bip32Derivation[0].PubKey =
					tweakedPub.SerializeCompressed()
			}

			testPrependOwnedInput(t, packet)

			before := clonePacket(packet)

			w, mocks := createUnlockedWalletWithMocks(t)
			for _, purpose := range []uint32{84, tc.purpose} {
				expectStorePubKey(
					t, mocks, w.id, waddrmgr.KeyScope{
						Purpose: purpose, Coin: 1,
					}, waddrmgr.DerivationPath{},
				)
			}

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the input is refused as needing a signature
			// by another key, no key was looked up, and the
			// caller's packet is unchanged.
			require.ErrorIs(t, err, ErrInputNeedsSignature)
			require.ErrorIs(t, err, ErrSigningKeyMismatch)
			mocks.vault.AssertNotCalled(
				t, "PubKey", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestFinalizePsbtChecksRecordKeyAccount tests the public-key check before an
// auto-signed input is signed. An account the wallet lacks makes the input
// another signer's, as in SignPsbt, and any other Store failure is returned.
// Neither asks the vault for a key or changes the caller's packet.
func TestFinalizePsbtChecksRecordKeyAccount(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)

	tests := []struct {
		name     string
		storeErr error
		wantErr  error
	}{{
		name:     "account the wallet lacks",
		storeErr: db.ErrAccountNotFound,
		wantErr:  psbt.ErrNotFinalizable,
	}, {
		name:     "store failure",
		storeErr: errDb,
		wantErr:  errDb,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an owned input whose account read fails.
			packet := testEcdsaSignPacket(
				t, testP2WPKHScript(t, walletPub), nil, nil, 84,
			)
			before := clonePacket(packet)

			w, mocks := createUnlockedWalletWithMocks(t)
			mocks.store.On(
				"GetAccount", mock.Anything, mock.Anything,
			).Return((*db.AccountInfo)(nil), tc.storeErr).Once()

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the expected error, no vault key lookup,
			// and an unchanged packet.
			require.ErrorIs(t, err, tc.wantErr)
			mocks.vault.AssertNotCalled(
				t, "PubKey", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestFinalizePsbtFinalizesSignedInputs tests that FinalizePsbt finalizes an
// input that already carries a valid signature, including one by a tweaked
// key the wallet would not sign with, without looking up a key.
func TestFinalizePsbtFinalizesSignedInputs(t *testing.T) {
	t.Parallel()

	tweakedPriv, _ := testFinalizeTweak(t)

	tests := []struct {
		name string

		// signer signs the input, whose output pays its key.
		signer *btcec.PrivateKey

		// walletRecord adds the wallet's base derivation record.
		walletRecord bool

		taproot bool
	}{{
		name:         "tweaked p2wpkh",
		signer:       tweakedPriv,
		walletRecord: true,
	}, {
		name:         "tweaked taproot key path",
		signer:       tweakedPriv,
		walletRecord: true,
		taproot:      true,
	}, {
		name:   "foreign p2wpkh",
		signer: testAuthKeys()[0],
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an input signed by the key its output pays.
			pub := tc.signer.PubKey()

			var packet *psbt.Packet
			switch {
			case tc.taproot && tc.walletRecord:
				packet = testTaprootSignPacket(
					t, testBip86Output(t, pub), nil,
				)

			case tc.walletRecord:
				packet = testEcdsaSignPacket(
					t, testP2WPKHScript(t, pub), nil, nil,
					84,
				)

			default:
				packet, _, _ = testAuthPacket(
					t, &wire.TxOut{
						Value:    1000,
						PkScript: testP2WPKHScript(t, pub),
					}, txscript.SigHashAll,
				)
			}

			if tc.taproot {
				testAddTaprootKeySig(t, packet, 0, tc.signer)
			} else {
				testAddP2WPKHSig(t, packet, 0, tc.signer, 1000)
			}

			w, mocks := createUnlockedWalletWithMocks(t)

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the input is finalized and no key was
			// looked up.
			require.NoError(t, err)
			require.NotEmpty(t, packet.Inputs[0].FinalScriptWitness)
			mocks.vault.AssertNotCalled(
				t, "PubKey", mock.Anything, mock.Anything,
			)
		})
	}
}

// TestFinalizePsbtSetsFinalizerUtxos tests that FinalizePsbt finalizes signed
// inputs in the UTXO forms BIP 174 and DecorateInputs produce: a segwit input
// carrying only its parent gets a witness, and a legacy input carrying both
// its parent and a witness UTXO gets a script sig.
func TestFinalizePsbtSetsFinalizerUtxos(t *testing.T) {
	t.Parallel()

	signer := testAuthKeys()[0]
	pub := signer.PubKey()
	p2pkh := testScript(
		t, txscript.OP_DUP, txscript.OP_HASH160,
		address.Hash160(pub.SerializeCompressed()),
		txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG,
	)

	tests := []struct {
		name     string
		pkScript []byte
		utxos    testUtxoForm
		legacy   bool
	}{{
		name:     "p2wpkh parent only",
		pkScript: testP2WPKHScript(t, pub),
		utxos:    testParentUtxo,
	}, {
		name:     "p2pkh with both utxos",
		pkScript: p2pkh,
		utxos:    testBothUtxos,
		legacy:   true,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an input signed by the key its output pays.
			packet, _, _ := testAuthPacket(
				t, &wire.TxOut{Value: 1000, PkScript: tc.pkScript},
				txscript.SigHashAll,
			)
			testSetUtxoForm(packet, tc.utxos)

			prevOuts, err := PsbtPrevOutputFetcher(packet)
			require.NoError(t, err)

			tx := packet.UnsignedTx

			var sig []byte
			if tc.legacy {
				sig, err = txscript.RawTxInSignature(
					tx, 0, tc.pkScript, txscript.SigHashAll,
					signer,
				)
			} else {
				sig, err = txscript.RawTxInWitnessSignature(
					tx, txscript.NewTxSigHashes(
						tx, prevOuts,
					), 0, 1000, tc.pkScript,
					txscript.SigHashAll, signer,
				)
			}

			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    pub.SerializeCompressed(),
				Signature: sig,
			}}

			w, _ := createUnlockedWalletWithMocks(t)

			// Act: finalize the packet.
			err = w.FinalizePsbt(t.Context(), packet)

			// Assert: the input is finalized in its spend's form.
			require.NoError(t, err)
			require.Equal(
				t, tc.legacy,
				len(packet.Inputs[0].FinalScriptWitness) == 0,
			)
		})
	}
}

// TestFinalizePsbtLeavesCallerPacketOnError tests that FinalizePsbt refuses a
// packet with an invalid record, an unfinalizable input, a final witness that
// does not decode within its bytes, or a final script that does not execute,
// and leaves the caller's packet unchanged.
func TestFinalizePsbtLeavesCallerPacketOnError(t *testing.T) {
	t.Parallel()

	foreign := testAuthKeys()[0]

	var badWitness bytes.Buffer

	err := psbt.WriteTxWitness(&badWitness, wire.TxWitness{{1}})
	require.NoError(t, err)

	tests := []struct {
		name string

		// sigAmount, if set, adds the foreign key's signature over
		// that amount. The input spends 1000.
		sigAmount int64

		// finalWitness, if set, is the foreign input's final witness.
		finalWitness []byte

		// sigHash is the foreign input's sighash type.
		sigHash txscript.SigHashType

		// parentValue, if set, adds a parent paying that amount.
		parentValue int64

		wantErr error
	}{{
		name:      "signature over the wrong amount",
		sigAmount: 999,
		sigHash:   txscript.SigHashAll,
		wantErr:   ErrInvalidSignatureRecord,
	}, {
		name:         "final witness that does not execute",
		finalWitness: badWitness.Bytes(),
		sigHash:      txscript.SigHashAll,
		wantErr:      ErrInvalidFinalScript,
	}, {
		name:         "final witness with an oversized item count",
		finalWitness: bytes.Repeat([]byte{0xff}, 9),
		sigHash:      txscript.SigHashAll,
		wantErr:      ErrInvalidFinalScript,
	}, {
		name: "final witness with an oversized item",
		finalWitness: []byte{
			0x01, 0xfe, 0xff, 0xff, 0xff, 0x7f,
		},
		sigHash: txscript.SigHashAll,
		wantErr: ErrInvalidFinalScript,
	}, {
		name:      "unknown segwit sighash",
		sigAmount: 1000,
		sigHash:   0x55,
		wantErr:   ErrUnsafeSighash,
	}, {
		name:        "witness utxo disagrees with parent",
		sigAmount:   1000,
		sigHash:     txscript.SigHashAll,
		parentValue: 2000,
		wantErr:     ErrConflictingUtxo,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a foreign P2WPKH input as the case
			// describes it.
			utxo := &wire.TxOut{
				Value:    1000,
				PkScript: testP2WPKHScript(t, foreign.PubKey()),
			}
			packet, _, _ := testAuthPacket(t, utxo, tc.sigHash)

			if tc.parentValue != 0 {
				parent := wire.NewMsgTx(2)
				parent.AddTxIn(&wire.TxIn{})
				parent.AddTxOut(&wire.TxOut{
					Value:    tc.parentValue,
					PkScript: utxo.PkScript,
				})
				packet.UnsignedTx.TxIn[0].PreviousOutPoint =
					wire.OutPoint{Hash: parent.TxHash()}
				packet.Inputs[0].NonWitnessUtxo = parent
			}

			packet.Inputs[0].FinalScriptWitness = tc.finalWitness

			if tc.sigAmount != 0 {
				testAddP2WPKHSig(t, packet, 0, foreign, tc.sigAmount)
			}

			before := clonePacket(packet)
			w, _ := createUnlockedWalletWithMocks(t)

			// Act: finalize the packet.
			err := w.FinalizePsbt(t.Context(), packet)

			// Assert: the call fails and the caller's packet is
			// unchanged.
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestFinalizePsbtOwnedInputLeavesCallerPacketOnError tests that FinalizePsbt
// fails after signing an owned input, when a foreign input beside it is
// unsigned, and leaves the caller's packet unchanged.
func TestFinalizePsbtOwnedInputLeavesCallerPacketOnError(t *testing.T) {
	t.Parallel()

	// Arrange: an owned input ahead of an unsigned foreign P2WPKH input.
	foreign := testAuthKeys()[0]
	utxo := &wire.TxOut{
		Value:    1000,
		PkScript: testP2WPKHScript(t, foreign.PubKey()),
	}
	packet, _, _ := testAuthPacket(t, utxo, txscript.SigHashAll)
	testPrependOwnedInput(t, packet)

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)
	expectFinalizeSignerKey(t, mocks, w.id, 84)

	// Act: finalize the packet.
	err := w.FinalizePsbt(t.Context(), packet)

	// Assert: the call fails and the caller's packet is unchanged.
	require.ErrorIs(t, err, psbt.ErrNotFinalizable)
	require.Equal(t, before, clonePacket(packet))
}

// TestValidatePsbtMerge tests the validatePsbtMerge helper function.
func TestValidatePsbtMerge(t *testing.T) {
	t.Parallel()

	// Helper to create a dummy packet with specific tx hash and IO counts.
	createPacket := func(txHash byte, inCount, outCount int) *psbt.Packet {
		tx := wire.NewMsgTx(2)
		// Add dummy inputs/outputs to affect count and hash.
		for i := range inCount {
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{
					Hash:  chainhash.Hash{txHash},
					Index: uint32(i),
				},
			})
		}

		for i := range outCount {
			tx.AddTxOut(&wire.TxOut{Value: int64(i)})
		}

		p, _ := psbt.NewFromUnsignedTx(tx)

		return p
	}

	base := createPacket(1, 1, 1)

	tests := []struct {
		name    string
		psbts   []*psbt.Packet
		wantErr error
	}{
		{
			name:    "success single",
			psbts:   []*psbt.Packet{base},
			wantErr: nil,
		},
		{
			name:    "success multiple identical",
			psbts:   []*psbt.Packet{base, base},
			wantErr: nil,
		},
		{
			name:    "empty list",
			psbts:   []*psbt.Packet{},
			wantErr: ErrNoPsbtsToCombine,
		},
		{
			name:    "mismatched txid",
			psbts:   []*psbt.Packet{base, createPacket(2, 1, 1)},
			wantErr: ErrDifferentTransactions,
		},
		{
			name: "mismatched input count",
			psbts: func() []*psbt.Packet {
				// Create a packet with same TXID but corrupted
				// input count.
				p2 := createPacket(1, 1, 1)
				p2.Inputs = append(p2.Inputs, psbt.PInput{})

				return []*psbt.Packet{base, p2}
			}(),
			wantErr: ErrInputCountMismatch,
		},
		{
			name: "mismatched output count",
			psbts: func() []*psbt.Packet {
				// Create a packet with same TXID but corrupted
				// output count.
				p2 := createPacket(1, 1, 1)
				p2.Outputs = append(p2.Outputs, psbt.POutput{})

				return []*psbt.Packet{base, p2}
			}(),
			wantErr: ErrOutputCountMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := validatePsbtMerge(tc.psbts)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, got)
			} else {
				require.NoError(t, err)
				require.NotNil(t, got)

				// Verify it is a different object (copy).
				require.NotSame(t, tc.psbts[0], got)

				// Verify structure matches base.
				require.Equal(t,
					tc.psbts[0].UnsignedTx.TxHash(),
					got.UnsignedTx.TxHash(),
				)
				require.Len(t, got.Inputs,
					len(tc.psbts[0].Inputs))
				require.Len(t, got.Outputs,
					len(tc.psbts[0].Outputs))
			}
		})
	}
}

// TestMergePsbtInputs tests that mergePsbtInputs correctly merges and
// deduplicates input fields.
func TestMergePsbtInputs(t *testing.T) {
	t.Parallel()

	t.Run("partial sigs deduplication", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a destination input with one signature, and
		// a source input with the same signature (duplicate) plus a
		// new one. This simulates merging updates from multiple
		// signers where some data overlaps.
		dest := &psbt.PInput{
			PartialSigs: []*psbt.PartialSig{
				{
					PubKey:    []byte{1},
					Signature: []byte{10},
				},
			},
		}
		src := &psbt.PInput{
			PartialSigs: []*psbt.PartialSig{
				{
					PubKey:    []byte{1},
					Signature: []byte{10},
				}, // Duplicate
				{
					PubKey:    []byte{2},
					Signature: []byte{20},
				}, // New
			},
		}

		// Act: Merge the source input into the destination.
		err := mergePsbtInputs(dest, src)
		require.NoError(t, err)

		// Assert: Verify that the destination now contains exactly two
		// signatures. The first one should be preserved, and the
		// second one should be the new signature from the source.
		require.Len(t, dest.PartialSigs, 2)
		require.Equal(t, []byte{1}, dest.PartialSigs[0].PubKey)
		require.Equal(t, []byte{2}, dest.PartialSigs[1].PubKey)
	})

	t.Run("sighash type adoption", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a destination input with the default sighash
		// type (0) and a source input with a specific type
		// (SigHashSingle).
		dest := &psbt.PInput{SighashType: 0} // Default
		src := &psbt.PInput{SighashType: txscript.SigHashSingle}

		// Act: Merge the inputs.
		err := mergePsbtInputs(dest, src)

		// Assert: Verify that the destination adopted the source's
		// sighash type, as 0 is treated as "unset".
		require.NoError(t, err)
		require.Equal(t, txscript.SigHashSingle, dest.SighashType)

		// Arrange: Create a scenario with conflicting sighash types.
		// Destination has SigHashAll, Source has SigHashSingle.
		dest.SighashType = txscript.SigHashAll
		src.SighashType = txscript.SigHashSingle

		// Act: Attempt to merge conflicting inputs.
		err = mergePsbtInputs(dest, src)

		// Assert: Verify that the merge returns an error indicating
		// the mismatch.
		require.ErrorContains(t, err, "sighash type mismatch")
	})

	t.Run("scripts merging", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a destination input missing script info, and
		// a source input containing it.
		dest := &psbt.PInput{}
		src := &psbt.PInput{
			RedeemScript:  []byte{1, 2, 3},
			WitnessScript: []byte{4, 5, 6},
		}

		// Act: Merge the inputs.
		err := mergePsbtInputs(dest, src)

		// Assert: Verify that the scripts were successfully copied to
		// the destination.
		require.NoError(t, err)
		require.Equal(t, src.RedeemScript, dest.RedeemScript)
		require.Equal(t, src.WitnessScript, dest.WitnessScript)
	})
}

// TestMergePsbtOutputs tests that mergePsbtOutputs correctly merges and
// deduplicates output fields.
func TestMergePsbtOutputs(t *testing.T) {
	t.Parallel()

	t.Run("bip32 derivation deduplication", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create destination and source outputs with
		// overlapping BIP32 derivation paths.
		dest := &psbt.POutput{
			Bip32Derivation: []*psbt.Bip32Derivation{
				{
					PubKey:               []byte{1},
					MasterKeyFingerprint: 10,
				},
			},
		}
		src := &psbt.POutput{
			Bip32Derivation: []*psbt.Bip32Derivation{
				{
					PubKey:               []byte{1},
					MasterKeyFingerprint: 10,
				}, // Duplicate
				{
					PubKey:               []byte{2},
					MasterKeyFingerprint: 20,
				}, // New
			},
		}

		// Act: Merge the outputs.
		err := mergePsbtOutputs(dest, src)
		require.NoError(t, err)

		// Assert: Verify that the destination now contains both unique
		// derivations.
		require.Len(t, dest.Bip32Derivation, 2)
		require.Equal(t, []byte{1}, dest.Bip32Derivation[0].PubKey)
		require.Equal(t, []byte{2}, dest.Bip32Derivation[1].PubKey)
	})

	t.Run("taproot internal key adoption", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a destination output missing the Taproot
		// internal key, and a source output that has it.
		dest := &psbt.POutput{}
		src := &psbt.POutput{
			TaprootInternalKey: []byte{1, 2, 3},
		}

		// Act: Merge the outputs.
		err := mergePsbtOutputs(dest, src)

		require.NoError(t, err)
		require.Equal(t, src.TaprootInternalKey,
			dest.TaprootInternalKey)
	})
}

// TestAddInputInfoSegWitV0 tests the helper for adding SegWit v0 input info
// from wallet-owned address metadata.
func TestAddInputInfoSegWitV0(t *testing.T) {
	t.Parallel()

	// Arrange: Setup input parameters (prevTx, utxo, derivation).
	in := &psbt.PInput{}
	prevTx := wire.NewMsgTx(1)
	utxo := &wire.TxOut{Value: 1000, PkScript: []byte{1}}
	derivation := &psbt.Bip32Derivation{PubKey: []byte{2}}
	redeemScript := []byte{3}

	// Act: Call the helper.
	addInputInfoSegWitV0FromAddressInfo(
		in, prevTx, utxo, derivation, AddressInfo{
			AddrType: waddrmgr.NestedWitnessPubKey,
		}, redeemScript,
	)

	// Assert: Verify fields are populated correctly.
	require.Equal(t, prevTx, in.NonWitnessUtxo)
	require.Equal(t, utxo.Value, in.WitnessUtxo.Value)
	require.Equal(t, utxo.PkScript, in.WitnessUtxo.PkScript)
	require.Equal(t, txscript.SigHashAll, in.SighashType)
	require.Equal(t, derivation, in.Bip32Derivation[0])
	require.Equal(t, redeemScript, in.RedeemScript)
}

// TestAddInputInfoSegWitV0Common tests the shared helper for adding SegWit v0
// input info.
func TestAddInputInfoSegWitV0Common(t *testing.T) {
	t.Parallel()

	// Arrange: Setup input parameters (prevTx, utxo, derivation).
	in := &psbt.PInput{}
	prevTx := wire.NewMsgTx(1)
	utxo := &wire.TxOut{Value: 1000, PkScript: []byte{1}}
	derivation := &psbt.Bip32Derivation{PubKey: []byte{2}}
	redeemScript := []byte{3}

	// Act: Call the helper.
	addInputInfoSegWitV0Common(
		in, prevTx, utxo, derivation, true, redeemScript,
	)

	// Assert: Verify fields are populated correctly.
	require.Equal(t, prevTx, in.NonWitnessUtxo)
	require.Equal(t, utxo.Value, in.WitnessUtxo.Value)
	require.Equal(t, utxo.PkScript, in.WitnessUtxo.PkScript)
	require.Equal(t, txscript.SigHashAll, in.SighashType)
	require.Equal(t, derivation, in.Bip32Derivation[0])
	require.Equal(t, redeemScript, in.RedeemScript)
}

// TestAddInputInfoSegWitV1 tests the legacy helper for adding SegWit v1 input
// info.
func TestAddInputInfoSegWitV1(t *testing.T) {
	t.Parallel()

	// Arrange: Setup input parameters.
	in := &psbt.PInput{}
	utxo := &wire.TxOut{Value: 1000, PkScript: []byte{1}}
	// PubKey must be valid length for slicing [1:].
	pubKey := make([]byte, 33)
	pubKey[0] = 0x02
	derivation := &psbt.Bip32Derivation{PubKey: pubKey}

	// Act: Call the helper.
	addInputInfoSegWitV1(in, utxo, derivation)

	// Assert: Verify fields are populated correctly.
	require.Equal(t, utxo.Value, in.WitnessUtxo.Value)
	require.Equal(t, txscript.SigHashDefault, in.SighashType)
	require.Empty(t, in.Bip32Derivation)
	require.Equal(t, pubKey[1:], in.TaprootBip32Derivation[0].XOnlyPubKey)
}

// TestPsbtPrevOutputFetcher tests that the prev output fetcher correctly
// retrieves UTXOs from the PSBT packet.
func TestPsbtPrevOutputFetcher(t *testing.T) {
	t.Parallel()

	// Arrange: Create a PSBT packet with multiple inputs.
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 0}})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})

	packet, _ := psbt.NewFromUnsignedTx(tx)

	// Input 0: NonWitnessUtxo.
	prevTx := wire.NewMsgTx(1)
	prevTx.AddTxOut(&wire.TxOut{Value: 1000})
	packet.Inputs[0].NonWitnessUtxo = prevTx

	// Input 1: WitnessUtxo.
	packet.Inputs[1].WitnessUtxo = &wire.TxOut{Value: 2000}

	// Act: Create the fetcher.
	fetcher, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	// Assert: Check input 0 (NonWitness).
	out0 := fetcher.FetchPrevOutput(wire.OutPoint{Index: 0})
	require.NotNil(t, out0)
	require.Equal(t, int64(1000), out0.Value)

	// Assert: Check input 1 (Witness).
	out1 := fetcher.FetchPrevOutput(wire.OutPoint{Index: 1})
	require.NotNil(t, out1)
	require.Equal(t, int64(2000), out1.Value)
}

// TestMergeSighashType tests the mergeSighashType helper function.
//
// It verifies two key behaviors:
//  1. Conflict Detection: It ensures that an error is returned if the
//     destination and source inputs have different, non-zero sighash types.
//  2. Adoption: It ensures that if the destination has a default (0) sighash
//     type, it correctly adopts the type from the source.
func TestMergeSighashType(t *testing.T) {
	t.Parallel()

	t.Run("detect mismatch", func(t *testing.T) {
		t.Parallel()

		// Arrange: Construct a 'destination' PSBT input that has
		// already declared a sighash type of SigHashAll.
		dest := &psbt.PInput{SighashType: txscript.SigHashAll}

		// Arrange: Construct a 'source' PSBT input that declares a
		// different, conflicting sighash type of SigHashSingle.
		src := &psbt.PInput{SighashType: txscript.SigHashSingle}

		// Act: Attempt to merge the conflicting inputs.
		err := mergeSighashType(dest, src)

		// Assert: Verify that the function identified the conflict and
		// returned the expected error.
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("adopt source type", func(t *testing.T) {
		t.Parallel()

		// Arrange: Construct a 'destination' PSBT input with the
		// default (zero) sighash type, indicating it hasn't been set
		// yet.
		dest := &psbt.PInput{SighashType: 0}

		// Arrange: Construct a 'source' PSBT input with a specific
		// sighash type (SigHashSingle) that should be propagated.
		src := &psbt.PInput{SighashType: txscript.SigHashSingle}

		// Act: Merge the source into the destination.
		err := mergeSighashType(dest, src)

		// Assert: Verify that the operation was successful (no error)
		// and that the destination input has been updated to match the
		// source's sighash type.
		require.NoError(t, err)
		require.Equal(t, txscript.SigHashSingle, dest.SighashType)
	})
}

// TestMergeRedeemScript tests the mergeRedeemScript helper function.
//
// It verifies that:
// 1. Conflicting redeem scripts cause an error.
// 2. A missing redeem script in the destination is populated from the source.
func TestMergeRedeemScript(t *testing.T) {
	t.Parallel()

	t.Run("detect mismatch", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with a specific redeem
		// script (byte sequence {1}).
		dest := &psbt.PInput{RedeemScript: []byte{1}}

		// Arrange: Create a 'source' input with a different redeem
		// script (byte sequence {2}).
		src := &psbt.PInput{RedeemScript: []byte{2}}

		// Act: Attempt to merge the source into the destination.
		err := mergeRedeemScript(dest, src)

		// Assert: Verify that the function returns
		// ErrPsbtMergeConflict, preventing the corruption of the
		// redeem script.
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("adopt source script", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with no redeem script
		// (nil or empty).
		dest := &psbt.PInput{}

		// Arrange: Create a 'source' input that contains a valid
		// redeem script.
		src := &psbt.PInput{RedeemScript: []byte{1, 2, 3}}

		// Act: Merge the source into the destination.
		err := mergeRedeemScript(dest, src)

		// Assert: Verify that the merge succeeded and the destination
		// now contains the redeem script from the source.
		require.NoError(t, err)
		require.Equal(t, src.RedeemScript, dest.RedeemScript)
	})
}

// TestMergeWitnessUtxo tests the mergeWitnessUtxo helper function.
//
// It verifies that:
//  1. Conflicting Witness UTXO values (amount or script) trigger an error.
//  2. A missing Witness UTXO in the destination is correctly copied from the
//     source.
func TestMergeWitnessUtxo(t *testing.T) {
	t.Parallel()

	t.Run("detect value mismatch", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with a Witness UTXO
		// valued at 1000 sats.
		dest := &psbt.PInput{WitnessUtxo: &wire.TxOut{Value: 1000}}

		// Arrange: Create a 'source' input with a Witness UTXO valued
		// at 2000 sats (conflicting).
		src := &psbt.PInput{WitnessUtxo: &wire.TxOut{Value: 2000}}

		// Act: Attempt to merge the inputs.
		err := mergeWitnessUtxo(dest, src)

		// Assert: Verify that the function returns
		// ErrPsbtMergeConflict.
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("detect script mismatch", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with a Witness UTXO
		// script {1}.
		dest := &psbt.PInput{
			WitnessUtxo: &wire.TxOut{
				Value: 1000, PkScript: []byte{1},
			},
		}

		// Arrange: Create a 'source' input with the same value but a
		// different script {2}.
		src := &psbt.PInput{
			WitnessUtxo: &wire.TxOut{
				Value: 1000, PkScript: []byte{2},
			},
		}

		// Act: Attempt to merge the inputs.
		err := mergeWitnessUtxo(dest, src)

		// Assert: Verify that the function returns
		// ErrPsbtMergeConflict due to the script difference.
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("adopt source utxo", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with no Witness UTXO
		// info.
		dest := &psbt.PInput{}

		// Arrange: Create a 'source' input with a full Witness UTXO.
		src := &psbt.PInput{
			WitnessUtxo: &wire.TxOut{
				Value: 1000, PkScript: []byte{1},
			},
		}

		// Act: Merge the source into the destination.
		err := mergeWitnessUtxo(dest, src)

		// Assert: Verify that the destination structure now holds the
		// exact Witness UTXO pointer/value from the source.
		require.NoError(t, err)
		require.Equal(t, src.WitnessUtxo, dest.WitnessUtxo)
	})
}

// TestMergeNonWitnessUtxo tests the mergeNonWitnessUtxo helper function.
//
// It ensures that full transaction data (for legacy/SegWit v0 inputs) is
// merged safely, rejecting conflicts where the transaction hash differs.
func TestMergeNonWitnessUtxo(t *testing.T) {
	t.Parallel()

	t.Run("detect mismatch", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create two distinct wire transactions to serve as
		// conflicting NonWitnessUtxo data.
		tx1 := wire.NewMsgTx(1)
		tx2 := wire.NewMsgTx(2)

		// Arrange: Assign tx1 to destination and tx2 to source.
		dest := &psbt.PInput{NonWitnessUtxo: tx1}
		src := &psbt.PInput{NonWitnessUtxo: tx2}

		// Act: Attempt to merge.
		err := mergeNonWitnessUtxo(dest, src)

		// Assert: Verify that ErrPsbtMergeConflict is returned
		// because the transactions differ.
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("adopt source utxo", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a 'destination' input with no
		// NonWitnessUtxo.
		dest := &psbt.PInput{}

		// Arrange: Create a 'source' input with a valid NonWitnessUtxo
		// transaction.
		tx := wire.NewMsgTx(1)
		src := &psbt.PInput{NonWitnessUtxo: tx}

		// Act: Merge the inputs.
		err := mergeNonWitnessUtxo(dest, src)

		// Assert: Verify that the destination adopted the
		// NonWitnessUtxo from the source.
		require.NoError(t, err)
		require.Equal(t, src.NonWitnessUtxo, dest.NonWitnessUtxo)
	})
}

// TestMergeTaprootInternalKeyMismatch verifies that conflicting Taproot
// internal keys are detected.
func TestMergeTaprootInternalKeyMismatch(t *testing.T) {
	t.Parallel()

	// Arrange: Setup conflicting Taproot internal keys (byte {1} vs
	// byte {2}).
	dest := &psbt.POutput{TaprootInternalKey: []byte{1}}
	src := &psbt.POutput{TaprootInternalKey: []byte{2}}

	// Act: Attempt to merge the outputs.
	err := mergeTaprootInternalKey(dest, src)

	// Assert: Verify that ErrPsbtMergeConflict is returned.
	require.ErrorIs(t, err, ErrPsbtMergeConflict)
}

// TestMergeTaprootInternalKeyAdoption verifies that a source key is adopted
// if the destination key is missing.
func TestMergeTaprootInternalKeyAdoption(t *testing.T) {
	t.Parallel()

	// Arrange: Create a destination output with no internal key.
	dest := &psbt.POutput{}

	// Arrange: Create a source output with a valid internal key.
	src := &psbt.POutput{TaprootInternalKey: []byte{1, 2, 3}}

	// Act: Merge the outputs.
	err := mergeTaprootInternalKey(dest, src)

	// Assert: Verify that the internal key was successfully copied to
	// the destination.
	require.NoError(t, err)
	require.Equal(t, src.TaprootInternalKey, dest.TaprootInternalKey)
}

// TestDeduplicateTaprootBip32Derivations tests the deduplication logic for
// Taproot BIP32 derivations.
func TestDeduplicateTaprootBip32Derivations(t *testing.T) {
	t.Parallel()

	t.Run("deduplicate", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup destination with one derivation.
		dest := []*psbt.TaprootBip32Derivation{
			{XOnlyPubKey: []byte{1}},
		}

		// Arrange: Setup source with duplicate and new derivation.
		src := []*psbt.TaprootBip32Derivation{
			{XOnlyPubKey: []byte{1}}, // Duplicate
			{XOnlyPubKey: []byte{2}}, // New
		}

		got := deduplicateTaprootBip32Derivations(dest, src)

		// Assert: Verify deduplication.
		require.Len(t, got, 2)
		require.Equal(t, []byte{1}, got[0].XOnlyPubKey)
		require.Equal(t, []byte{2}, got[1].XOnlyPubKey)
	})
}

// TestDeduplicateTaprootScriptSpendSigs tests the deduplication logic for
// Taproot script spend signatures based on XOnlyPubKey and LeafHash.
func TestDeduplicateTaprootScriptSpendSigs(t *testing.T) {
	t.Parallel()

	// Define common elements for signatures.
	xOnlyPubKey1 := []byte{1}
	xOnlyPubKey2 := []byte{2}
	leafHash1 := []byte{10}
	leafHash2 := []byte{20}

	tests := []struct {
		name string
		dest []*psbt.TaprootScriptSpendSig
		src  []*psbt.TaprootScriptSpendSig
		want []*psbt.TaprootScriptSpendSig
	}{
		{
			name: "empty slices",
			dest: nil,
			src:  nil,
			want: nil,
		},
		{
			name: "add unique from src",
			dest: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
			},
			src: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash2,
				},
			},
			want: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash2,
				},
			},
		},
		{
			name: "skip duplicate from src",
			dest: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
			},
			src: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
			}, // Duplicate
			want: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
			},
		},
		{
			name: "mix unique and duplicate",
			dest: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
			},
			src: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				}, // Duplicate
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash2,
				}, // Unique
			},
			want: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash2,
				},
			},
		},
		{
			name: "complex mix",
			dest: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash1,
				}, // Same LeafHash, diff PubKey
			},
			src: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				}, // Duplicate of dest[0]
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash2,
				}, // Unique
			},
			want: []*psbt.TaprootScriptSpendSig{
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash1,
				},
				{
					XOnlyPubKey: xOnlyPubKey2,
					LeafHash:    leafHash1,
				},
				{
					XOnlyPubKey: xOnlyPubKey1,
					LeafHash:    leafHash2,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Deduplicate the signatures.
			got := deduplicateTaprootScriptSpendSigs(
				tc.dest, tc.src,
			)

			// Assert: Verify the result.
			require.ElementsMatch(t, tc.want, got)
		})
	}
}

// TestMergeInputScripts tests the aggregate mergeInputScripts function to
// ensure it propagates errors from all sub-steps.
func TestMergeInputScripts(t *testing.T) {
	t.Parallel()

	t.Run("fail on redeem script", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.PInput{RedeemScript: []byte{1}}
		src := &psbt.PInput{RedeemScript: []byte{2}}
		err := mergeInputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("fail on witness script", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.PInput{WitnessScript: []byte{1}}
		src := &psbt.PInput{WitnessScript: []byte{2}}
		err := mergeInputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("fail on final script sig", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.PInput{FinalScriptSig: []byte{1}}
		src := &psbt.PInput{FinalScriptSig: []byte{2}}
		err := mergeInputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("fail on final script witness", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.PInput{FinalScriptWitness: []byte{1}}
		src := &psbt.PInput{FinalScriptWitness: []byte{2}}
		err := mergeInputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.PInput{}
		src := &psbt.PInput{
			RedeemScript:       []byte{1},
			WitnessScript:      []byte{2},
			FinalScriptSig:     []byte{3},
			FinalScriptWitness: []byte{4},
		}
		err := mergeInputScripts(dest, src)
		require.NoError(t, err)
		require.Equal(t, src.RedeemScript, dest.RedeemScript)
		require.Equal(t, src.WitnessScript, dest.WitnessScript)
		require.Equal(t, src.FinalScriptSig, dest.FinalScriptSig)
		require.Equal(
			t, src.FinalScriptWitness, dest.FinalScriptWitness,
		)
	})
}

// TestMergeOutputScripts tests the aggregate mergeOutputScripts function.
func TestMergeOutputScripts(t *testing.T) {
	t.Parallel()

	t.Run("fail on redeem script", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.POutput{RedeemScript: []byte{1}}
		src := &psbt.POutput{RedeemScript: []byte{2}}
		err := mergeOutputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("fail on witness script", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.POutput{WitnessScript: []byte{1}}
		src := &psbt.POutput{WitnessScript: []byte{2}}
		err := mergeOutputScripts(dest, src)
		require.ErrorIs(t, err, ErrPsbtMergeConflict)
	})

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		dest := &psbt.POutput{}
		src := &psbt.POutput{
			RedeemScript:  []byte{1},
			WitnessScript: []byte{2},
		}
		err := mergeOutputScripts(dest, src)
		require.NoError(t, err)
		require.Equal(t, src.RedeemScript, dest.RedeemScript)
		require.Equal(t, src.WitnessScript, dest.WitnessScript)
	})
}

// TestCombinePsbt tests that CombinePsbt correctly merges multiple PSBTs.
func TestCombinePsbt(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		w, _ := createStartedWalletWithMocks(t)

		// Arrange: Create a base transaction with 1 input and 1 output.
		tx := wire.NewMsgTx(2)
		tx.AddTxIn(&wire.TxIn{})
		tx.AddTxOut(&wire.TxOut{Value: 1000}) // Add output

		// Arrange: Create two PSBT packets from this transaction.
		packet1, err := psbt.NewFromUnsignedTx(tx)
		require.NoError(t, err)

		packet2, err := psbt.NewFromUnsignedTx(tx)
		require.NoError(t, err)

		// Arrange: Add UTXO info to satisfy structural validation
		// checks.
		dummyUtxo := &wire.TxOut{Value: 1000, PkScript: []byte{0x00}}
		packet1.Inputs[0].WitnessUtxo = dummyUtxo
		packet2.Inputs[0].WitnessUtxo = dummyUtxo

		// Arrange: Add a unique partial signature to the second
		// packet.
		packet2.Inputs[0].PartialSigs = []*psbt.PartialSig{{
			PubKey: []byte{1}, Signature: []byte{1},
		}}

		// Act: Combine the two packets.
		combined, err := w.CombinePsbt(t.Context(), packet1, packet2)

		// Assert: Verify the merge was successful and the resulting
		// packet contains the signature from packet2.
		require.NoError(t, err)
		require.Len(t, combined.Inputs[0].PartialSigs, 1)
		require.Equal(t, []byte{1},
			combined.Inputs[0].PartialSigs[0].PubKey)
	})

	t.Run("empty inputs", func(t *testing.T) {
		t.Parallel()
		w, _ := createStartedWalletWithMocks(t)

		// Act: Attempt to combine with no packets.
		result, err := w.CombinePsbt(t.Context())

		// Assert: No contribution means an error with no result packet.
		require.ErrorIs(t, err, ErrNoPsbtsToCombine)
		require.Nil(t, result)
	})

	t.Run("mismatch tx", func(t *testing.T) {
		t.Parallel()
		w, _ := createStartedWalletWithMocks(t)

		// Arrange: Create two packets with DIFFERENT transactions.
		tx1 := wire.NewMsgTx(2)
		tx1.AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{
				Hash: chainhash.Hash{1},
			},
		})
		packet1, err := psbt.NewFromUnsignedTx(tx1)
		require.NoError(t, err)

		tx2 := wire.NewMsgTx(2)
		tx2.AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{
				Hash: chainhash.Hash{2},
			},
		})
		packet2, err := psbt.NewFromUnsignedTx(tx2)
		require.NoError(t, err)

		// Act: Attempt to combine conflicting packets.
		_, err = w.CombinePsbt(t.Context(), packet1, packet2)

		// Assert: Verify it returns the specific mismatch error.
		require.ErrorIs(t, err, ErrDifferentTransactions)
	})
}

// TestDeduplicateUnknowns tests that deduplicateUnknowns correctly adds new
// unknowns from src to dest while avoiding duplicates based on the key.
func TestDeduplicateUnknowns(t *testing.T) {
	t.Parallel()

	// Arrange: Create some sample unknowns.
	unknown1 := &psbt.Unknown{Key: []byte{1}, Value: []byte{1}}
	unknown2 := &psbt.Unknown{Key: []byte{2}, Value: []byte{2}}
	unknown3 := &psbt.Unknown{Key: []byte{3}, Value: []byte{3}}

	// Arrange: Create a duplicate of unknown1 (same key, different value to
	// ensure we only check key).
	unknown1Dup := &psbt.Unknown{Key: []byte{1}, Value: []byte{99}}

	tests := []struct {
		name     string
		dest     []*psbt.Unknown
		src      []*psbt.Unknown
		expected []*psbt.Unknown
	}{
		{
			name:     "no duplicates",
			dest:     []*psbt.Unknown{unknown1},
			src:      []*psbt.Unknown{unknown2, unknown3},
			expected: []*psbt.Unknown{unknown1, unknown2, unknown3},
		},
		{
			name:     "duplicates in src",
			dest:     []*psbt.Unknown{unknown1},
			src:      []*psbt.Unknown{unknown1Dup, unknown2},
			expected: []*psbt.Unknown{unknown1, unknown2},
		},
		{
			name:     "empty dest",
			dest:     []*psbt.Unknown{},
			src:      []*psbt.Unknown{unknown1, unknown2},
			expected: []*psbt.Unknown{unknown1, unknown2},
		},
		{
			name:     "empty src",
			dest:     []*psbt.Unknown{unknown1},
			src:      []*psbt.Unknown{},
			expected: []*psbt.Unknown{unknown1},
		},
		{
			name:     "all duplicates",
			dest:     []*psbt.Unknown{unknown1, unknown2},
			src:      []*psbt.Unknown{unknown1Dup, unknown2},
			expected: []*psbt.Unknown{unknown1, unknown2},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act: Call deduplicateUnknowns.
			got := deduplicateUnknowns(tc.dest, tc.src)

			// Assert: Verify the result.
			require.Equal(t, tc.expected, got)
		})
	}
}

// TestSignPsbtLocked tests that SignPsbt fails when the wallet is locked,
// returning no result and leaving the caller's packet unchanged.
func TestSignPsbtLocked(t *testing.T) {
	t.Parallel()

	// Arrange: A started Wallet that is not unlocked, and a minimal packet.
	w, _ := createStartedWalletWithMocks(t)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// JSON keeps the transaction witnesses PSBT serialization drops.
	before, err := json.Marshal(packet)
	require.NoError(t, err)

	// Act: Sign the packet.
	result, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: The refusal returns nothing and leaves the packet intact.
	require.ErrorIs(t, err, ErrStateForbidden)
	require.Nil(t, result)

	after, err := json.Marshal(packet)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// TestFinalizePsbtLocked tests that FinalizePsbt fails when the wallet is
// locked, leaving the caller's packet unchanged.
func TestFinalizePsbtLocked(t *testing.T) {
	t.Parallel()

	// Arrange: A started Wallet that is not unlocked, and a minimal packet.
	w, _ := createStartedWalletWithMocks(t)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// JSON keeps the transaction witnesses PSBT serialization drops.
	before, err := json.Marshal(packet)
	require.NoError(t, err)

	// Act: Finalize the packet.
	err = w.FinalizePsbt(t.Context(), packet)

	// Assert: The refusal leaves the packet intact.
	require.ErrorIs(t, err, ErrStateForbidden)

	after, err := json.Marshal(packet)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// TestFinalizePsbtNilPacket tests that FinalizePsbt refuses a nil packet.
func TestFinalizePsbtNilPacket(t *testing.T) {
	t.Parallel()

	// Arrange: An unlocked Wallet, so only the missing packet is refused.
	w, _ := createUnlockedWalletWithMocks(t)

	// Act: Finalize without a packet.
	err := w.FinalizePsbt(t.Context(), nil)

	// Assert: The missing packet is named.
	require.ErrorIs(t, err, ErrPacketNil)
}

// TestFundPsbtRejectsCorruptInputAmounts verifies that a store result carrying
// an unrepresentable or inconsistent amount is refused by FundPsbt too, on both
// the automatic and the manual selection path, without mutating the caller's
// packet.
//
// Both public wrappers prepare their sources at the same boundary, so asserting
// it here rather than only through CreateTransaction is what pins the check to
// that boundary instead of to one wrapper. The amount sets and the violations
// they must be refused under are shared with
// TestCreateTransactionRejectsCorruptInputAmounts.
func TestFundPsbtRejectsCorruptInputAmounts(t *testing.T) {
	t.Parallel()

	// fundPacket builds a packet requesting one 99,700-sat payment and
	// funds it. A packet carrying no inputs asks the wallet to select
	// automatically; one carrying the fixture outpoints selects those
	// exact coins instead, which is how FundPsbt expresses a manual
	// selection.
	fundPacket := func(manual bool) func(*testing.T, *Wallet,
		[]wire.OutPoint) error {

		return func(t *testing.T, w *Wallet,
			outpoints []wire.OutPoint) error {

			t.Helper()

			tx := wire.NewMsgTx(wire.TxVersion)
			tx.AddTxOut(&wire.TxOut{
				Value: 99_700, PkScript: corruptAmountPkScript(),
			})

			if manual {
				for i := range outpoints {
					tx.AddTxIn(wire.NewTxIn(
						&outpoints[i], nil, nil,
					))
				}
			}

			packet, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

			originalTx := packet.UnsignedTx
			originalInputs := len(packet.UnsignedTx.TxIn)

			// A packet that already carries inputs may not also
			// carry a selection policy, so the policy is supplied
			// only for the automatic case.
			fundIntent := &FundIntent{
				Packet: packet, FeeRate: defaultFeeRate,
			}
			if !manual {
				fundIntent.Policy = &InputsPolicy{}
			}

			result, err := w.FundPsbt(
				t.Context(), fundIntent,
			)

			// The refusal must leave the caller's packet as it was
			// found: the same transaction object, the inputs it
			// arrived with, and its sole payment output.
			require.Nil(t, result)
			require.Same(t, originalTx, packet.UnsignedTx)
			require.Len(t, packet.UnsignedTx.TxIn, originalInputs)
			require.Len(t, packet.UnsignedTx.TxOut, 1)

			return err
		}
	}

	t.Run("automatic selection", func(t *testing.T) {
		t.Parallel()

		for _, tc := range automaticCorruptAmountCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				requireCorruptAmountRejected(
					t, tc, fundPacket(false),
				)
			})
		}
	})

	t.Run("manual selection", func(t *testing.T) {
		t.Parallel()

		for _, tc := range manualCorruptAmountCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				requireCorruptAmountRejected(
					t, tc, fundPacket(true),
				)
			})
		}
	})
}

// expectManualFundingSources registers the store and chain lookups a
// completion-mode funding run performs against a single caller-selected UTXO:
// eligibility, change allocation, and input decoration.
//
// It returns the output the UTXO pays to, so the caller can build the packet
// that spends it.
func expectManualFundingSources(t *testing.T, w *Wallet, mocks *mockWalletDeps,
	outPoint wire.OutPoint) *wire.TxOut {

	t.Helper()

	inputKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	inputAddr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(inputKey.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)

	// This caller decorates a known-origin input; the shared funding
	// fixture leaves that address metadata to each scenario.
	expectSignerDerivedAddressInfo(
		t, w, mocks, inputAddr, db.WitnessPubKey, inputKey.PubKey(),
	)

	return expectFundingSourcesForAddress(
		t, w, mocks, outPoint, inputAddr,
	)
}

// expectFundingSourcesForAddress registers the store and sync-tip reads a
// completion-mode funding run performs against a single caller-selected UTXO
// paying to the given address. Callers configure its address lookup separately
// so complete and unknown input origins use the same funding machinery.
func expectFundingSourcesForAddress(t *testing.T, w *Wallet,
	mocks *mockWalletDeps, outPoint wire.OutPoint,
	inputAddr address.Address) *wire.TxOut {

	t.Helper()

	mocks.syncer.On("syncedTo", mock.Anything).Return(
		waddrmgr.BlockStamp{Height: 100}, nil,
	).Once()

	utxo := expectFundingInputForAddress(
		t, w, mocks, outPoint, inputAddr,
	)

	// The change source, which is derived under the default account.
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

	// Change derivation resolves the account by name, and only falls back
	// to a lookup by number when the name has been changed, so this
	// expectation is optional.
	mocks.store.On("GetAccount", mock.Anything, db.GetAccountQuery{
		WalletID: w.id, Scope: scope,
		AccountNumber: &defaultAccountNum,
		SkipBalance:   true,
	}).Return(accountInfo, nil).Maybe()

	changeKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	changeAddr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(changeKey.PubKey()), &chainParams,
	)
	require.NoError(t, err)

	changeScript, err := txscript.PayToAddrScript(changeAddr)
	require.NoError(t, err)

	mocks.store.On("NewDerivedAddresses", mock.Anything,
		db.NewDerivedAddressParams{
			WalletID: w.id, AccountName: defaultAccountName,
			Scope: scope, Change: true,
		}, uint32(1),
	).Return([]db.AddressInfo{{
		ScriptPubKey:      changeScript,
		AddrType:          db.TaprootPubKey,
		HasDerivationPath: true,
		Branch:            1,
	}}, nil).Once()
	// Only a run that returns a funded packet registers its change.
	mocks.syncer.On(
		"watchAddrs", w.lifetimeCtx, []address.Address{changeAddr},
	).Return(nil).Maybe()

	// The change output is only looked up once funding gets as far as
	// decorating it, which a run that is refused earlier never does.
	changeAccountNum := uint32(0)
	changeFingerprint := uint32(1)
	mocks.store.On("GetAddress", mock.Anything, db.GetAddressQuery{
		WalletID: w.id, ScriptPubKey: changeScript,
	}).Maybe().Return(&db.AddressInfo{
		ScriptPubKey:         changeScript,
		AddrType:             db.TaprootPubKey,
		AccountNumber:        &changeAccountNum,
		KeyScope:             scope,
		MasterKeyFingerprint: &changeFingerprint,
		HasDerivationPath:    true,
		PubKey:               changeKey.PubKey().SerializeCompressed(),
	}, nil)

	return utxo
}

// expectFundingInputForAddress registers the reads a completion-mode funding
// run performs against one caller-selected UTXO paying to the given address:
// its eligibility and decoration UTXO lookup and its parent transaction.
// Callers supply address metadata separately so unknown origins can reuse
// these reads. It returns the output the UTXO pays to.
func expectFundingInputForAddress(t *testing.T, w *Wallet,
	mocks *mockWalletDeps, outPoint wire.OutPoint,
	inputAddr address.Address) *wire.TxOut {

	t.Helper()

	inputScript, err := txscript.PayToAddrScript(inputAddr)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1_000_000, PkScript: inputScript}

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id, OutPoint: outPoint,
	}).Return(&db.UtxoInfo{
		OutPoint: outPoint,
		Amount:   btcutil.Amount(utxo.Value),
		PkScript: inputScript,
		Height:   1,
	}, nil)

	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id, Txid: outPoint.Hash,
	}).Return(testStoreTxDetail(outPoint.Hash, utxo), nil)

	return utxo
}

// testFundingPacket returns a caller packet in the shape populatePsbtPacket
// is given one: the wallet's own clone of a validated packet, still carrying
// whatever the caller attached to it.
func testFundingPacket(outPoints ...wire.OutPoint) *psbt.Packet {
	tx := wire.NewMsgTx(2)
	for _, outPoint := range outPoints {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	}

	packet, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		panic(err)
	}

	return packet
}

// TestFundPsbtImportedInputOrigins checks funding with an unknown Wallet
// origin while preserving caller derivations for the actual spending key.
func TestFundPsbtImportedInputOrigins(t *testing.T) {
	t.Parallel()

	// Arrange: A numberless XPub child still has a known public key, but
	// neither an account number nor a root fingerprint to put in a PSBT.
	accountPubKey := storeDerivationAccountPubKey(t)
	_, stored := storeChild(
		t, accountPubKey, db.WitnessPubKey, false, 0,
	)
	// The caller can supply the owned key's origin without the Wallet
	// authenticating a root fingerprint or path it does not know.
	origin := testWalletDerivation()
	origin[0].PubKey = stored.PubKey
	taprootOrigin := testWalletTaprootDerivation()
	taprootOrigin[0].XOnlyPubKey = stored.PubKey[1:]
	taprootOrigin[0].LeafHashes = [][]byte{}
	numberedChild := uint32(7)

	tests := []struct {
		name          string
		reads         int
		addrType      db.AddressType
		accountNumber *uint32
		origin        []*psbt.Bip32Derivation
		taprootOrigin []*psbt.TaprootBip32Derivation
		internalKey   []byte
		parent        bool
	}{
		{
			name:     "omit unknown origin",
			reads:    1,
			addrType: db.WitnessPubKey,
			parent:   true,
		},
		{
			name:          "omit numbered origin without fingerprint",
			reads:         1,
			addrType:      db.WitnessPubKey,
			accountNumber: &numberedChild,
			parent:        true,
		},
		{
			name:     "retain matching native origin",
			reads:    1,
			addrType: db.WitnessPubKey,
			origin:   origin,
			parent:   true,
		},
		{
			name:        "omit unknown taproot origin",
			reads:       2,
			addrType:    db.TaprootPubKey,
			internalKey: stored.PubKey[1:],
		},
		{
			name:          "retain matching taproot origin",
			reads:         2,
			addrType:      db.TaprootPubKey,
			taprootOrigin: taprootOrigin,
			internalKey:   stored.PubKey[1:],
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Reuse normal funding and default change, replacing
			// only the input's Store metadata with the originless child.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").Return(syncStateSynced).Once()

			inputAddr, stored := storeChild(
				t, accountPubKey, test.addrType, false, 0,
			)
			stored.AccountNumber = test.accountNumber
			stored.MasterKeyFingerprint = nil
			utxo := expectFundingSourcesForAddress(
				t, w, mocks, validUTXO, inputAddr,
			)
			expectStoreAddressInfo(t, w, mocks, inputAddr, &stored)
			// Taproot probes script ownership before key-path decoration.
			mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].
				Times(test.reads)
			expectFundingLease(w, mocks, []wire.OutPoint{validUTXO}, nil)
			packet := testFundingPacket(validUTXO)
			packet.UnsignedTx.AddTxOut(
				wire.NewTxOut(400_000, utxo.PkScript),
			)
			packet.Outputs = make([]psbt.POutput, 1)
			packet.Inputs[0].Bip32Derivation = test.origin
			packet.Inputs[0].TaprootBip32Derivation = test.taprootOrigin
			before := packetSnapshot(t, packet)

			// Act: Fund the owned input through the public API while its
			// Wallet address metadata carries no complete root origin.
			result, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet:  packet,
				FeeRate: defaultFeeRate,
			})

			// Assert: The coin is decorated and funded without inventing
			// an origin or altering the caller's packet or supplied origin.
			require.NoError(t, err)
			require.Equal(t, before, packetSnapshot(t, packet))

			input := result.Packet.Inputs[0]

			require.Equal(t, utxo, input.WitnessUtxo)
			require.Equal(t, test.parent, input.NonWitnessUtxo != nil)
			require.Equal(t, test.origin, input.Bip32Derivation)
			require.Equal(
				t, test.taprootOrigin, input.TaprootBip32Derivation,
			)
			require.Equal(t, test.internalKey, input.TaprootInternalKey)
		})
	}
}

// TestFundPsbtRejectsImportedInputKey checks that omitting an unknown origin
// does not allow a foreign key, conflicting family or Taproot script claim.
func TestFundPsbtRejectsImportedInputKey(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the real child key available to distinguish key
	// contradictions from records in the wrong derivation family.
	accountPubKey := storeDerivationAccountPubKey(t)
	_, stored := storeChild(
		t, accountPubKey, db.WitnessPubKey, false, 0,
	)
	origin := testWalletDerivation()
	origin[0].PubKey = stored.PubKey
	taprootOrigin := testWalletTaprootDerivation()
	taprootOrigin[0].XOnlyPubKey = stored.PubKey[1:]
	// A matching key still cannot claim a script-path spend for this
	// key-path output, matching upstream's complete-origin restriction.
	leafOrigin := testWalletTaprootDerivation()
	leafOrigin[0].XOnlyPubKey = stored.PubKey[1:]
	leafOrigin[0].LeafHashes = [][]byte{bytes.Repeat([]byte{1}, 32)}

	tests := []struct {
		name     string
		reads    int
		addrType db.AddressType
		caller   psbt.PInput
	}{
		{
			name:     "contradict taproot internal key",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				TaprootInternalKey: schnorr.SerializePubKey(testKey(1)),
			},
		},
		{
			name:     "taproot derivation on native input",
			reads:    1,
			addrType: db.WitnessPubKey,
			caller: psbt.PInput{
				TaprootBip32Derivation: taprootOrigin,
			},
		},
		{
			name:     "taproot internal key on native input",
			reads:    1,
			addrType: db.WitnessPubKey,
			caller: psbt.PInput{
				TaprootInternalKey: stored.PubKey[1:],
			},
		},
		{
			name:     "bip32 derivation on taproot input",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				Bip32Derivation: origin,
			},
		},
		{
			name:     "foreign native derivation",
			reads:    1,
			addrType: db.WitnessPubKey,
			caller: psbt.PInput{
				Bip32Derivation: testWalletDerivation(),
			},
		},
		{
			name:     "foreign taproot derivation",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				TaprootBip32Derivation: testWalletTaprootDerivation(),
			},
		},
		{
			name:     "taproot script-path derivation",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				TaprootBip32Derivation: leafOrigin,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Fund an originless child with the row's caller
			// records. No lease is expected for these rejected packets.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").Return(syncStateSynced).Once()

			inputAddr, stored := storeChild(
				t, accountPubKey, test.addrType, false, 0,
			)
			stored.AccountNumber = nil
			stored.MasterKeyFingerprint = nil
			utxo := expectFundingSourcesForAddress(
				t, w, mocks, validUTXO, inputAddr,
			)
			expectStoreAddressInfo(t, w, mocks, inputAddr, &stored)
			// Taproot probes script ownership before key-path decoration.
			mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].
				Times(test.reads)

			packet := testFundingPacket(validUTXO)
			packet.UnsignedTx.AddTxOut(
				wire.NewTxOut(400_000, utxo.PkScript),
			)
			packet.Outputs = make([]psbt.POutput, 1)
			packet.Inputs[0] = test.caller
			before := packetSnapshot(t, packet)

			// Act: Fund the packet whose records contradict a known key
			// or the input's actual script family and key-path spend.
			result, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet:  packet,
				FeeRate: defaultFeeRate,
			})

			// Assert: The conflict returns no funded packet and leaves
			// the original transaction and caller records untouched.
			require.ErrorIs(t, err, ErrConflictingInputMetadata)
			require.Nil(t, result)
			require.Equal(t, before, packetSnapshot(t, packet))
		})
	}
}

// TestFundPsbtKnownInputMetadata refuses caller claims that contradict a
// known Wallet origin, even when caller records are seeded before decoration.
func TestFundPsbtKnownInputMetadata(t *testing.T) {
	t.Parallel()

	// Arrange: Each record conflicts with a fact known for the owned input.
	// The family rows must not become Wallet facts merely by being seeded.
	tests := []struct {
		name     string
		reads    int
		addrType db.AddressType
		caller   psbt.PInput
	}{
		{
			name:     "conflicting taproot internal key",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				TaprootInternalKey: schnorr.SerializePubKey(testKey(1)),
			},
		},
		{
			name:     "taproot derivation on native input",
			reads:    1,
			addrType: db.WitnessPubKey,
			caller: psbt.PInput{
				TaprootBip32Derivation: testWalletTaprootDerivation(),
			},
		},
		{
			name:     "native derivation on taproot input",
			reads:    2,
			addrType: db.TaprootPubKey,
			caller: psbt.PInput{
				Bip32Derivation: testWalletDerivation(),
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Reuse manual funding with a complete-origin input.
			// Rejected packets must not reach the unconfigured lease mock.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").Return(syncStateSynced).Once()

			inputAddr, stored := storeChild(
				t, storeDerivationAccountPubKey(t), test.addrType, false, 0,
			)
			utxo := expectFundingSourcesForAddress(
				t, w, mocks, validUTXO, inputAddr,
			)
			expectStoreAddressInfo(t, w, mocks, inputAddr, &stored)
			// Taproot probes script ownership before key-path decoration.
			mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].
				Times(test.reads)

			packet := testFundingPacket(validUTXO)
			packet.UnsignedTx.AddTxOut(
				wire.NewTxOut(400_000, utxo.PkScript),
			)
			packet.Outputs = make([]psbt.POutput, 1)
			packet.Inputs[0] = test.caller
			before := packetSnapshot(t, packet)

			// Act: Fund through the public API so both shared decoration
			// and canonical reconciliation see the seeded caller records.
			result, err := w.FundPsbt(t.Context(), &FundIntent{
				Packet:  packet,
				FeeRate: defaultFeeRate,
			})

			// Assert: Known Wallet facts reject the contradiction before
			// leasing and leave the original caller packet untouched.
			require.ErrorIs(t, err, ErrConflictingInputMetadata)
			require.Nil(t, result)
			require.Equal(t, before, packetSnapshot(t, packet))
		})
	}
}

// TestFundPsbtPreservesCallerMetadata verifies that everything a caller
// attached to its packet survives funding.
//
// Funding rebuilds the transaction from scratch, so none of this survives on
// its own: the version and locktime are authoring's defaults, every input is
// rebuilt with a default sequence number, and the record lists are sized to
// the new transaction. Each one has to be carried across deliberately, and
// this is the test that says so.
func TestFundPsbtPreservesCallerMetadata(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	expectFundingLease(w, mocks, []wire.OutPoint{outPoint}, nil)

	// Arrange: a packet that names its own input, and that carries a
	// deliberate choice in every field funding could otherwise reset.
	const (
		callerVersion  = int32(3)
		callerLockTime = uint32(800_000)

		// A sequence below the maximum minus one, which is what opts a
		// transaction into replacement and enables its locktime.
		callerSequence = uint32(0xfffffffd)
	)

	tx := wire.NewMsgTx(callerVersion)
	tx.LockTime = callerLockTime
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: outPoint,
		Sequence:         callerSequence,
	})

	paymentScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx.AddTxOut(&wire.TxOut{Value: 400_000, PkScript: paymentScript})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	callerOutputScript := []byte{0x54, 0x55}

	packet.Inputs[0].SighashType = txscript.SigHashNone |
		txscript.SigHashAnyOneCanPay
	packet.Outputs[0].WitnessScript = callerOutputScript

	before := packetSnapshot(t, packet)

	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})
	require.NoError(t, err)

	funded, changeIndex := result.Packet, result.ChangeIndex

	// Assert: the caller's own packet was never the thing rewritten.
	require.NotSame(t, packet, funded)
	require.Equal(t, before, packetSnapshot(t, packet))

	// Assert: the transaction-level choices survived.
	require.Equal(t, callerVersion, funded.UnsignedTx.Version)
	require.Equal(t, callerLockTime, funded.UnsignedTx.LockTime)

	// Assert: the caller's input kept its sequence number and its own
	// records, and gained the wallet's view of the coin it spends.
	inputIdx := -1
	for i, txIn := range funded.UnsignedTx.TxIn {
		if txIn.PreviousOutPoint == outPoint {
			inputIdx = i
		}
	}

	require.GreaterOrEqual(t, inputIdx, 0)

	require.Equal(
		t, callerSequence, funded.UnsignedTx.TxIn[inputIdx].Sequence,
	)

	fundedInput := funded.Inputs[inputIdx]
	require.Equal(
		t, txscript.SigHashNone|txscript.SigHashAnyOneCanPay,
		fundedInput.SighashType,
	)
	require.NotNil(t, fundedInput.WitnessUtxo)
	require.Len(t, fundedInput.Bip32Derivation, 1)

	// Assert: the caller's output metadata is still on the caller's
	// output, wherever sorting moved it to, and the change output is
	// somewhere else entirely.
	require.Len(t, funded.UnsignedTx.TxOut, 2)
	require.GreaterOrEqual(t, changeIndex, int32(0))

	paymentIdx := -1
	for i, txOut := range funded.UnsignedTx.TxOut {
		if txOut.Value == 400_000 {
			paymentIdx = i
		}
	}

	require.GreaterOrEqual(t, paymentIdx, 0)
	require.NotEqual(t, int32(paymentIdx), changeIndex)

	require.Equal(
		t, callerOutputScript, funded.Outputs[paymentIdx].WitnessScript,
	)

	// Assert: the change output carries the wallet's derivation and none
	// of the caller's metadata, since it is not the caller's output.
	require.Len(t, funded.Outputs[changeIndex].Bip32Derivation, 1)
	require.Nil(t, funded.Outputs[changeIndex].WitnessScript)
}

// TestFundPsbtDoesNotShareScriptMemory verifies that the funded packet holds
// none of the caller's memory.
//
// Copying a TxOut by value shares its script, so building the transaction
// intent from the caller's packet rather than the wallet's clone would leave
// the two holding the same array: a later write through the funded packet
// would reach back into the caller's.
func TestFundPsbtDoesNotShareScriptMemory(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	expectFundingLease(w, mocks, []wire.OutPoint{outPoint}, nil)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	tx.AddTxOut(&wire.TxOut{
		Value:    400_000,
		PkScript: append([]byte{0x00, 0x14}, make([]byte, 20)...),
	})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	before := packetSnapshot(t, packet)

	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})
	require.NoError(t, err)

	funded := result.Packet

	// Act: scribble over every script the funded packet came back with.
	for _, txOut := range funded.UnsignedTx.TxOut {
		for i := range txOut.PkScript {
			txOut.PkScript[i] = 0xff
		}
	}

	// Assert: the caller's packet is untouched by any of it.
	require.Equal(t, before, packetSnapshot(t, packet))
}

// TestFundPsbtChangeWatchFailure verifies that a failed change registration
// returns no packet, leaves the caller's packet untouched, and reserves no
// input, since reservation only runs after registration succeeds.
func TestFundPsbtChangeWatchFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Fund a packet that leaves change, replacing the fixture's
	// optional registration with a failure. No LeaseOutputs expectation is
	// registered, so any reservation would fail the mock.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	mocks.syncer.On("watchAddrs", w.lifetimeCtx, mock.Anything).
		Unset()
	mocks.syncer.On("watchAddrs", w.lifetimeCtx, mock.Anything).
		Return(errChainMock).Once()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	tx.AddTxOut(&wire.TxOut{
		Value:    400_000,
		PkScript: append([]byte{0x00, 0x14}, make([]byte, 20)...),
	})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	before := packetSnapshot(t, packet)

	// Act: Fund the packet through the public wrapper.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})

	// Assert: No packet is returned, the caller's packet is unchanged, and
	// no input was reserved.
	require.ErrorIs(t, err, errChainMock)
	require.Nil(t, result)
	require.Equal(t, before, packetSnapshot(t, packet))
	mocks.store.AssertNotCalled(t, "LeaseOutputs", mock.Anything,
		mock.Anything)
}

// TestFundPsbtRejectsContradictedUtxo verifies that a caller that tells the
// wallet something untrue about the wallet's own coin is refused, rather than
// being handed a packet that silently says something else than it asked for.
func TestFundPsbtRejectsContradictedUtxo(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	utxo := expectManualFundingSources(t, w, mocks, outPoint)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})

	paymentScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx.AddTxOut(&wire.TxOut{Value: 400_000, PkScript: paymentScript})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// The caller claims the input is worth more than the wallet's own
	// record of it says.
	packet.Inputs[0].WitnessUtxo = &wire.TxOut{
		Value:    utxo.Value * 2,
		PkScript: utxo.PkScript,
	}

	before := packetSnapshot(t, packet)

	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})

	require.ErrorIs(t, err, ErrConflictingInputMetadata)
	require.Nil(t, result)
	require.Equal(t, before, packetSnapshot(t, packet))
}

// TestFundPsbtRejectsFieldTheSpendDoesNotUse verifies that funding checks a
// caller's input records against how the wallet spends the coin. The fixture
// coin is P2WPKH, which reveals no script.
func TestFundPsbtRejectsFieldTheSpendDoesNotUse(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})

	paymentScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx.AddTxOut(&wire.TxOut{Value: 400_000, PkScript: paymentScript})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Inputs[0].WitnessScript = []byte{0x51}

	before := packetSnapshot(t, packet)

	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})

	require.ErrorIs(t, err, ErrConflictingInputMetadata)
	require.Nil(t, result)
	require.Equal(t, before, packetSnapshot(t, packet))
}

// TestFundPsbtDuplicateOutputs verifies that two outputs paying exactly the
// same amount to exactly the same script each keep their own metadata through
// funding, and that neither is mistaken for the change output.
//
// Nothing about these two outputs tells them apart, so anything that
// recognises an output by what it pays attributes one's metadata to the other,
// and can pick either as the change output.
func TestFundPsbtDuplicateOutputs(t *testing.T) {
	t.Parallel()

	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	expectFundingLease(w, mocks, []wire.OutPoint{outPoint}, nil)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})

	// Two outputs that are identical as far as the transaction is
	// concerned, told apart only by the metadata attached to each.
	paymentScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	tx.AddTxOut(&wire.TxOut{Value: 300_000, PkScript: paymentScript})
	tx.AddTxOut(&wire.TxOut{Value: 300_000, PkScript: paymentScript})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Outputs[0].WitnessScript = []byte{0xa0}
	packet.Outputs[1].WitnessScript = []byte{0xa1}

	before := packetSnapshot(t, packet)

	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})
	require.NoError(t, err)

	funded, changeIndex := result.Packet, result.ChangeIndex

	require.Equal(t, before, packetSnapshot(t, packet))

	// Both records survive, each still its own, and neither has been
	// duplicated over the other.
	tags := make([][]byte, 0, len(funded.Outputs))
	for i := range funded.Outputs {
		if int32(i) == changeIndex {
			continue
		}

		tags = append(tags, funded.Outputs[i].WitnessScript)
	}

	require.ElementsMatch(t, [][]byte{{0xa0}, {0xa1}}, tags)

	// The change output is the wallet's own: it carries the wallet's
	// derivation and none of the caller's tags.
	require.GreaterOrEqual(t, changeIndex, int32(0))
	require.Len(t, funded.Outputs[changeIndex].Bip32Derivation, 1)
	require.Nil(t, funded.Outputs[changeIndex].WitnessScript)
}

// testMalformedPacket returns a packet with one thing wrong with it, built
// around the outpoint the caller would be spending.
func testMalformedPacket(outPoint wire.OutPoint,
	mutation string) *psbt.Packet {

	packet := testFundingPacket(outPoint)
	packet.UnsignedTx.AddTxOut(&wire.TxOut{
		Value:    10_000,
		PkScript: append([]byte{0x00, 0x14}, make([]byte, 20)...),
	})
	packet.Outputs = make([]psbt.POutput, 1)

	switch mutation {
	case "duplicate outpoint":
		packet.UnsignedTx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: outPoint,
		})
		packet.Inputs = append(packet.Inputs, psbt.PInput{})

	case "unclassified field":
		packet.Unknowns = []*psbt.Unknown{{
			Key: []byte{0xfc}, Value: []byte{0x01},
		}}

	case "unsafe sighash":
		packet.Inputs[0].SighashType = txscript.SigHashSingle

	case "signed input":
		packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
			PubKey:    bytes.Repeat([]byte{0x02}, 33),
			Signature: testDerSig(),
		}}

	case "unusable derivation key":
		packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{{
			PubKey: []byte{0x02},
		}}
	}

	return packet
}

// TestFundPsbtRejectsMalformedPacket verifies that each admission rule refuses
// a packet at the public boundary, before the wallet acts on it.
//
// No dependency expectation is registered at all, not even the syncer's, so
// anything the wallet consults on the way to one of these rejections fails the
// test rather than passing unnoticed.
func TestFundPsbtRejectsMalformedPacket(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mutation string
		wantErr  error
	}{{
		name:     "a packet spending one outpoint twice",
		mutation: "duplicate outpoint",
		wantErr:  ErrDuplicateInput,
	}, {
		name:     "a packet carrying a field the wallet cannot name",
		mutation: "unclassified field",
		wantErr:  ErrUnclassifiedField,
	}, {
		name:     "a packet asking for a sighash funding cannot keep",
		mutation: "unsafe sighash",
		wantErr:  ErrUnsafeSighash,
	}, {
		name:     "a packet that is already signed",
		mutation: "signed input",
		wantErr:  ErrPacketSigned,
	}, {
		name:     "a packet whose derivation key does not parse",
		mutation: "unusable derivation key",
		wantErr:  ErrPacketMalformed,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w, mocks := createStartedWalletWithMocks(t)

			outPoint := wire.OutPoint{Hash: chainhash.Hash{9}}
			packet := testMalformedPacket(outPoint, tc.mutation)
			before := packetSnapshot(t, packet)

			result, err := w.FundPsbt(
				t.Context(), &FundIntent{
					Packet:  packet,
					FeeRate: defaultFeeRate,
				},
			)

			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, result)
			require.Equal(t, before, packetSnapshot(t, packet))
			mocks.store.AssertExpectations(t)
		})
	}
}

// TestFundPsbtKeepsTaprootParentTx verifies through FundPsbt that a caller
// spending a taproot input keeps the parent transaction it supplied.
//
// The wallet records a parent only for segwit v0, so a taproot input comes
// back from decoration without one. That makes it the case where the caller's
// record is the only one there is, and where dropping it would go unnoticed by
// any test that funds a segwit v0 input.
func TestFundPsbtKeepsTaprootParentTx(t *testing.T) {
	t.Parallel()

	// Arrange: a taproot UTXO the wallet owns, and a parent transaction
	// that genuinely hashes to the outpoint spending it.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	inputKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	inputAddr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(inputKey.PubKey()), &chainParams,
	)
	require.NoError(t, err)

	inputScript, err := txscript.PayToAddrScript(inputAddr)
	require.NoError(t, err)

	// The parent has to be built before the outpoint, because the outpoint
	// is its hash. Its output is the UTXO the fixture registers, so the
	// caller's two views of the spent output agree with each other and
	// with the wallet's.
	utxo := &wire.TxOut{Value: 1_000_000, PkScript: inputScript}

	parent := wire.NewMsgTx(2)
	parent.AddTxIn(&wire.TxIn{})
	parent.AddTxOut(utxo)

	outPoint := wire.OutPoint{Hash: parent.TxHash(), Index: 0}

	expectFundingSourcesForAddress(
		t, w, mocks, outPoint, inputAddr,
	)
	expectSignerDerivedAddressInfo(
		t, w, mocks, inputAddr, db.TaprootPubKey, inputKey.PubKey(),
	)
	// Probe script ownership before ordinary key-path decoration.
	mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1].Twice()
	expectFundingLease(w, mocks, []wire.OutPoint{outPoint}, nil)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	tx.AddTxOut(&wire.TxOut{
		Value:    400_000,
		PkScript: append([]byte{0x00, 0x14}, make([]byte, 20)...),
	})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Inputs[0].NonWitnessUtxo = parent
	packet.Inputs[0].WitnessUtxo = utxo
	// A matching caller key must survive the same agreement check that
	// refuses a contradictory key in the known-origin funding regression.
	packet.Inputs[0].TaprootInternalKey =
		schnorr.SerializePubKey(inputKey.PubKey())

	before := packetSnapshot(t, packet)

	// Act: Fund the caller-selected Taproot input while it carries its
	// parent, exercising preservation across input decoration and sorting.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})

	// Assert: the caller's packet is untouched, and its parent survived
	// onto the funded one.
	require.NoError(t, err)

	funded := result.Packet

	require.Equal(t, before, packetSnapshot(t, packet))

	inputIdx := -1
	for i, txIn := range funded.UnsignedTx.TxIn {
		if txIn.PreviousOutPoint == outPoint {
			inputIdx = i
		}
	}

	require.GreaterOrEqual(t, inputIdx, 0)

	fundedInput := funded.Inputs[inputIdx]
	require.Equal(t, parent, fundedInput.NonWitnessUtxo)
	require.Equal(
		t, packet.Inputs[0].TaprootInternalKey,
		fundedInput.TaprootInternalKey,
	)

	// The wallet supplies the taproot derivation for its own coin, and
	// records no parent for one, so this is the caller's record and not a
	// copy of anything the wallet wrote.
	require.Len(t, fundedInput.TaprootBip32Derivation, 1)
}

// TestFundPsbtInputLeasedBeforeDecoration verifies that a caller-selected
// input leased by another attempt after authoring accepted it, but before
// decoration read it, is reported with the documented unavailable-input error
// rather than the decoration-only ErrUtxoLocked.
func TestFundPsbtInputLeasedBeforeDecoration(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet funding one caller-selected input.
	// The first UTXO read, made by authoring, sees the input free, and the
	// second, made by decoration, sees it leased. Both ordered Once
	// expectations are registered ahead of the helper's repeatable read so
	// they take precedence, and are filled in once the helper has built
	// the input script. No lease expectation is registered, so a
	// reservation would fail the mock.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{8}, Index: 0}
	query := db.GetUtxoQuery{WalletID: w.id, OutPoint: outPoint}
	freeUtxo := &db.UtxoInfo{}
	leasedUtxo := &db.UtxoInfo{}

	mocks.store.On("GetUtxo", mock.Anything, query).
		Return(freeUtxo, nil).Once()
	mocks.store.On("GetUtxo", mock.Anything, query).
		Return(leasedUtxo, nil).Once()

	utxo := expectManualFundingSources(t, w, mocks, outPoint)
	*freeUtxo = db.UtxoInfo{
		OutPoint: outPoint,
		Amount:   btcutil.Amount(utxo.Value),
		PkScript: utxo.PkScript,
		Height:   1,
	}
	*leasedUtxo = *freeUtxo
	leasedUtxo.IsLocked = true

	// Decoration stops at the leased read, so the parent transaction and
	// input address lookups the helper registers for it never happen.
	for _, call := range mocks.store.ExpectedCalls {
		if call.Method == "GetTxDetail" || call.Method == "GetAddress" {
			call.Maybe()
		}
	}

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	tx.AddTxOut(&wire.TxOut{
		Value:    300_000,
		PkScript: validOutput.PkScript,
	})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		FeeRate: defaultFeeRate,
	})

	// Assert: The attempt reports the reservation's conflict identity, not
	// the decoration sentinel, and returns no packet.
	require.ErrorIs(t, err, ErrOutputAlreadyLocked)
	require.NotErrorIs(t, err, ErrUtxoLocked)
	require.Nil(t, result)
	mocks.store.AssertNotCalled(t, "LeaseOutputs", mock.Anything,
		mock.Anything)
}

// TestFundPsbtReservationFailure verifies that a funding attempt whose input
// reservation definitely fails returns no packet, maps each Store result onto
// the wallet-owned error identity without retrying, and makes no release,
// since a failed reservation leased nothing. The ambiguous commit, which does
// release, is covered by the TestFundPsbtAmbiguousReservation tests.
func TestFundPsbtReservationFailure(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		storeErr  error
		expectErr error
	}{
		{
			name:      "conflicting lease",
			storeErr:  db.ErrOutputAlreadyLeased,
			expectErr: ErrOutputAlreadyLocked,
		},
		{
			name:      "missing utxo",
			storeErr:  db.ErrUtxoNotFound,
			expectErr: ErrUnknownOutput,
		},
		{
			name:      "other store failure",
			storeErr:  errDb,
			expectErr: errDb,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Prepare a synced wallet funding one
			// caller-selected input, and make its lease call fail
			// with the case's Store error. The Once expectation
			// means a retry would fail the mock, and no release is
			// registered, so a cleanup attempt would fail it too.
			w, mocks := createStartedSQLWalletWithMocks(t)
			mocks.syncer.On("syncState").
				Return(syncStateSynced).Once()

			outPoint := wire.OutPoint{Hash: chainhash.Hash{7}, Index: 0}
			expectManualFundingSources(t, w, mocks, outPoint)
			expectFundingLease(
				w, mocks, []wire.OutPoint{outPoint}, tc.storeErr,
			)

			// Act: Fund the packet through the public API.
			result, err := w.FundPsbt(
				t.Context(), &FundIntent{
					Packet:  newCallerInputsPacket(t, outPoint),
					FeeRate: defaultFeeRate,
				},
			)

			// Assert: The attempt returns the mapped error and no
			// result, and is not reported as an ambiguous
			// reservation.
			require.ErrorIs(t, err, tc.expectErr)
			require.Nil(t, result)

			var resErr *FundReservationError
			require.NotErrorAs(t, err, &resErr)
		})
	}
}

// newCallerInputsPacket returns a packet that spends the given outpoints to one
// payment, the shape the completion-mode funding fixtures author.
func newCallerInputsPacket(t *testing.T,
	outPoints ...wire.OutPoint) *psbt.Packet {

	t.Helper()

	tx := wire.NewMsgTx(2)
	for _, outPoint := range outPoints {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outPoint})
	}

	tx.AddTxOut(&wire.TxOut{
		Value:    300_000,
		PkScript: validOutput.PkScript,
	})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	return packet
}

// expectCallerInputsFundingSources registers the reads a completion-mode
// funding run performs against several caller-selected UTXOs: the shared
// eligibility tip and change allocation once, and each input's own UTXO,
// parent transaction, and address lookups.
func expectCallerInputsFundingSources(t *testing.T, w *Wallet,
	mocks *mockWalletDeps, outPoints []wire.OutPoint) {

	t.Helper()

	expectManualFundingSources(t, w, mocks, outPoints[0])

	for _, outPoint := range outPoints[1:] {
		inputKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		inputAddr, err := address.NewAddressWitnessPubKeyHash(
			address.Hash160(inputKey.PubKey().SerializeCompressed()),
			&chainParams,
		)
		require.NoError(t, err)

		expectFundingInputForAddress(
			t, w, mocks, outPoint, inputAddr,
		)

		// These reservation scenarios use known origins; the shared
		// input reads leave address metadata to their caller.
		expectSignerDerivedAddressInfo(
			t, w, mocks, inputAddr, db.WitnessPubKey,
			inputKey.PubKey(),
		)
	}
}

// ambiguousFundingOutPoints returns the three caller-selected inputs the
// ambiguous-reservation tests fund, listed in the BIP 69 order the funded
// transaction keeps them in.
func ambiguousFundingOutPoints() []wire.OutPoint {
	return []wire.OutPoint{
		{Hash: chainhash.Hash{12}, Index: 0},
		{Hash: chainhash.Hash{13}, Index: 0},
		{Hash: chainhash.Hash{14}, Index: 0},
	}
}

// TestFundPsbtAmbiguousReservationReleasesInputs verifies that an ambiguous
// reservation releases every attempted input under the attempt's own lease ID
// before FundPsbt returns, and that a fully successful cleanup reports only
// the original reservation failure.
func TestFundPsbtAmbiguousReservationReleasesInputs(t *testing.T) {
	t.Parallel()

	// Arrange: Fund three caller-selected inputs whose reservation commit
	// is ambiguous, and make every release succeed. The Once releases
	// mean a skipped input or a retry would fail the mock.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoints := ambiguousFundingOutPoints()
	expectCallerInputsFundingSources(t, w, mocks, outPoints)
	leaseID := expectFundingLease(
		w, mocks, outPoints, db.ErrIndeterminateCommit,
	)
	expectFundingRelease(w, mocks, leaseID, outPoints[0], nil)
	expectFundingRelease(w, mocks, leaseID, outPoints[1], nil)
	expectFundingRelease(w, mocks, leaseID, outPoints[2], nil)

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  newCallerInputsPacket(t, outPoints...),
		FeeRate: defaultFeeRate,
	})

	// Assert: The ambiguous reservation is reported as a
	// FundReservationError naming the attempt's lease ID and inputs,
	// under the wallet-owned identity only, and no input is reported as a
	// failed release.
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, db.ErrIndeterminateCommit)

	var resErr *FundReservationError
	require.ErrorAs(t, err, &resErr)
	require.Equal(t, *leaseID, resErr.LeaseID)
	require.Equal(t, outPoints, resErr.Inputs)

	for _, outPoint := range outPoints {
		require.NotContains(t, err.Error(), outPoint.String())
	}
}

// TestFundPsbtAmbiguousReservationSkipsUnownedInputs verifies that cleanup
// leaves an input another attempt now owns with that owner, and treats an
// input that is no longer a wallet UTXO as having no lease left, without
// reporting either as a failed release.
func TestFundPsbtAmbiguousReservationSkipsUnownedInputs(t *testing.T) {
	t.Parallel()

	// Arrange: Fund three caller-selected inputs whose reservation commit
	// is ambiguous. The first input's release is refused because another
	// lease ID owns it, the second is released, and the third is no
	// longer a wallet UTXO.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoints := ambiguousFundingOutPoints()
	expectCallerInputsFundingSources(t, w, mocks, outPoints)
	leaseID := expectFundingLease(
		w, mocks, outPoints, db.ErrIndeterminateCommit,
	)
	expectFundingRelease(
		w, mocks, leaseID, outPoints[0], db.ErrOutputUnlockNotAllowed,
	)
	expectFundingRelease(w, mocks, leaseID, outPoints[1], nil)
	expectFundingRelease(
		w, mocks, leaseID, outPoints[2], db.ErrUtxoNotFound,
	)

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  newCallerInputsPacket(t, outPoints...),
		FeeRate: defaultFeeRate,
	})

	// Assert: Only the ambiguous reservation is reported. Neither refusal
	// surfaces as its own error identity or names its input.
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, db.ErrIndeterminateCommit)
	require.NotErrorIs(t, err, ErrOutputUnlockNotAllowed)
	require.NotErrorIs(t, err, ErrUnknownOutput)

	var resErr *FundReservationError
	require.ErrorAs(t, err, &resErr)
	require.Equal(t, *leaseID, resErr.LeaseID)
	require.Equal(t, outPoints, resErr.Inputs)

	for _, outPoint := range outPoints {
		require.NotContains(t, err.Error(), outPoint.String())
	}
}

// TestFundPsbtAmbiguousReservationReportsReleaseFailures verifies that a
// failed release does not stop cleanup of the remaining inputs, and that each
// failure is reported alongside the original reservation failure, so the
// caller knows which of the attempt's leases may remain.
func TestFundPsbtAmbiguousReservationReportsReleaseFailures(t *testing.T) {
	t.Parallel()

	// Arrange: Fund three caller-selected inputs whose reservation commit
	// is ambiguous. The first and last releases fail, while the middle
	// one, which runs after the first failure, succeeds.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoints := ambiguousFundingOutPoints()
	expectCallerInputsFundingSources(t, w, mocks, outPoints)
	leaseID := expectFundingLease(
		w, mocks, outPoints, db.ErrIndeterminateCommit,
	)
	expectFundingRelease(w, mocks, leaseID, outPoints[0], errDb)
	expectFundingRelease(w, mocks, leaseID, outPoints[1], nil)
	expectFundingRelease(w, mocks, leaseID, outPoints[2], errDb)

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  newCallerInputsPacket(t, outPoints...),
		FeeRate: defaultFeeRate,
	})

	// Assert: The FundReservationError reports the ambiguous reservation
	// and the release failures, naming exactly the two inputs whose
	// release failed.
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.ErrorIs(t, err, errDb)
	require.NotErrorIs(t, err, db.ErrIndeterminateCommit)

	var resErr *FundReservationError
	require.ErrorAs(t, err, &resErr)
	require.Equal(t, *leaseID, resErr.LeaseID)
	require.Equal(t, outPoints, resErr.Inputs)

	require.ErrorContains(t, err, outPoints[0].String())
	require.NotContains(t, err.Error(), outPoints[1].String())
	require.ErrorContains(t, err, outPoints[2].String())
}

// TestFundPsbtAmbiguousReservationReportsAmbiguousRelease verifies that a
// release whose own commit is ambiguous is reported as a failed release with
// the wallet's indeterminate identity, never as success and never as the
// Store sentinel.
func TestFundPsbtAmbiguousReservationReportsAmbiguousRelease(t *testing.T) {
	t.Parallel()

	// Arrange: Fund three caller-selected inputs whose reservation commit
	// is ambiguous, and make only the middle input's release ambiguous.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoints := ambiguousFundingOutPoints()
	expectCallerInputsFundingSources(t, w, mocks, outPoints)
	leaseID := expectFundingLease(
		w, mocks, outPoints, db.ErrIndeterminateCommit,
	)
	expectFundingRelease(w, mocks, leaseID, outPoints[0], nil)
	expectFundingRelease(
		w, mocks, leaseID, outPoints[1], db.ErrIndeterminateCommit,
	)
	expectFundingRelease(w, mocks, leaseID, outPoints[2], nil)

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  newCallerInputsPacket(t, outPoints...),
		FeeRate: defaultFeeRate,
	})

	// Assert: The ambiguous release is reported for its input alongside
	// the ambiguous reservation. Both carry only the wallet-owned
	// identity, which the reservation already matches, so the failed
	// release is told apart by the input it names.
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.NotErrorIs(t, err, db.ErrIndeterminateCommit)

	var resErr *FundReservationError
	require.ErrorAs(t, err, &resErr)
	require.Equal(t, *leaseID, resErr.LeaseID)
	require.Equal(t, outPoints, resErr.Inputs)

	require.NotContains(t, err.Error(), outPoints[0].String())
	require.ErrorContains(t, err, outPoints[1].String())
	require.NotContains(t, err.Error(), outPoints[2].String())
}

// TestFundPsbtAmbiguousReservationCleanupAfterCancel verifies that a caller
// canceling after admission does not abort the release of an ambiguous
// reservation: cleanup runs under a bounded context that is still live.
func TestFundPsbtAmbiguousReservationCleanupAfterCancel(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet funding one caller-selected input
	// whose reservation commit is ambiguous, and cancel the caller's
	// context while the reservation is in flight. The release records
	// the context it was handed.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{10}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	leaseID := expectFundingLease(
		w, mocks, []wire.OutPoint{outPoint}, db.ErrIndeterminateCommit,
	)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	leaseCall := mocks.store.ExpectedCalls[len(mocks.store.ExpectedCalls)-1]
	recordLeaseID := leaseCall.RunFn
	leaseCall.Run(func(args mock.Arguments) {
		recordLeaseID(args)
		cancel()
	})

	var (
		releaseCtxErr = errors.New("release not called")
		hasDeadline   bool
	)
	expectFundingRelease(w, mocks, leaseID, outPoint, nil).
		Run(func(args mock.Arguments) {
			releaseCtx, _ := args.Get(0).(context.Context)
			releaseCtxErr = releaseCtx.Err()
			_, hasDeadline = releaseCtx.Deadline()
		})

	// Act: Fund the packet through the public API.
	result, err := w.FundPsbt(ctx, &FundIntent{
		Packet:  newCallerInputsPacket(t, outPoint),
		FeeRate: defaultFeeRate,
	})

	// Assert: The attempt reports the ambiguous reservation, and the
	// release ran under a context that the caller's cancellation did not
	// reach but that is still bounded.
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrIndeterminateCommit)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NoError(t, releaseCtxErr)
	require.True(t, hasDeadline)
}

// TestFundPsbtAmbiguousReservationCleanupJoinedByStop verifies that the
// release of an ambiguous reservation is part of the admitted funding work:
// Stop waits for it to finish, so cleanup never races Store closure, and
// shutdown does not abort it.
func TestFundPsbtAmbiguousReservationCleanupJoinedByStop(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a synced wallet funding one caller-selected input
	// whose reservation commit is ambiguous, and hold the release until
	// Stop has begun.
	w, mocks := createSQLWalletWithMocks(t)
	startLoadedWalletForTest(t, w)
	mocks.syncer.On("syncState").Return(syncStateSynced).Once()
	mocks.vault.On("Lock").Return().Once()

	outPoint := wire.OutPoint{Hash: chainhash.Hash{11}, Index: 0}
	expectManualFundingSources(t, w, mocks, outPoint)
	leaseID := expectFundingLease(
		w, mocks, []wire.OutPoint{outPoint}, db.ErrIndeterminateCommit,
	)

	enteredChan := make(chan struct{})
	releaseChan := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseChan) })
	t.Cleanup(unblock)

	var releaseCtxErr error
	expectFundingRelease(w, mocks, leaseID, outPoint, nil).
		Run(func(args mock.Arguments) {
			close(enteredChan)
			<-releaseChan

			ctx, _ := args.Get(0).(context.Context)
			releaseCtxErr = ctx.Err()
		})

	packet := newCallerInputsPacket(t, outPoint)

	resultChan := make(chan error, 1)
	go func() {
		_, err := w.FundPsbt(t.Context(), &FundIntent{
			Packet:  packet,
			FeeRate: defaultFeeRate,
		})
		resultChan <- err
	}()

	<-enteredChan

	// Act: Begin Stop while the release is held, then let it finish.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	<-w.lifetimeCtx.Done()

	select {
	case <-stoppedChan:
		require.Fail(t, "stop returned before cleanup finished")

	default:
	}

	unblock()

	// Assert: Funding reports the ambiguous reservation, the release was
	// not canceled by shutdown, and Stop returns only after it.
	require.ErrorIs(t, <-resultChan, ErrIndeterminateCommit)
	require.NoError(t, <-stoppedChan)
	require.NoError(t, releaseCtxErr)
}

// TestSignPsbtReconcilesMatchingOrigins signs the actual output type when both
// origin formats agree, preserving both records across repeated public signing.
func TestSignPsbtReconcilesMatchingOrigins(t *testing.T) {
	t.Parallel()

	// Arrange: Add a matching opposite-family record to each real fixture.
	// Each packet still spends its original output with the fixture's key.
	_, pubKey := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	native := testP2WPKHSignPacket(t, 0)
	nativeOrigin := native.Inputs[0].Bip32Derivation[0]
	native.Inputs[0].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{
			{
				XOnlyPubKey:          nativeOrigin.PubKey[1:],
				Bip32Path:            nativeOrigin.Bip32Path,
				MasterKeyFingerprint: nativeOrigin.MasterKeyFingerprint,
			},
		}

	taproot := testTaprootSignPacket(t, testBip86Output(t, pubKey), nil)
	taprootOrigin := taproot.Inputs[0].TaprootBip32Derivation[0]
	taproot.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{
		{
			PubKey:               pubKey.SerializeCompressed(),
			Bip32Path:            taprootOrigin.Bip32Path,
			MasterKeyFingerprint: taprootOrigin.MasterKeyFingerprint,
		},
	}

	tests := []struct {
		name    string
		purpose uint32
		packet  *psbt.Packet
	}{
		{
			name:    "SegWit v0",
			purpose: 84,
			packet:  native,
		},
		{
			name:    "Taproot key path",
			purpose: 86,
			packet:  taproot,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Serve the wallet key through the mock vault.
			w, mocks := createUnlockedWalletWithMocks(t)
			key, _ := expectVaultSigner(
				t, mocks,
				waddrmgr.KeyScope{Purpose: tc.purpose, Coin: 1},
				waddrmgr.DerivationPath{},
			)
			t.Cleanup(key.Zero)

			before := clonePacket(tc.packet).Inputs[0]

			// Act: Sign once, then submit the signed packet again so
			// public authorization validates the emitted record.
			first, err := w.SignPsbt(
				t.Context(), &SignPsbtParams{Packet: tc.packet},
			)
			require.NoError(t, err)

			signed := clonePacket(tc.packet)
			second, err := w.SignPsbt(
				t.Context(), &SignPsbtParams{Packet: tc.packet},
			)

			// Assert: The real output was signed successfully and
			// verified on the second pass, with no duplicate signature,
			// new key lookup or replacement of either origin record.
			require.NoError(t, err)
			require.Equal(t, []uint32{0}, first.SignedInputs)
			require.Empty(t, second.SignedInputs)
			mocks.vault.AssertNumberOfCalls(t, "PubKey", 1)
			mocks.vault.AssertNumberOfCalls(t, "SignDigest", 1)
			require.Equal(t, signed, tc.packet)
			require.Equal(
				t, before.Bip32Derivation,
				tc.packet.Inputs[0].Bip32Derivation,
			)
			require.Equal(
				t, before.TaprootBip32Derivation,
				tc.packet.Inputs[0].TaprootBip32Derivation,
			)
		})
	}
}

// TestSignPsbtRejectsConflictingOrigins preserves strict metadata authorization
// when valid BIP32 and Taproot records disagree about one origin fact.
func TestSignPsbtRejectsConflictingOrigins(t *testing.T) {
	t.Parallel()

	// Arrange: Start from an owned, signable input and vary exactly one
	// well-formed origin fact. No Store lookup is authorized for any row.
	base := testP2WPKHSignPacket(t, 0)
	origin := base.Inputs[0].Bip32Derivation[0]
	foreign, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	t.Cleanup(foreign.Zero)

	otherPath := append([]uint32(nil), origin.Bip32Path...)
	otherPath[4]++

	tests := []struct {
		name   string
		origin psbt.TaprootBip32Derivation
	}{
		{
			name: "different public key",
			origin: psbt.TaprootBip32Derivation{
				XOnlyPubKey: schnorr.SerializePubKey(foreign.PubKey()),
				Bip32Path:   origin.Bip32Path,
			},
		},
		{
			name: "different path",
			origin: psbt.TaprootBip32Derivation{
				XOnlyPubKey: origin.PubKey[1:],
				Bip32Path:   otherPath,
			},
		},
		{
			name: "different fingerprint",
			origin: psbt.TaprootBip32Derivation{
				XOnlyPubKey:          origin.PubKey[1:],
				Bip32Path:            origin.Bip32Path,
				MasterKeyFingerprint: 1,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w, _ := createUnlockedWalletWithMocks(t)
			packet := clonePacket(base)
			packet.Inputs[0].TaprootBip32Derivation =
				[]*psbt.TaprootBip32Derivation{&tc.origin}
			before := packetSnapshot(t, packet)

			// Act: Submit conflicting origins to public signing before
			// selecting either signing algorithm or looking up a key.
			result, err := w.SignPsbt(
				t.Context(), &SignPsbtParams{Packet: packet},
			)

			// Assert: Ambiguity remains fatal, returns no result and
			// leaves the participant's original packet unchanged.
			require.ErrorIs(t, err, ErrAmbiguousDerivation)
			require.Nil(t, result)
			require.Equal(t, before, packetSnapshot(t, packet))
		})
	}
}

// TestFundPsbtNoLease verifies that FundIntent.NoLease skips input lease
// reservation and returns a zero LeaseID while still allocating and watching
// kept change.
func TestFundPsbtNoLease(t *testing.T) {
	t.Parallel()

	// Set up a synced SQL wallet mock with one spendable coin and kept
	// change, deliberately omitting any LeaseOutputs expectation.
	w, deps := createStartedSQLWalletWithMocks(t)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	fixture := expectDefaultAuthoringSources(t, w, deps)
	expectKeptChange(t, w, deps)

	deps.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: fixture.utxo.OutPoint,
	}).Return(&fixture.utxo, nil).Once()
	deps.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     fixture.utxo.OutPoint.Hash,
	}).Return(testStoreTxDetail(
		fixture.utxo.OutPoint.Hash, wire.NewTxOut(
			int64(fixture.utxo.Amount), fixture.utxo.PkScript,
		),
	), nil).Once()
	expectSignerDerivedAddressInfo(
		t, w, deps, fixture.inputAddr, db.WitnessPubKey,
		fixture.inputKey.PubKey(),
	)

	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(&wire.TxOut{
		Value:    50_000,
		PkScript: fixture.payment.PkScript,
	})
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	// Fund the PSBT with NoLease enabled so reservation is bypassed.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		Policy:  &InputsPolicy{},
		FeeRate: defaultFeeRate,
		NoLease: true,
	})

	// Confirm change was added and watched, LeaseID is zero, and no lease
	// was written.
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, wtxmgr.LockID{}, result.LeaseID)
	require.GreaterOrEqual(t, result.ChangeIndex, int32(0))
	deps.store.AssertNotCalled(
		t, "LeaseOutputs", mock.Anything, mock.Anything,
	)
}

// TestFundPsbtAdmitsLiveSyncing verifies that public FundPsbt admits
// syncStateLiveSyncing past canCreateTx and completes PSBT funding through
// mainLoop.
func TestFundPsbtAdmitsLiveSyncing(t *testing.T) {
	t.Parallel()

	// Arrange: Prepare a started SQL mock wallet whose syncer reports
	// syncStateLiveSyncing, one mature UTXO and its store/signer metadata
	// for PSBT decoration, a funding lease expectation, and an unsigned
	// packet carrying the fixture's 99,700-sat payment.
	w, mocks := createStartedSQLWalletWithMocks(t)
	mocks.syncer.On("syncState").Return(syncStateLiveSyncing).Once()
	fixture := expectDefaultAuthoringSources(t, w, mocks)

	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(&fixture.payment)
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	mocks.store.On("GetUtxo", mock.Anything, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: fixture.utxo.OutPoint,
	}).Return(&fixture.utxo, nil).Once()
	mocks.store.On("GetTxDetail", mock.Anything, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     fixture.utxo.OutPoint.Hash,
	}).Return(testStoreTxDetail(
		fixture.utxo.OutPoint.Hash, wire.NewTxOut(
			int64(fixture.utxo.Amount), fixture.utxo.PkScript,
		),
	), nil).Once()

	expectSignerDerivedAddressInfo(
		t, w, mocks, fixture.inputAddr, db.WitnessPubKey,
		fixture.inputKey.PubKey(),
	)

	leaseID := expectFundingLease(
		w, mocks, []wire.OutPoint{fixture.utxo.OutPoint}, nil,
	)

	// Act: Call FundPsbt while the syncer is live-syncing so the request
	// passes canCreateTx and completes through mainLoop.
	result, err := w.FundPsbt(t.Context(), &FundIntent{
		Packet:  packet,
		Policy:  &InputsPolicy{},
		FeeRate: defaultFeeRate,
	})

	// Assert: Confirm FundPsbt succeeded, returned the reserved lease ID,
	// produced no change output, and funded the packet with the fixture UTXO.
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, *leaseID, result.LeaseID)
	require.Equal(t, int32(-1), result.ChangeIndex)
	require.Len(t, result.Packet.UnsignedTx.TxIn, 1)
	require.Equal(t, fixture.utxo.OutPoint,
		result.Packet.UnsignedTx.TxIn[0].PreviousOutPoint)
}
