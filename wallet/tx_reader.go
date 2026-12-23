// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

var (
	// ErrTxNotFound is returned when a transaction is not found in the
	// store.
	ErrTxNotFound = errors.New("tx not found")

	// ErrNilTxDetailMsgTx is returned when a store detail row violates the
	// TxDetailInfo contract and omits the parsed transaction. Callers can
	// match this error with errors.Is.
	ErrNilTxDetailMsgTx = errors.New("tx detail MsgTx is nil")

	// ErrInvalidTxStatus is returned when the store supplies a persisted
	// transaction status that the public wallet API cannot represent. Callers
	// can match this error with errors.Is.
	ErrInvalidTxStatus = errors.New("invalid tx status")
)

// TxQuery defines parameters for querying wallet transactions.
type TxQuery struct {
	// StartHeight is the inclusive start height; negative starts unmined.
	StartHeight int32

	// EndHeight is the inclusive end height; negative includes unmined.
	EndHeight int32

	// Account filters to txns touching the named account; empty lists all.
	Account string

	// Label filters to txns whose label equals it exactly, case-sensitively;
	// empty lists all. It combines with Account, and filtering keeps the
	// order of the remaining txns.
	Label string
}

// TxReader provides an interface for querying tx history.
type TxReader interface {
	// GetTx returns a detailed description of a tx given its tx hash.
	GetTx(ctx context.Context, txHash chainhash.Hash) (*TxDetail, error)

	// ListTxns returns detailed transaction views matching the given query.
	ListTxns(ctx context.Context, query TxQuery) ([]*TxDetail, error)
}

// A compile-time assertion to ensure that Wallet implements the TxReader
// interface.
var _ TxReader = (*Wallet)(nil)

// Output contains details for a tx output.
type Output struct {
	// Addresses are the addresses associated with the output script.
	Addresses []address.Address

	// PkScript is the raw output script.
	PkScript []byte

	// Index is the index of the output in the tx.
	Index int

	// Amount is the value of the output.
	Amount btcutil.Amount

	// Type is the script class of the output.
	Type txscript.ScriptClass

	// IsOurs is true if the output is controlled by the wallet.
	IsOurs bool
}

// PrevOut describes a tx input.
type PrevOut struct {
	// OutPoint is the unique reference to the output being spent.
	OutPoint wire.OutPoint

	// IsOurs is true if the input spends an output controlled by the
	// wallet.
	IsOurs bool
}

// BlockDetails contains details about the block that includes a tx.
type BlockDetails struct {
	// Hash is the hash of the block.
	Hash chainhash.Hash

	// Height is the height of the block.
	Height int32

	// Timestamp is the unix timestamp of the block.
	Timestamp int64
}

// TxStatus describes the wallet-relative validity of a transaction.
//
// SQL-backed readers can return every persisted status because they retain
// terminal transaction attempts for audit history. The kvdb backend only
// returns TxStatusPending or TxStatusPublished because its legacy store does
// not retain terminal attempts.
type TxStatus uint8

// txStatusUnknownString keeps unset and unsupported values on the same public
// fallback representation.
const txStatusUnknownString = "unknown"

const (
	// TxStatusUnknown identifies an unset or unrecognized public transaction
	// status. Wallet readers do not return this status for a valid store row.
	TxStatusUnknown TxStatus = iota

	// TxStatusPending identifies a locally-authored transaction retained
	// before the wallet records it for publication.
	TxStatusPending

	// TxStatusPublished identifies active wallet history observed from the
	// chain or recorded for publication and rebroadcast. It includes retained
	// attempts with unknown outcomes and does not prove network acceptance.
	// Block distinguishes confirmed from unconfirmed transactions.
	TxStatusPublished

	// TxStatusReplaced identifies a transaction invalidated by an RBF
	// replacement.
	TxStatusReplaced

	// TxStatusFailed identifies a transaction invalidated by a conflicting
	// spend.
	TxStatusFailed

	// TxStatusOrphaned identifies a coinbase transaction disconnected from
	// the best chain.
	TxStatusOrphaned
)

// String returns the caller-facing name of the transaction status. Unmapped
// values render as unknown instead of exposing an internal numeric code.
func (s TxStatus) String() string {
	switch s {
	case TxStatusUnknown:
		return txStatusUnknownString

	case TxStatusPending:
		return "pending"

	case TxStatusPublished:
		return "published"

	case TxStatusReplaced:
		return "replaced"

	case TxStatusFailed:
		return "failed"

	case TxStatusOrphaned:
		return "orphaned"

	default:
		return txStatusUnknownString
	}
}

// TxDetail describes a tx relevant to a wallet. This is a flattened
// and information-dense structure designed to be returned by the TxReader
// interface.
type TxDetail struct {
	// Hash is the tx hash.
	Hash chainhash.Hash

	// RawTx is the serialized tx.
	RawTx []byte

	// Value is the net value of this tx (in satoshis) from the
	// POV of the wallet.
	Value btcutil.Amount

	// Fee is the total fee in satoshis paid by this tx.
	//
	// NOTE: This is only calculated if all inputs are known to the wallet.
	// Otherwise, it will be zero.
	//
	// TODO(yy): This should also be calculated for txns with external
	// inputs. This requires adding a `GetRawTransaction` method to the
	// `chain.Interface`.
	Fee btcutil.Amount

	// FeeRate is the fee rate of the tx in sat/vbyte.
	//
	// NOTE: This is only calculated if all inputs are known to the wallet.
	// Otherwise, it will be zero.
	FeeRate btcunit.SatPerVByte

	// Weight is the tx's weight.
	Weight btcunit.WeightUnit

	// Confirmations is the number of confirmations this tx has.
	// This will be 0 for unconfirmed txns.
	Confirmations int32

	// Block contains details of the block that includes this tx.
	Block *BlockDetails

	// Status is the wallet-relative validity state of the transaction.
	Status TxStatus

	// ReceivedTime is the time the tx was received by the wallet.
	ReceivedTime time.Time

	// Outputs contains data for each tx output.
	Outputs []Output

	// PrevOuts are the inputs for the tx.
	PrevOuts []PrevOut

	// Label is an optional tx label.
	Label string
}

// getTxReq owns the value hash until the accepted detail lookup finishes.
type getTxReq struct {
	reqCtx

	txHash   chainhash.Hash
	respChan chan txDetailResp
}

// txDetailResp retains a completed detail independently of its waiting caller.
type txDetailResp struct {
	detail *TxDetail
	err    error
}

// listTxnsReq keeps range and tip reads within the same accepted request.
type listTxnsReq struct {
	reqCtx

	query    TxQuery
	respChan chan txDetailsResp
}

// txDetailsResp delivers a complete history result after cancellation or Stop.
type txDetailsResp struct {
	details []*TxDetail
	err     error
}

// GetTx returns a detailed description of a tx given its tx hash.
//
// NOTE: This method is part of the TxReader interface.
func (w *Wallet) GetTx(ctx context.Context, txHash chainhash.Hash) (
	*TxDetail, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := getTxReq{
		reqCtx:   reqCtx{ctx: ctx},
		txHash:   txHash,
		respChan: make(chan txDetailResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.detail, result.err
}

// ListTxns returns detailed transaction views matching the given query.
//
// NOTE: This method is part of the TxReader interface.
func (w *Wallet) ListTxns(ctx context.Context, query TxQuery) (
	[]*TxDetail, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := listTxnsReq{
		reqCtx:   reqCtx{ctx: ctx},
		query:    query,
		respChan: make(chan txDetailsResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.details, result.err
}

// handleGetTx delivers the result of an accepted component request.
func (w *Wallet) handleGetTx(r getTxReq) {
	// Query the store before resolving the tip so misses skip the tip
	// lookup and SQL hits reuse the synced height read with the row.
	txDetails, err := w.loadTxDetail(r.ctx, r.txHash)
	if err != nil {
		r.respChan <- txDetailResp{err: err}

		return
	}

	// KVDB wallets keep reading their in-memory address store.
	currentHeight := txDetails.SyncedHeight
	if w.addrStore != nil {
		currentHeight = w.addrStore.SyncedTo().Height
	}

	detail, err := w.buildTxDetailFromStore(txDetails, currentHeight)
	r.respChan <- txDetailResp{detail: detail, err: err}
}

// getTxDetail loads one transaction through the detailed store path and builds
// the full wallet response.
func (w *Wallet) getTxDetail(ctx context.Context, txHash chainhash.Hash,
	currentHeight int32) (*TxDetail, error) {

	txDetails, err := w.loadTxDetail(ctx, txHash)
	if err != nil {
		return nil, err
	}

	return w.buildTxDetailFromStore(txDetails, currentHeight)
}

// loadTxDetail reads one transaction's store detail and maps a miss to
// ErrTxNotFound.
func (w *Wallet) loadTxDetail(ctx context.Context,
	txHash chainhash.Hash) (*db.TxDetailInfo, error) {

	txDetails, err := w.store.GetTxDetail(ctx, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     txHash,
	})
	if err != nil {
		if errors.Is(err, db.ErrTxNotFound) {
			return nil, ErrTxNotFound
		}

		return nil, fmt.Errorf("get tx detail: %w", err)
	}

	return txDetails, nil
}

// handleListTxns delivers the result of an accepted component request.
func (w *Wallet) handleListTxns(r listTxnsReq) {
	// Keep the accepted tip read with the existing transaction-list mapper.
	// Reuse the existing detailed mapper with the accepted tip snapshot.
	currentHeight := w.SyncedTo().Height

	details, err := w.listTxDetails(r.ctx, r.query, currentHeight)
	r.respChan <- txDetailsResp{details: details, err: err}
}

// listTxDetails loads detailed transactions over the requested wallet range,
// applies any optional account filter, and builds full wallet responses. The
// store applies the label filter, so non-matching rows are never returned here.
func (w *Wallet) listTxDetails(ctx context.Context, query TxQuery,
	currentHeight int32) ([]*TxDetail, error) {

	records, err := w.store.ListTxDetails(ctx, db.ListTxDetailsQuery{
		WalletID:    w.id,
		StartHeight: query.StartHeight,
		EndHeight:   query.EndHeight,
		Label:       query.Label,
	})
	if err != nil {
		return nil, fmt.Errorf("list tx details: %w", err)
	}

	// Filter on internal edge ownership before converting rows so
	// non-matching txns skip decoding and public detail types stay narrow.
	details := make([]*TxDetail, 0, len(records))
	for i := range records {
		if !txDetailMatchesAccount(&records[i], query.Account) {
			continue
		}

		txDetail, err := w.buildTxDetailFromStore(&records[i], currentHeight)
		if err != nil {
			return nil, err
		}

		details = append(details, txDetail)
	}

	return details, nil
}

// txDetailMatchesAccount reports whether a store detail row matches the
// requested account filter.
func txDetailMatchesAccount(detail *db.TxDetailInfo, account string) bool {
	if account == "" {
		return true
	}

	// Check owned outputs first so receipts and change short-circuit; fall
	// through to owned inputs to retain spend-only txns paying externally.
	hasOut := slices.ContainsFunc(
		detail.OwnedOutputs,
		func(out db.TxOwnedOutput) bool {
			return out.AccountName == account
		},
	)
	if hasOut {
		return true
	}

	return slices.ContainsFunc(
		detail.OwnedInputs,
		func(in db.TxOwnedInput) bool {
			return in.AccountName == account
		},
	)
}

// buildTxDetailFromStore builds a wallet tx response from the db-native detail
// shape returned by db.Store.
func (w *Wallet) buildTxDetailFromStore(txDetails *db.TxDetailInfo,
	currentHeight int32) (*TxDetail, error) {

	if txDetails.MsgTx == nil {
		return nil, ErrNilTxDetailMsgTx
	}

	status, err := txStatusFromDB(txDetails.Status)
	if err != nil {
		return nil, fmt.Errorf("convert tx status: %w", err)
	}

	msgTx := txDetails.MsgTx

	details := buildBasicTxDetail(
		txDetails.Hash, txDetails.SerializedTx, txDetails.Label,
		txDetails.Received, msgTx,
	)
	details.Status = status

	w.populateBlockDetails(details, txDetails.Block, currentHeight)
	w.calculateValueAndFeeFromStore(details, txDetails, msgTx)
	w.populateOutputs(details, msgTx, txDetails.OwnedOutputs)
	w.populatePrevOuts(details, msgTx, txDetails.OwnedInputs)

	return details, nil
}

// txStatusFromDB converts the internal store status into the public wallet
// status without coupling their enum values.
func txStatusFromDB(status db.TxStatus) (TxStatus, error) {
	switch status {
	case db.TxStatusPending:
		return TxStatusPending, nil

	case db.TxStatusPublished:
		return TxStatusPublished, nil

	case db.TxStatusReplaced:
		return TxStatusReplaced, nil

	case db.TxStatusFailed:
		return TxStatusFailed, nil

	case db.TxStatusOrphaned:
		return TxStatusOrphaned, nil

	default:
		return TxStatusUnknown, fmt.Errorf(
			"%w: %d", ErrInvalidTxStatus, status,
		)
	}
}

// buildBasicTxDetail builds the common non-wallet-relative fields for one tx
// response.
func buildBasicTxDetail(hash chainhash.Hash, rawTx []byte, label string,
	received time.Time, msgTx *wire.MsgTx) *TxDetail {

	txWeight := blockchain.GetTransactionWeight(
		btcutil.NewTx(msgTx),
	)

	return &TxDetail{
		Hash:         hash,
		RawTx:        rawTx,
		Label:        label,
		ReceivedTime: received,
		Weight:       safeInt64ToWeightUnit(txWeight),
		FeeRate:      btcunit.ZeroSatPerVByte,
	}
}

// populateBlockDetails populates the block details for the given TxDetail.
func (w *Wallet) populateBlockDetails(details *TxDetail, block *db.Block,
	currentHeight int32) {

	if block == nil {
		return
	}

	height, ok := safeUint32ToInt32(block.Height)
	if !ok {
		log.Warnf("Block height %d out of int32 range", block.Height)

		return
	}

	details.Block = &BlockDetails{
		Hash:      block.Hash,
		Height:    height,
		Timestamp: block.Timestamp.Unix(),
	}

	details.Confirmations = calcConf(height, currentHeight)
}

// calculateValueAndFeeFromStore calculates the value and fee for the given
// store-backed TxDetail.
func (w *Wallet) calculateValueAndFeeFromStore(details *TxDetail,
	txDetails *db.TxDetailInfo, msgTx *wire.MsgTx) {

	var balanceDelta btcutil.Amount
	for _, debit := range txDetails.OwnedInputs {
		balanceDelta -= debit.Amount
	}

	for _, credit := range txDetails.OwnedOutputs {
		balanceDelta += credit.Amount
	}

	details.Value = balanceDelta

	// If not all inputs are ours, we can't calculate the total fee because
	// external input values are unknown.
	if len(txDetails.OwnedInputs) != len(msgTx.TxIn) {
		return
	}

	var totalInput btcutil.Amount
	for _, debit := range txDetails.OwnedInputs {
		totalInput += debit.Amount
	}

	var totalOutput btcutil.Amount
	for _, txOut := range msgTx.TxOut {
		totalOutput += btcutil.Amount(txOut.Value)
	}

	details.Fee = totalInput - totalOutput
	details.FeeRate = btcunit.CalcSatPerVByte(
		details.Fee, details.Weight.ToVB(),
	)
}

// smallOwnedEdgeLimit bounds the owned-edge count where populateOutputs and
// populatePrevOuts scan linearly rather than allocating a lookup map.
const smallOwnedEdgeLimit = 8

// ownedEdgeIndexMap builds an index-membership map when items exceed
// smallOwnedEdgeLimit so large multi-edge transactions keep O(1) lookups
// while typical transactions avoid map heap allocations.
func ownedEdgeIndexMap[T any](items []T,
	index func(T) uint32) map[uint32]struct{} {

	if len(items) <= smallOwnedEdgeLimit {
		return nil
	}

	edgeMap := make(map[uint32]struct{}, len(items))
	for _, item := range items {
		edgeMap[index(item)] = struct{}{}
	}

	return edgeMap
}

// isOwnedEdge reports whether idx is present in the prebuilt edge map (when
// non-nil) or in items via linear scan.
func isOwnedEdge[T any](items []T, edgeMap map[uint32]struct{}, idx uint32,
	index func(T) uint32) bool {

	if edgeMap != nil {
		_, ok := edgeMap[idx]
		return ok
	}

	for _, item := range items {
		if index(item) == idx {
			return true
		}
	}

	return false
}

// ownedOutputIndex returns the output index of an owned output edge.
func ownedOutputIndex(out db.TxOwnedOutput) uint32 {
	return out.Index
}

// ownedInputIndex returns the input index of an owned input edge.
func ownedInputIndex(in db.TxOwnedInput) uint32 {
	return in.Index
}

// populateOutputs populates outputs for a store-backed TxDetail.
func (w *Wallet) populateOutputs(details *TxDetail, msgTx *wire.MsgTx,
	ownedOutputs []db.TxOwnedOutput) {

	isOurAddress := ownedEdgeIndexMap(ownedOutputs, ownedOutputIndex)

	details.Outputs = make([]Output, 0, len(msgTx.TxOut))

	for i, txOut := range msgTx.TxOut {
		sc, outAddresses, _, err := txscript.ExtractPkScriptAddrs(
			txOut.PkScript, w.cfg.ChainParams,
		)

		var addresses []address.Address
		if err != nil {
			log.Warnf("Cannot extract addresses from pkScript for "+
				"tx %v, output %d: %v", details.Hash, i, err)
		} else {
			addresses = outAddresses
		}

		idx, ok := safeIntToUint32(i)
		if !ok {
			log.Warnf("Output index %d out of uint32 range", i)
			continue
		}

		details.Outputs = append(details.Outputs, Output{
			Type:      sc,
			Addresses: addresses,
			PkScript:  txOut.PkScript,
			Index:     i,
			Amount:    btcutil.Amount(txOut.Value),
			IsOurs: isOwnedEdge(
				ownedOutputs, isOurAddress, idx,
				ownedOutputIndex,
			),
		})
	}
}

// populatePrevOuts populates prevouts for a store-backed TxDetail.
func (w *Wallet) populatePrevOuts(details *TxDetail, msgTx *wire.MsgTx,
	ownedInputs []db.TxOwnedInput) {

	isOurOutput := ownedEdgeIndexMap(ownedInputs, ownedInputIndex)

	details.PrevOuts = make([]PrevOut, 0, len(msgTx.TxIn))

	for i, txIn := range msgTx.TxIn {
		idx, ok := safeIntToUint32(i)
		if !ok {
			log.Warnf("Input index %d out of uint32 range", i)
			continue
		}

		details.PrevOuts = append(details.PrevOuts, PrevOut{
			OutPoint: txIn.PreviousOutPoint,
			IsOurs: isOwnedEdge(
				ownedInputs, isOurOutput, idx, ownedInputIndex,
			),
		})
	}
}

// safeInt64ToWeightUnit converts an int64 to a unit.WeightUnit, ensuring the
// value is non-negative.
func safeInt64ToWeightUnit(w int64) btcunit.WeightUnit {
	if w < 0 {
		return btcunit.NewWeightUnit(0)
	}

	return btcunit.NewWeightUnit(uint64(w))
}

// safeIntToUint32 converts an int to a uint32, returning false if the
// conversion would overflow.
func safeIntToUint32(i int) (uint32, bool) {
	// Check through the shared wide conversion so MaxUint32 never needs
	// to fit into the platform's int on 32-bit targets.
	value, err := db.Int64ToUint32(int64(i))
	return value, err == nil
}

// safeUint32ToInt32 converts a uint32 to an int32, returning false if the
// conversion would overflow.
func safeUint32ToInt32(u uint32) (int32, bool) {
	if u > math.MaxInt32 {
		return 0, false
	}

	return int32(u), true
}

// clone isolates mutable data before consumers can read concurrently
// with fan-out. Address objects remain read-only under the stream's contract.
func (td *TxDetail) clone() *TxDetail {
	owned := *td
	owned.RawTx = slices.Clone(td.RawTx)
	owned.PrevOuts = slices.Clone(td.PrevOuts)
	owned.Outputs = slices.Clone(td.Outputs)

	for i := range owned.Outputs {
		owned.Outputs[i].PkScript = slices.Clone(td.Outputs[i].PkScript)
		owned.Outputs[i].Addresses = slices.Clone(td.Outputs[i].Addresses)
	}

	if td.Block != nil {
		block := *td.Block
		owned.Block = &block
	}

	return &owned
}
