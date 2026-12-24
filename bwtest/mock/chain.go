// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package mock

import (
	"context"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
)

// Chain is a testify mock implementation of chain.Interface. Every
// method that runs through wallet code paths under test must have an
// expectation configured via .On("Method", args...).Return(...) — calls
// without a matching expectation panic, by design. Use .Maybe() for
// methods whose specific behavior is not under test.
type Chain struct {
	mock.Mock
}

// A compile-time assertion to ensure that Chain implements the
// chain.Interface.
var _ chain.Interface = (*Chain)(nil)

// NewGenesisChain supplies a regression-genesis fixture for Wallet startup.
// An unsynced backend waits for cancellation; a current backend can finish
// syncing at genesis without scanning. Startup calls are optional because
// scheduling and empty/reopened Wallets differ. Cleanup verifies expectations
// once, after callers' later Wallet and container cleanup has completed.
func NewGenesisChain(tb testing.TB, current bool) *Chain {
	tb.Helper()

	params := &chaincfg.RegressionNetParams
	m := &Chain{}

	// Tests can replace these defaults when registration is under test.
	sub := &EventSubscription{}
	sub.On("BlockEvents").Return((<-chan chain.Event)(nil)).Maybe()
	sub.On("MempoolTxns").Return((<-chan *wtxmgr.TxRecord)(nil)).Maybe()
	sub.On("Done").Return((<-chan struct{})(nil)).Maybe()
	sub.On("Err").Return(nil).Maybe()
	sub.On("Cancel").Return().Maybe()
	sub.On("WatchAddrs", mock.Anything, mock.Anything).Return(
		func(ctx context.Context, addrs []address.Address) error {
			return m.WatchAddrsFromTip(ctx, addrs)
		},
	).Maybe()
	sub.On("WatchOutputs", mock.Anything, mock.Anything).Return(
		func(_ context.Context, points []*wire.OutPoint) error {
			return m.NotifySpent(points)
		},
	).Maybe()

	m.On("BackEnd").Return("mock").Maybe()
	m.On("Notifications").Return((<-chan any)(nil)).Maybe()
	m.On("SubscribeChainEvents", mock.Anything).Return(sub).Maybe()
	m.On("WatchAddrsFromTip", mock.Anything, mock.Anything).
		Return(nil).Maybe()
	m.On("NotifySpent", mock.Anything).Return(nil).Maybe()
	m.On("IsCurrent").Return(current).Maybe()

	// Only a current backend subscribes after completing startup sync.
	if current {
		m.On("NotifyBlocks").Return(nil).Maybe()
	}

	m.On("GetBestBlock").Return(
		params.GenesisHash, int32(0), nil,
	).Maybe()
	m.On("GetBestBlockStamp", mock.Anything).Return(
		&waddrmgr.BlockStamp{
			Hash:      *params.GenesisHash,
			Height:    0,
			Timestamp: params.GenesisBlock.Header.Timestamp,
		}, nil,
	).Maybe()
	m.On("GetBlockHash", int64(0)).Return(
		params.GenesisHash, nil,
	).Maybe()
	m.On("GetBlockHeader", params.GenesisHash).Return(
		&params.GenesisBlock.Header, nil,
	).Maybe()
	tb.Cleanup(func() {
		m.AssertExpectations(tb)
	})

	return m
}

// Start implements the chain.Interface interface.
func (m *Chain) Start(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

// Stop implements the chain.Interface interface.
func (m *Chain) Stop() {
	m.Called()
}

// WaitForShutdown implements the chain.Interface interface.
func (m *Chain) WaitForShutdown() {
	m.Called()
}

// GetBestBlock implements the chain.Interface interface.
func (m *Chain) GetBestBlock() (*chainhash.Hash, int32, error) {
	args := m.Called()
	hash, _ := args.Get(0).(*chainhash.Hash)

	return hash, args.Get(1).(int32), args.Error(2)
}

// GetBestBlockStamp implements the chain.Interface interface.
func (m *Chain) GetBestBlockStamp(
	ctx context.Context) (*waddrmgr.BlockStamp, error) {

	args := m.Called(ctx)
	stamp, _ := args.Get(0).(*waddrmgr.BlockStamp)

	return stamp, args.Error(1)
}

// GetBlock implements the chain.Interface interface.
func (m *Chain) GetBlock(hash *chainhash.Hash) (*wire.MsgBlock, error) {
	args := m.Called(hash)
	block, _ := args.Get(0).(*wire.MsgBlock)

	return block, args.Error(1)
}

// GetBlockHash implements the chain.Interface interface.
func (m *Chain) GetBlockHash(height int64) (*chainhash.Hash, error) {
	args := m.Called(height)
	hash, _ := args.Get(0).(*chainhash.Hash)

	return hash, args.Error(1)
}

// GetBlockHeader implements the chain.Interface interface.
func (m *Chain) GetBlockHeader(
	hash *chainhash.Hash) (*wire.BlockHeader, error) {

	args := m.Called(hash)
	header, _ := args.Get(0).(*wire.BlockHeader)

	return header, args.Error(1)
}

// GetBlockHashes implements the chain.Interface interface.
func (m *Chain) GetBlockHashes(start, end int64) ([]chainhash.Hash, error) {
	args := m.Called(start, end)
	return args.Get(0).([]chainhash.Hash), args.Error(1)
}

// GetBlockHeaders implements the chain.Interface interface.
func (m *Chain) GetBlockHeaders(
	hashes []chainhash.Hash) ([]*wire.BlockHeader, error) {

	args := m.Called(hashes)
	return args.Get(0).([]*wire.BlockHeader), args.Error(1)
}

// GetCFilters implements the chain.Interface interface.
func (m *Chain) GetCFilters(hashes []chainhash.Hash,
	filterType wire.FilterType) ([]*gcs.Filter, error) {

	args := m.Called(hashes, filterType)
	return args.Get(0).([]*gcs.Filter), args.Error(1)
}

// GetBlocks implements the chain.Interface interface.
func (m *Chain) GetBlocks(
	hashes []chainhash.Hash) ([]*wire.MsgBlock, error) {

	args := m.Called(hashes)
	return args.Get(0).([]*wire.MsgBlock), args.Error(1)
}

// IsCurrent implements the chain.Interface interface.
func (m *Chain) IsCurrent() bool {
	args := m.Called()
	return args.Bool(0)
}

// GetCFilter implements the chain.Interface interface.
func (m *Chain) GetCFilter(hash *chainhash.Hash,
	filterType wire.FilterType) (*gcs.Filter, error) {

	args := m.Called(hash, filterType)
	return args.Get(0).(*gcs.Filter), args.Error(1)
}

// FilterBlocks implements the chain.Interface interface.
func (m *Chain) FilterBlocks(req *chain.FilterBlocksRequest) (
	*chain.FilterBlocksResponse, error) {

	args := m.Called(req)
	return args.Get(0).(*chain.FilterBlocksResponse), args.Error(1)
}

// BlockStamp implements the chain.Interface interface.
func (m *Chain) BlockStamp() (*waddrmgr.BlockStamp, error) {
	args := m.Called()
	return args.Get(0).(*waddrmgr.BlockStamp), args.Error(1)
}

// SendRawTransaction implements the chain.Interface interface.
func (m *Chain) SendRawTransaction(tx *wire.MsgTx,
	allowHighFees bool) (*chainhash.Hash, error) {

	args := m.Called(tx, allowHighFees)
	hash, _ := args.Get(0).(*chainhash.Hash)

	return hash, args.Error(1)
}

// Rescan implements the chain.Interface interface.
func (m *Chain) Rescan(hash *chainhash.Hash, addrs []address.Address,
	outpoints map[wire.OutPoint]address.Address) error {

	args := m.Called(hash, addrs, outpoints)
	return args.Error(0)
}

// NotifyReceived implements the chain.Interface interface.
func (m *Chain) NotifyReceived(addrs []address.Address) error {
	args := m.Called(addrs)
	return args.Error(0)
}

// NotifySpent implements the chain.Interface interface.
func (m *Chain) NotifySpent(points []*wire.OutPoint) error {
	args := m.Called(points)
	return args.Error(0)
}

// WatchAddrsFromTip implements the chain.Interface interface and delegates the
// full contextual call through mock.Mock so tests can assert the live-watch
// delivery boundary explicitly.
func (m *Chain) WatchAddrsFromTip(ctx context.Context,
	addrs []address.Address) error {

	args := m.Called(ctx, addrs)
	return args.Error(0)
}

// NotifyBlocks implements the chain.Interface interface.
func (m *Chain) NotifyBlocks() error {
	args := m.Called()
	return args.Error(0)
}

// Notifications implements the chain.Interface interface.
func (m *Chain) Notifications() <-chan any {
	args := m.Called()
	return args.Get(0).(<-chan any)
}

// SubscribeChainEvents returns the stream arranged for the caller.
func (m *Chain) SubscribeChainEvents(
	ctx context.Context) chain.EventSubscription {

	args := m.Called(ctx)
	sub, _ := args.Get(0).(chain.EventSubscription)

	return sub
}

// BackEnd implements the chain.Interface interface.
func (m *Chain) BackEnd() string {
	args := m.Called()
	return args.String(0)
}

// TestMempoolAccept implements the chain.Interface interface.
func (m *Chain) TestMempoolAccept(txns []*wire.MsgTx,
	maxFeeRate float64) ([]*btcjson.TestMempoolAcceptResult, error) {

	args := m.Called(txns, maxFeeRate)
	results, _ := args.Get(0).([]*btcjson.TestMempoolAcceptResult)

	return results, args.Error(1)
}

// SubmitPackage implements the chain.Interface interface.
func (m *Chain) SubmitPackage(txns []*wire.MsgTx,
	maxFeeRate *float64) (*btcjson.SubmitPackageResult, error) {

	args := m.Called(txns, maxFeeRate)
	result, _ := args.Get(0).(*btcjson.SubmitPackageResult)

	return result, args.Error(1)
}

// MapRPCErr implements the chain.Interface interface.
func (m *Chain) MapRPCErr(err error) error {
	args := m.Called(err)
	return args.Error(0)
}
