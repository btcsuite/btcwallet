// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package mock

import (
	"context"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
)

// EventSubscription is a mock implementation of the chain.EventSubscription
// interface.
type EventSubscription struct {
	mock.Mock
}

// A compile-time assertion to ensure that EventSubscription implements the
// chain.EventSubscription interface.
var _ chain.EventSubscription = (*EventSubscription)(nil)

// BlockEvents implements the chain.EventSubscription interface.
func (m *EventSubscription) BlockEvents() <-chan chain.Event {
	args := m.Called()
	if args.Get(0) == nil {
		return nil
	}

	return args.Get(0).(<-chan chain.Event)
}

// MempoolTxns implements the chain.EventSubscription interface.
func (m *EventSubscription) MempoolTxns() <-chan *wtxmgr.TxRecord {
	args := m.Called()
	if args.Get(0) == nil {
		return nil
	}

	return args.Get(0).(<-chan *wtxmgr.TxRecord)
}

// Done implements the chain.EventSubscription interface.
func (m *EventSubscription) Done() <-chan struct{} {
	args := m.Called()
	if args.Get(0) == nil {
		return nil
	}

	return args.Get(0).(<-chan struct{})
}

// Err implements the chain.EventSubscription interface.
func (m *EventSubscription) Err() error {
	args := m.Called()
	return args.Error(0)
}

// Cancel implements the chain.EventSubscription interface.
func (m *EventSubscription) Cancel() {
	m.Called()
}

// WatchAddrs implements the chain.EventSubscription interface. Expectations
// may return either an error or a delegation function matching the method
// signature.
func (m *EventSubscription) WatchAddrs(ctx context.Context,
	addrs []address.Address) error {

	type watchAddrsFunc = func(context.Context, []address.Address) error

	args := m.Called(ctx, addrs)
	if fn, ok := args.Get(0).(watchAddrsFunc); ok {
		return fn(ctx, addrs)
	}

	return args.Error(0)
}

// WatchOutputs implements the chain.EventSubscription interface. Expectations
// may return either an error or a delegation function matching the method
// signature.
func (m *EventSubscription) WatchOutputs(ctx context.Context,
	points []*wire.OutPoint) error {

	type watchOutputsFunc = func(context.Context, []*wire.OutPoint) error

	args := m.Called(ctx, points)
	if fn, ok := args.Get(0).(watchOutputsFunc); ok {
		return fn(ctx, points)
	}

	return args.Error(0)
}
