// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"iter"
	"sync/atomic"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
)

// runtimeCache is the wallet-private seam between wallet managers and the
// durable db.Store. SQL UTXO reads can reuse a proven snapshot.
type runtimeCache interface {
	// GetAccount returns a single account by query. The result mirrors
	// the underlying db.AccountStore.GetAccount contract.
	GetAccount(ctx context.Context,
		query db.GetAccountQuery) (*db.AccountInfo, error)

	// GetAccountSecret returns encrypted account-level signing material.
	// The result mirrors the underlying db.AccountStore.GetAccountSecret
	// contract and never contains plaintext key material.
	GetAccountSecret(ctx context.Context,
		query db.GetAccountSecretQuery) (*db.AccountSecret, error)

	// ListAccounts returns accounts matching the given query. The result
	// mirrors the underlying db.AccountStore.ListAccounts contract.
	ListAccounts(ctx context.Context,
		query db.ListAccountsQuery) ([]db.AccountInfo, error)

	// GetAddress returns a single address by query. The result mirrors
	// the underlying db.AddressStore.GetAddress contract.
	GetAddress(ctx context.Context,
		query db.GetAddressQuery) (*db.AddressInfo, error)

	// GetAddressSecret returns encrypted address-level secret material.
	// The result mirrors the underlying db.AddressStore.GetAddressSecret
	// contract and never contains plaintext key or script material.
	GetAddressSecret(ctx context.Context,
		query db.GetAddressSecretQuery) (*db.AddressSecret, error)

	// ListAddresses returns one page of addresses for the given query.
	// Mirrors the underlying db.AddressStore.ListAddresses contract.
	ListAddresses(ctx context.Context, query db.ListAddressesQuery) (
		page.Result[db.AddressInfo, uint32], error)

	// IterAddresses returns an iterator over addresses matching the
	// query. Mirrors the underlying db.AddressStore.IterAddresses
	// contract.
	IterAddresses(ctx context.Context,
		query db.ListAddressesQuery) iter.Seq2[db.AddressInfo, error]

	// GetUtxo reads one outpoint with the Store's visibility rules.
	GetUtxo(ctx context.Context, query db.GetUtxoQuery) (*db.UtxoInfo, error)

	// ListUTXOs reads the wallet's current outputs in Store order.
	ListUTXOs(ctx context.Context,
		query db.ListUtxosQuery) ([]db.UtxoInfo, error)
}

// storeRuntimeCache keeps one bounded UTXO snapshot per Wallet.
// TODO(yy): Cache account and address reads once they can prove freshness.
type storeRuntimeCache struct {
	// store is the durable persistence layer the cache reads through.
	store db.Store

	// utxoSource is available only when the Store can prove freshness.
	utxoSource utxoSnapshotSource

	// utxos publishes complete immutable listings to concurrent handlers.
	utxos atomic.Pointer[utxoSnapshot]
}

// newStoreRuntimeCache constructs a storeRuntimeCache backed by the given
// store.
func newStoreRuntimeCache(store db.Store) *storeRuntimeCache {
	source, _ := store.(utxoSnapshotSource)

	return &storeRuntimeCache{store: store, utxoSource: source}
}

// GetAccount delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) GetAccount(ctx context.Context,
	query db.GetAccountQuery) (*db.AccountInfo, error) {

	return c.store.GetAccount(ctx, query)
}

// GetAccountSecret delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) GetAccountSecret(ctx context.Context,
	query db.GetAccountSecretQuery) (*db.AccountSecret, error) {

	return c.store.GetAccountSecret(ctx, query)
}

// ListAccounts delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) ListAccounts(ctx context.Context,
	query db.ListAccountsQuery) ([]db.AccountInfo, error) {

	return c.store.ListAccounts(ctx, query)
}

// GetAddress delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) GetAddress(ctx context.Context,
	query db.GetAddressQuery) (*db.AddressInfo, error) {

	return c.store.GetAddress(ctx, query)
}

// GetAddressSecret delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) GetAddressSecret(ctx context.Context,
	query db.GetAddressSecretQuery) (*db.AddressSecret, error) {

	return c.store.GetAddressSecret(ctx, query)
}

// ListAddresses delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
//
// TODO(yy): drop the wrapcheck exemption once the cache layer wraps
// store errors with its own typed errors.
//
//nolint:wrapcheck
func (c *storeRuntimeCache) ListAddresses(ctx context.Context,
	query db.ListAddressesQuery) (page.Result[db.AddressInfo, uint32],
	error) {

	return c.store.ListAddresses(ctx, query)
}

// IterAddresses delegates to the underlying db.Store.
//
// NOTE: pass-through today. See storeRuntimeCache's TODO(yy).
func (c *storeRuntimeCache) IterAddresses(ctx context.Context,
	query db.ListAddressesQuery) iter.Seq2[db.AddressInfo, error] {

	return c.store.IterAddresses(ctx, query)
}

// Compile-time assertion that storeRuntimeCache satisfies runtimeCache.
var _ runtimeCache = (*storeRuntimeCache)(nil)
