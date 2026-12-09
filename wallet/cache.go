// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"iter"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/lightninglabs/neutrino/cache/lru"
)

// runtimeCache is the wallet-private seam between wallet managers and the
// durable db.Store. It reuses decoded public keys across metadata reads.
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

	// parseAddressPubKey returns a caller-owned key for the given encoding.
	parseAddressPubKey(serialized []byte) (*btcec.PublicKey, error)
}

// storeRuntimeCache reads wallet records directly from db.Store and caches
// only the immutable results of parsing public-key bytes. Account reads on the
// native SQL Stores need no cache here: those Stores keep each wallet's
// accounts in memory and update them with the commit of every account write.
//
// TODO(yy): replace the remaining pass-through reads with a real cache once
// their bounded invalidation story is designed.
type storeRuntimeCache struct {
	// store is the durable persistence layer the cache reads through.
	store db.Store

	// addressPubKeys keeps recently decoded keys within a fixed capacity.
	addressPubKeys *lru.Cache[string, parsedAddressPubKey]

	// addressPubKeyInsertMu serializes inserts from signer and address
	// lookups. In neutrino/cache v1.1.4, Put looks up the key before
	// locking the LRU list and updates the key index after unlocking.
	// Concurrent inserts of the same key can leave duplicate list
	// entries and let the cache exceed its capacity.
	addressPubKeyInsertMu sync.Mutex
}

// parsedAddressPubKey keeps an immutable copy of a decoded key.
type parsedAddressPubKey struct {
	key btcec.PublicKey
}

// addressPubKeyCacheSize keeps decoded keys across all pages of a repeated
// detailed listing. A wallet with 20,200 cached keys retained about 5.7 MiB
// of extra heap. Entries are allocated on demand and evicted in LRU order.
const addressPubKeyCacheSize = 24 * 1024

// Size counts a decoded key as one slot in the bounded cache.
func (parsedAddressPubKey) Size() (uint64, error) {
	return 1, nil
}

// newStoreRuntimeCache constructs a storeRuntimeCache backed by the given
// store.
func newStoreRuntimeCache(store db.Store) *storeRuntimeCache {
	return &storeRuntimeCache{
		store: store,
		addressPubKeys: lru.NewCache[string, parsedAddressPubKey](
			addressPubKeyCacheSize,
		),
	}
}

// parseAddressPubKey reuses successful decodes of identical key bytes and
// gives each caller its own key value.
func (c *storeRuntimeCache) parseAddressPubKey(
	serialized []byte) (*btcec.PublicKey, error) {

	key := string(serialized)
	cached, err := c.addressPubKeys.Get(key)

	// The LRU returns either a decoded key or a miss.
	if err == nil {
		return &cached.key, nil
	}

	pubKey, err := btcec.ParsePubKey(serialized)
	if err != nil {
		return nil, err
	}

	c.addressPubKeyInsertMu.Lock()

	// Serialized inserts of one-slot entries into a positive capacity
	// keep the LRU size consistent and cannot fail.
	_, _ = c.addressPubKeys.Put(key, parsedAddressPubKey{key: *pubKey})
	c.addressPubKeyInsertMu.Unlock()

	return pubKey, nil
}

// GetAccount delegates to the underlying db.Store, which caches account
// reads for the native SQL backends.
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

// ListAccounts delegates to the underlying db.Store, which caches account
// reads for the native SQL backends.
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
