// Package chain provides Bitcoin blockchain client implementations and chain
// event subscriptions for btcwallet.
package chain

import (
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
)

// maxIdleBatchClients bounds the number of warm HTTP POST batch RPC clients
// retained in the idle pool for reuse after concurrent bursts subside.
const maxIdleBatchClients = 8

// batchClientPool provides isolated, concurrency-safe rpcclient.Client batch
// instances on demand. Each concurrent caller acquires exclusive ownership of
// one batch client for the duration of queuing, Send, and Receive so parallel
// callers never share a mutable batchList or serialize behind a single HTTP
// POST loop.
type batchClientPool struct {
	// cfg is the base HTTP POST ConnConfig copied per created batch client.
	cfg rpcclient.ConnConfig

	// mu guards idle, active, and closed.
	mu sync.Mutex

	// idle holds warm, clean batch clients available for immediate reuse.
	idle []*rpcclient.Client

	// active tracks checked-out batch clients so Shutdown aborts in-flight
	// HTTP POST requests immediately.
	active map[*rpcclient.Client]struct{}

	// closed reports whether Shutdown has been called.
	closed bool

	// wg tracks every live or shutting-down batch client created by the
	// pool so WaitForShutdown joins deterministically.
	wg sync.WaitGroup
}

// newBatchClientPool validates cfg by creating one warm batch RPC client and
// returns a pool ready for concurrent batch callers.
func newBatchClientPool(cfg rpcclient.ConnConfig) (*batchClientPool, error) {
	initialCfg := cfg

	client, err := rpcclient.NewBatch(&initialCfg)
	if err != nil {
		return nil, err
	}

	pool := &batchClientPool{
		cfg:    cfg,
		idle:   []*rpcclient.Client{client},
		active: make(map[*rpcclient.Client]struct{}),
	}
	pool.wg.Add(1)

	return pool, nil
}

// withClient acquires an exclusive batch RPC client, invokes fn, and either
// returns the clean client to the idle pool or shuts down and discards it if
// fn returned an error.
func (p *batchClientPool) withClient(fn func(*rpcclient.Client) error) error {
	client, err := p.acquire()
	if err != nil {
		return err
	}

	err = fn(client)
	p.release(client, err != nil)

	return err
}

// acquire returns an exclusive batch RPC client from the idle pool or creates
// a fresh batch client if all existing clients are busy.
func (p *batchClientPool) acquire() (*rpcclient.Client, error) {
	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()

		return nil, rpcclient.ErrClientShutdown
	}

	if n := len(p.idle); n > 0 {
		client := p.idle[n-1]
		p.idle[n-1] = nil
		p.idle = p.idle[:n-1]
		p.active[client] = struct{}{}
		p.mu.Unlock()

		return client, nil
	}

	// Reserve a WaitGroup slot while holding mu so Shutdown +
	// WaitForShutdown cannot return before this creation completes.
	p.wg.Add(1)
	cfg := p.cfg
	p.mu.Unlock()

	client, err := rpcclient.NewBatch(&cfg)
	if err != nil {
		p.wg.Done()

		return nil, err
	}

	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()

		client.Shutdown()
		client.WaitForShutdown()
		p.wg.Done()

		return nil, rpcclient.ErrClientShutdown
	}

	p.active[client] = struct{}{}
	p.mu.Unlock()

	return client, nil
}

// release returns client to the idle pool when it finished cleanly and the pool
// has capacity, or shuts down and joins client when discarding on error,
// overflow, or pool shutdown.
func (p *batchClientPool) release(client *rpcclient.Client, discard bool) {
	p.mu.Lock()
	delete(p.active, client)

	if !discard && !p.closed && len(p.idle) < maxIdleBatchClients {
		p.idle = append(p.idle, client)
		p.mu.Unlock()

		return
	}

	p.mu.Unlock()

	client.Shutdown()
	client.WaitForShutdown()
	p.wg.Done()
}

// Shutdown signals shutdown on every idle and active batch client so in-flight
// HTTP POST requests abort immediately without blocking on worker teardown.
func (p *batchClientPool) Shutdown() {
	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()

		return
	}

	p.closed = true
	idle := p.idle
	p.idle = nil

	active := make([]*rpcclient.Client, 0, len(p.active))
	for client := range p.active {
		active = append(active, client)
	}

	p.mu.Unlock()

	for _, client := range active {
		client.Shutdown()
	}

	for _, client := range idle {
		client.Shutdown()

		go func(c *rpcclient.Client) {
			defer p.wg.Done()

			c.WaitForShutdown()
		}(client)
	}
}

// WaitForShutdown blocks until every batch RPC client created by the pool has
// finished shutting down.
func (p *batchClientPool) WaitForShutdown() {
	p.wg.Wait()
}

// getBlockHashes fetches a slice of block hashes for the inclusive height
// range startHeight..endHeight using an isolated batch RPC client.
func (p *batchClientPool) getBlockHashes(startHeight,
	endHeight int64) ([]chainhash.Hash, error) {

	if startHeight > endHeight {
		return nil, fmt.Errorf("%w: start height %d, end height %d",
			ErrInvalidParam, startHeight, endHeight)
	}

	var hashes []chainhash.Hash

	err := p.withClient(func(client *rpcclient.Client) error {
		count := endHeight - startHeight + 1
		hashes = make([]chainhash.Hash, 0, count)
		futures := make([]rpcclient.FutureGetBlockHashResult, 0, count)

		for h := startHeight; h <= endHeight; h++ {
			futures = append(futures, client.GetBlockHashAsync(h))
		}

		err := client.Send()
		if err != nil {
			return fmt.Errorf("batch send: %w", err)
		}

		for _, f := range futures {
			hash, err := f.Receive()
			if err != nil {
				return fmt.Errorf("receive block hash: %w", err)
			}

			hashes = append(hashes, *hash)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return hashes, nil
}

// batchFetchByHash fetches one item per block hash in a single isolated RPC
// batch using queue to enqueue each hash and receive to unwrap each future.
func batchFetchByHash[F, T any](p *batchClientPool,
	hashes []chainhash.Hash,
	queue func(*rpcclient.Client, *chainhash.Hash) F,
	receive func(F) (T, error), itemLabel string) ([]T, error) {

	var items []T

	err := p.withClient(func(client *rpcclient.Client) error {
		items = make([]T, 0, len(hashes))
		futures := make([]F, 0, len(hashes))

		for _, hash := range hashes {
			futures = append(futures, queue(client, &hash))
		}

		err := client.Send()
		if err != nil {
			return fmt.Errorf("batch send: %w", err)
		}

		for _, f := range futures {
			item, err := receive(f)
			if err != nil {
				return fmt.Errorf("receive %s: %w", itemLabel,
					err)
			}

			items = append(items, item)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return items, nil
}

// getBlocks fetches full blocks for the given block hashes using an isolated
// batch RPC client.
func (p *batchClientPool) getBlocks(
	hashes []chainhash.Hash) ([]*wire.MsgBlock, error) {

	return batchFetchByHash(
		p, hashes,
		(*rpcclient.Client).GetBlockAsync,
		rpcclient.FutureGetBlockResult.Receive,
		"block",
	)
}

// getBlockHeaders fetches block headers for the given block hashes using an
// isolated batch RPC client.
func (p *batchClientPool) getBlockHeaders(
	hashes []chainhash.Hash) ([]*wire.BlockHeader, error) {

	return batchFetchByHash(
		p, hashes,
		(*rpcclient.Client).GetBlockHeaderAsync,
		rpcclient.FutureGetBlockHeaderResult.Receive,
		"header",
	)
}
