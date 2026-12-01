// Package chain provides Bitcoin blockchain client implementations.
package chain

import (
	"errors"
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire/v2"
)

// maxIdleBatchClients caps idle batch clients retained for reuse. Although
// rpcclient sets httpReq.Close = true (so no TCP socket stays warm), reusing
// idle clients avoids per-call NewBatch INFO logs, TLS/URL parsing, cookie
// resets, and goroutine churn while bounding parked goroutines after bursts.
const maxIdleBatchClients = 8

// errMissingBatchResponse indicates that a batch Send returned without
// populating a future while the pool was still open.
var errMissingBatchResponse = errors.New("missing batch response")

// batchClientPool hands each batch caller an exclusive HTTP POST client because
// rpcclient batch mode shares one batchList and serializes POSTs on one worker.
type batchClientPool struct {
	// cfg is value-copied per client to isolate unsynchronized cookie state.
	cfg rpcclient.ConnConfig

	// mu guards idle, active, and closing quit.
	mu sync.Mutex

	// idle holds clean reusable clients and stays frozen after quit closes.
	idle []*rpcclient.Client

	// active tracks checked-out clients so Shutdown aborts in-flight POSTs.
	active map[*rpcclient.Client]struct{}

	// quit is closed once under mu to end admission and gate WaitForShutdown.
	quit chan struct{}

	// wg tracks active checkouts and client creations, always added under mu.
	wg sync.WaitGroup
}

// newBatchClientPool validates cfg with one initial HTTP POST batch client.
func newBatchClientPool(cfg rpcclient.ConnConfig) (*batchClientPool, error) {
	// Pass &cfg (this value copy) to NewBatch while pool.cfg keeps its own.
	client, err := rpcclient.NewBatch(&cfg)
	if err != nil {
		return nil, err
	}

	return &batchClientPool{
		cfg:    cfg,
		idle:   []*rpcclient.Client{client},
		active: make(map[*rpcclient.Client]struct{}),
		quit:   make(chan struct{}),
	}, nil
}

// isClosed reports whether Shutdown has closed quit.
func (p *batchClientPool) isClosed() bool {
	select {
	case <-p.quit:
		return true
	default:
		return false
	}
}

// withClient checks out a batch client, runs fn, and retires it on error.
func (p *batchClientPool) withClient(fn func(*rpcclient.Client) error) error {
	client, err := p.acquire()
	if err != nil {
		return err
	}

	// Default discard to true so errors or panics never recycle dirty state.
	discard := true
	defer func() { p.release(client, discard) }()

	err = fn(client)
	discard = err != nil

	return err
}

// acquire pops an idle batch client or creates a fresh one on demand.
func (p *batchClientPool) acquire() (*rpcclient.Client, error) {
	p.mu.Lock()

	// Reject new checkouts once Shutdown has closed admission.
	if p.isClosed() {
		p.mu.Unlock()
		return nil, rpcclient.ErrClientShutdown
	}

	// Reuse the last released idle client when available.
	if n := len(p.idle); n > 0 {
		client := p.idle[n-1]
		p.idle[n-1], p.idle = nil, p.idle[:n-1]
		p.active[client] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()

		return client, nil
	}

	// Reserve wg under mu so WaitForShutdown waits until the new client is
	// registered or retired, then construct the client outside mu.
	p.wg.Add(1)
	cfg := p.cfg
	p.mu.Unlock()

	client, err := rpcclient.NewBatch(&cfg)
	if err != nil {
		p.wg.Done()
		return nil, fmt.Errorf("create batch client: %w", err)
	}

	p.mu.Lock()

	// Retire the new client immediately if Shutdown closed quit meanwhile.
	if p.isClosed() {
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

// release returns clean clients to idle below cap, or retires them otherwise.
func (p *batchClientPool) release(client *rpcclient.Client, discard bool) {
	p.mu.Lock()
	delete(p.active, client)

	// Return clean clients under mu and drop wg before Shutdown freezes idle.
	if !discard && !p.isClosed() && len(p.idle) < maxIdleBatchClients {
		p.idle = append(p.idle, client)
		p.wg.Done()
		p.mu.Unlock()

		return
	}

	p.mu.Unlock()

	// Shut down and join retired clients outside mu to avoid stalling others.
	client.Shutdown()
	client.WaitForShutdown()
	p.wg.Done()
}

// Shutdown closes admission, freezes idle, and signals active and idle clients.
func (p *batchClientPool) Shutdown() {
	p.mu.Lock()

	if p.isClosed() {
		p.mu.Unlock()
		return
	}

	// Snapshot active clients and close quit under mu so idle stays frozen.
	toStop := make([]*rpcclient.Client, 0, len(p.active)+len(p.idle))
	for client := range p.active {
		toStop = append(toStop, client)
	}

	close(p.quit)
	p.mu.Unlock()

	// Abort active HTTP POSTs first, then stop the frozen idle clients.
	toStop = append(toStop, p.idle...)
	for _, client := range toStop {
		client.Shutdown()
	}
}

// WaitForShutdown blocks until Shutdown runs and every client finishes exiting.
func (p *batchClientPool) WaitForShutdown() {
	// Gate on quit first so wg.Wait and reading idle never race acquire.
	<-p.quit
	p.wg.Wait()

	for _, client := range p.idle {
		client.WaitForShutdown()
	}
}

// checkFutureReady verifies that Send populated resp before the caller blocks
// on Receive. In pinned rpcclient, Send delivers every resolved batch future
// synchronously before returning, so an empty channel means either Shutdown
// cleared requestMap during reply dispatch or the peer omitted an ID.
func (p *batchClientPool) checkFutureReady(
	resp <-chan *rpcclient.Response) error {

	if len(resp) > 0 {
		return nil
	}

	// Map unresolved futures to ErrClientShutdown once shutdown closes
	// quit; otherwise report an incomplete peer reply so Receive never
	// deadlocks.
	if p.isClosed() {
		return rpcclient.ErrClientShutdown
	}

	return errMissingBatchResponse
}

// getBlockHashes fetches the block hashes for [startHeight, endHeight] on an
// isolated batch client.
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
			// Guard Receive against empty futures after shutdown.
			err = p.checkFutureReady(f)
			if err != nil {
				return fmt.Errorf("receive block hash: %w", err)
			}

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

// getBlocks fetches full blocks for hashes on an isolated batch client.
func (p *batchClientPool) getBlocks(hashes []chainhash.Hash) ([]*wire.MsgBlock,
	error) {

	var blocks []*wire.MsgBlock

	err := p.withClient(func(client *rpcclient.Client) error {
		blocks = make([]*wire.MsgBlock, 0, len(hashes))
		futures := make([]rpcclient.FutureGetBlockResult, 0, len(hashes))

		for _, hash := range hashes {
			futures = append(futures, client.GetBlockAsync(&hash))
		}

		err := client.Send()
		if err != nil {
			return fmt.Errorf("batch send: %w", err)
		}

		for _, f := range futures {
			// Guard Receive against empty futures after shutdown.
			err = p.checkFutureReady(f.Response)
			if err != nil {
				return fmt.Errorf("receive block: %w", err)
			}

			block, err := f.Receive()
			if err != nil {
				return fmt.Errorf("receive block: %w", err)
			}

			blocks = append(blocks, block)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return blocks, nil
}

// getBlockHeaders fetches block headers for hashes on an isolated batch client.
func (p *batchClientPool) getBlockHeaders(
	hashes []chainhash.Hash) ([]*wire.BlockHeader, error) {

	var headers []*wire.BlockHeader

	err := p.withClient(func(client *rpcclient.Client) error {
		headers = make([]*wire.BlockHeader, 0, len(hashes))
		futures := make(
			[]rpcclient.FutureGetBlockHeaderResult, 0, len(hashes),
		)

		for _, hash := range hashes {
			futures = append(
				futures, client.GetBlockHeaderAsync(&hash),
			)
		}

		err := client.Send()
		if err != nil {
			return fmt.Errorf("batch send: %w", err)
		}

		for _, f := range futures {
			// Guard Receive against empty futures after shutdown.
			err = p.checkFutureReady(f)
			if err != nil {
				return fmt.Errorf("receive header: %w", err)
			}

			header, err := f.Receive()
			if err != nil {
				return fmt.Errorf("receive header: %w", err)
			}

			headers = append(headers, header)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return headers, nil
}
