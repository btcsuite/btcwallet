package wallet

import (
	"runtime"
	"sync"
	"testing"
	"weak"

	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/stretchr/testify/require"
)

// heldBlockChain is a chain source that builds each block afresh on every
// GetBlocks call and tracks it through a weak pointer, so it can tell how many
// of the blocks it handed out the scan still references. Every other method
// goes to the embedded mock.
type heldBlockChain struct {
	*bwmock.Chain

	// headers maps each block hash to the header of the block built for
	// it.
	headers map[chainhash.Hash]*wire.BlockHeader

	// mu guards the fields below, since a full-block scan fetches on its
	// own goroutine.
	mu sync.Mutex

	// handedOut holds a weak pointer to every block returned so far.
	handedOut []weak.Pointer[wire.MsgBlock]

	// maxHeld is the most blocks the scan held at once: those it still
	// referenced when a GetBlocks call began, plus the ones requested.
	maxHeld int

	// requested lists every requested hash in request order.
	requested []chainhash.Hash
}

// newHeldBlockChain returns a heldBlockChain serving one block per header.
func newHeldBlockChain(hashes []chainhash.Hash,
	headers []*wire.BlockHeader) *heldBlockChain {

	c := &heldBlockChain{
		Chain:   &bwmock.Chain{},
		headers: make(map[chainhash.Hash]*wire.BlockHeader, len(hashes)),
	}
	for i, hash := range hashes {
		c.headers[hash] = headers[i]
	}

	return c
}

// GetBlocks counts the blocks the scan still references, after a collection
// so released blocks are gone, then builds and returns the requested blocks.
func (c *heldBlockChain) GetBlocks(
	hashes []chainhash.Hash) ([]*wire.MsgBlock, error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	runtime.GC()

	held := len(hashes)
	for _, ptr := range c.handedOut {
		if ptr.Value() != nil {
			held++
		}
	}

	c.maxHeld = max(c.maxHeld, held)

	blocks := make([]*wire.MsgBlock, 0, len(hashes))
	for i, hash := range hashes {
		block := wire.NewMsgBlock(c.headers[hash])

		// A transaction paying an unwatched script gives the block
		// content the scan reads without finding anything relevant.
		err := block.AddTransaction(
			subscriptionTx([]byte{0x51}, uint32(i)),
		)
		if err != nil {
			return nil, err
		}

		blocks = append(blocks, block)
		c.handedOut = append(c.handedOut, weak.Make(block))
	}

	c.requested = append(c.requested, hashes...)

	return blocks, nil
}

// stillHeld reports how many handed-out blocks are still referenced after a
// collection.
func (c *heldBlockChain) stillHeld() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	runtime.GC()

	var held int
	for _, ptr := range c.handedOut {
		if ptr.Value() != nil {
			held++
		}
	}

	return held
}

// TestScanBatchBoundsHeldBlocks verifies that a batch scan holds a bounded
// number of blocks however many of the batch it fetches. A compact filter scan
// used to fetch every matched block of a batch in one call and keep them all
// until the batch ended, which made catch-up memory grow with the batch.
func TestScanBatchBoundsHeldBlocks(t *testing.T) {
	t.Parallel()

	// count spans several chunks plus a partial one.
	count := 4*blockChunkLen + 3

	testCases := []struct {
		name string

		// cfilters selects the compact filter scan; otherwise every
		// block is fetched.
		cfilters bool

		// bound is the most blocks the scan may hold at once. A
		// full-block scan holds the chunk it's scanning plus the one
		// being prefetched. A compact filter scan has no prefetch.
		bound int
	}{
		{name: "full blocks", bound: 2 * blockChunkLen},
		{name: "compact filters", cfilters: true, bound: blockChunkLen},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Serve count blocks. In the filter scan,
			// every filter is missing, which forces each block to
			// match, so the scan fetches the whole batch either
			// way.
			hashes, headers := linkedDisconnectHeaders(
				*chainParams.GenesisHash, count, 1,
			)
			source := newHeldBlockChain(hashes, headers)
			t.Cleanup(func() { source.AssertExpectations(t) })

			if tc.cfilters {
				source.On(
					"GetCFilters", hashes,
					wire.GCSFilterRegular,
				).Return(make([]*gcs.Filter, count), nil).Once()
				source.On("GetBlockHeaders", hashes).Return(
					headers, nil,
				).Once()
			}

			s := newTestSyncer(
				Config{Chain: source}, nil, nil, nil,
				&walletmock.Store{}, 0,
			)
			scanState := NewRecoveryState(1, &chainParams, nil)

			// Act: Scan the batch.
			var (
				results []scanResult
				err     error
			)
			if tc.cfilters {
				results, err = s.scanBatchWithCFilters(
					t.Context(), scanState, 1, hashes,
				)
			} else {
				results, err = s.scanBatchWithFullBlocks(
					t.Context(), scanState, 1, hashes,
				)
			}

			// Assert: Every block was fetched once and processed
			// in height order, the scan never held more than the
			// bound, and the results keep no block alive.
			require.NoError(t, err)
			require.Len(t, results, count)
			require.Equal(t, hashes, source.requested)

			for i, result := range results {
				require.Equal(t, hashes[i], result.meta.Hash)
				require.Equal(t, int32(1+i), result.meta.Height)
			}

			require.LessOrEqual(t, source.maxHeld, tc.bound)
			require.Zero(t, source.stillHeld())
		})
	}
}
