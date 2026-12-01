package chain

import (
	"testing"

	"github.com/btcsuite/btcd/rpcclient"
	"github.com/stretchr/testify/require"
)

// TestBatchClientPoolReusesIdleClient verifies that sequential clean checkouts
// reuse the same idle rpcclient.Client instead of creating a new one per call.
func TestBatchClientPoolReusesIdleClient(t *testing.T) {
	t.Parallel()

	// Arrange: Construct a pool seeded with one idle HTTP POST client.
	pool, err := newBatchClientPool(rpcclient.ConnConfig{
		Host:         "127.0.0.1:1",
		HTTPPostMode: true,
		DisableTLS:   true,
		User:         "batchuser",
		Pass:         "batchpass",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Shutdown()
		pool.WaitForShutdown()
	})

	// Act: Run two sequential checkouts and capture both client pointers.
	var first, second *rpcclient.Client

	err = pool.withClient(func(client *rpcclient.Client) error {
		first = client
		return nil
	})
	require.NoError(t, err)

	err = pool.withClient(func(client *rpcclient.Client) error {
		second = client
		return nil
	})
	require.NoError(t, err)

	// Assert: Both calls reused the same client and left one idle client.
	require.Same(t, first, second)

	pool.mu.Lock()
	idleCount, activeCount := len(pool.idle), len(pool.active)
	pool.mu.Unlock()

	require.Equal(t, 1, idleCount)
	require.Zero(t, activeCount)
}
