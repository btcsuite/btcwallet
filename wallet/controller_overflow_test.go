package wallet

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/chain"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestRunSyncLoopRetriesBufferOverflow verifies that the sync loop restarts
// the syncer after its block event buffer overflows instead of stopping the
// Wallet.
//
// An overflow only means the backend connected blocks faster than the syncer
// applied them, such as when its peer reconnects after a long partition. The
// syncer has already aborted without committing past the dropped events, so a
// retry catches up from persisted state.
func TestRunSyncLoopRetriesBufferOverflow(t *testing.T) {
	t.Parallel()

	// Arrange: Configure a Wallet whose first syncer run exits with a
	// wrapped block-event buffer overflow and whose retried run signals
	// healthy startup before waiting for shutdown.
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	overflow := fmt.Errorf("%w: %w", ErrEventSubscriptionClosed,
		chain.ErrEventSubscriptionBufferFull)
	fatal := make(chan *Wallet, 1)
	proc := &mockChainProcessor{}
	w := &Wallet{
		cfg: Config{
			WalletSyncRetryInterval: time.Millisecond,
		},
		lifetimeCtx:   ctx,
		cancel:        cancel,
		fatalStopChan: fatal,
		sync:          proc,
	}

	proc.On("run", mock.Anything).Return(overflow).Once()

	retried := make(chan struct{})
	proc.On("run", mock.Anything).Run(func(mock.Arguments) {
		close(retried)

		<-ctx.Done()
	}).Return(nil).Once()

	// Act: Run the sync loop until the retry starts, then shut the Wallet
	// down cleanly.
	done := make(chan struct{})
	go func() {
		defer close(done)

		w.runSyncLoop()
	}()

	select {
	case <-retried:
	case <-fatal:
		require.Fail(t, "overflow stopped the wallet")
	case <-time.After(5 * time.Second):
		require.Fail(t, "sync loop did not retry")
	}

	cancel()
	<-done

	// Assert: Verify no fatal stop signal was sent and both expected sync
	// runs executed.
	require.Empty(t, fatal)
	proc.AssertExpectations(t)
}

// TestRunSyncLoopStopsOnSubClosed verifies that a bare subscription closure
// (such as chain source shutdown, where no buffer-overflow cause is wrapped)
// still routes the Wallet to Manager for a fatal stop without retrying.
func TestRunSyncLoopStopsOnSubClosed(t *testing.T) {
	t.Parallel()

	// Arrange: Configure a Wallet whose syncer exits with bare
	// ErrEventSubscriptionClosed (source shutdown).
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	fatal := make(chan *Wallet, 1)
	proc := &mockChainProcessor{}
	w := &Wallet{
		cfg: Config{
			WalletSyncRetryInterval: time.Millisecond,
		},
		lifetimeCtx:   ctx,
		cancel:        cancel,
		fatalStopChan: fatal,
		sync:          proc,
	}

	proc.On("run", mock.Anything).Return(ErrEventSubscriptionClosed).Once()

	// Act: Run the sync loop and wait for the fatal stop signal and loop
	// exit.
	done := make(chan struct{})
	go func() {
		defer close(done)

		w.runSyncLoop()
	}()

	var got *Wallet
	select {
	case got = <-fatal:
	case <-time.After(5 * time.Second):
		require.Fail(t, "wallet was not sent for a fatal stop")
	}

	<-done

	// Assert: Verify the exact Wallet was sent for teardown and the sync
	// loop did not retry.
	require.Same(t, w, got)
	proc.AssertNumberOfCalls(t, "run", 1)
	proc.AssertExpectations(t)
}
