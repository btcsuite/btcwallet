package wallet

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestRunSyncLoopStateChangeKeepsBackoff verifies that chain state changes,
// such as reorgs seen during catch-up, restart the syncer without growing the
// retry backoff, while real backend errors still grow it.
//
// Before this behavior, each reorg inside the stable-run window doubled the
// delay before the next catch-up, so a handful of shallow reorgs left the
// wallet minutes behind the tip and unable to fund transactions.
func TestRunSyncLoopStateChangeKeepsBackoff(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Script the syncer runs. Two backend errors grow
		// the backoff, with a fast reorg between them that must keep
		// it. A stable run then ends in a reorg, four more runs fail
		// fast on reorgs, three fail on a backend error, and the final
		// run waits for shutdown. Each run records its fake start
		// time.
		const interval = time.Second

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)

		proc := &mockChainProcessor{}
		w := &Wallet{
			cfg: Config{
				WalletSyncRetryInterval: interval,
			},
			lifetimeCtx:   ctx,
			cancel:        cancel,
			fatalStopChan: make(chan *Wallet, 1),
			sync:          proc,
		}

		reorg := fmt.Errorf("advance chain sync: failed to process "+
			"batch: %w", ErrStateChanged)
		backendErr := errors.New("backend unreachable")

		var starts []time.Time

		record := func(mock.Arguments) {
			starts = append(starts, time.Now())
		}

		proc.On("run", mock.Anything).Run(record).
			Return(backendErr).Once()
		proc.On("run", mock.Anything).Run(record).
			Return(reorg).Once()
		proc.On("run", mock.Anything).Run(record).
			Return(backendErr).Once()

		stableRun := stableRunTime + time.Minute
		proc.On("run", mock.Anything).Run(func(args mock.Arguments) {
			record(args)
			time.Sleep(stableRun)
		}).Return(reorg).Once()

		for range 4 {
			proc.On("run", mock.Anything).Run(record).
				Return(reorg).Once()
		}

		for range 3 {
			proc.On("run", mock.Anything).Run(record).
				Return(backendErr).Once()
		}

		final := make(chan struct{})
		proc.On("run", mock.Anything).Run(func(args mock.Arguments) {
			record(args)
			close(final)
			<-ctx.Done()
		}).Return(nil).Once()

		// Act: Run the sync loop until it blocks in the final run, then
		// shut the wallet down.
		done := make(chan struct{})
		go func() {
			defer close(done)

			w.runSyncLoop()
		}()

		<-final
		cancel()
		<-done

		// Assert: The first backend errors grow the delay, and the
		// fast reorg between them neither grows nor clears it. The stable
		// run restarts at once after its reorg and clears that growth.
		// Fast reorg failures restart once per interval with no growth.
		// The later backend errors grow the delay from the interval.
		require.Len(t, starts, 12)

		gaps := make([]time.Duration, 0, len(starts)-1)
		for i := 1; i < len(starts); i++ {
			gaps = append(gaps, starts[i].Sub(starts[i-1]))
		}

		require.Equal(t, []time.Duration{
			interval, interval, 2 * interval,
			stableRun,
			interval, interval, interval, interval,
			interval, 2 * interval, 4 * interval,
		}, gaps)
		require.Empty(t, w.fatalStopChan)
		proc.AssertExpectations(t)
	})
}

// TestWaitForStateChangeRestartShutdown verifies that a pending restart delay
// after a chain state change returns early when the wallet shuts down.
func TestWaitForStateChangeRestartShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet with a canceled context and a timer that
	// never fires.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	w := &Wallet{lifetimeCtx: ctx}
	timerFn := func(time.Duration) <-chan time.Time {
		return make(chan time.Time)
	}

	// Act: Wait for a restart right after a run started.
	ok := w.waitForStateChangeRestart(time.Now(), timerFn)

	// Assert: The wait aborts so the sync loop can exit.
	require.False(t, ok)
}
