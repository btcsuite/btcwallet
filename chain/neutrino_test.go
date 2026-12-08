package chain

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/gcs"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/neutrino"
	"github.com/lightninglabs/neutrino/blockntfns"
	"github.com/lightninglabs/neutrino/headerfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// maxDur is the max duration a test has to execute successfully.
var maxDur = 5 * time.Second

// TestNeutrinoClientBatchFetch verifies that the batch fetching methods
// correctly loop over the range/list and call the underlying service.
func TestNeutrinoClientBatchFetch(t *testing.T) {
	t.Parallel()

	nc := newMockNeutrinoClient()
	mockCS, ok := nc.CS.(*mockChainService)
	require.True(t, ok)

	// Clear default expectations set in newMockNeutrinoClient so we can
	// set strict expectations for this test.

	// Test GetBlockHashes
	startHeight := int64(100)
	endHeight := int64(102)
	hash1 := chainhash.Hash{1}
	hash2 := chainhash.Hash{2}
	hash3 := chainhash.Hash{3}

	mockCS.On("GetBlockHash", int64(100)).Return(&hash1, nil).Once()
	mockCS.On("GetBlockHash", int64(101)).Return(&hash2, nil).Once()
	mockCS.On("GetBlockHash", int64(102)).Return(&hash3, nil).Once()

	hashes, err := nc.GetBlockHashes(startHeight, endHeight)
	require.NoError(t, err)
	require.Len(t, hashes, 3)
	require.Equal(t, hash1, hashes[0])
	require.Equal(t, hash2, hashes[1])
	require.Equal(t, hash3, hashes[2])

	// Test GetCFilters
	filterType := wire.GCSFilterRegular
	filter1 := &gcs.Filter{} // Empty filter
	mockCS.On("GetCFilter", hash1, filterType, mock.Anything).
		Return(filter1, nil).Once()
	mockCS.On("GetCFilter", hash2, filterType, mock.Anything).
		Return(filter1, nil).Once()
	mockCS.On("GetCFilter", hash3, filterType, mock.Anything).
		Return(filter1, nil).Once()

	filters, err := nc.GetCFilters(hashes, filterType)
	require.NoError(t, err)
	require.Len(t, filters, 3)

	// Test GetBlocks
	block1 := btcutil.NewBlock(&wire.MsgBlock{})
	mockCS.On("GetBlock", hash1, mock.Anything).Return(block1, nil).Once()
	mockCS.On("GetBlock", hash2, mock.Anything).Return(block1, nil).Once()
	mockCS.On("GetBlock", hash3, mock.Anything).Return(block1, nil).Once()

	blocks, err := nc.GetBlocks(hashes)
	require.NoError(t, err)
	require.Len(t, blocks, 3)

	// Test GetBlockHeaders
	header1 := &wire.BlockHeader{}
	mockCS.On("GetBlockHeader", &hash1).Return(header1, nil).Once()
	mockCS.On("GetBlockHeader", &hash2).Return(header1, nil).Once()
	mockCS.On("GetBlockHeader", &hash3).Return(header1, nil).Once()

	headers, err := nc.GetBlockHeaders(hashes)
	require.NoError(t, err)
	require.Len(t, headers, 3)

	mockCS.AssertExpectations(t)
}

// TestNeutrinoClientSequentialStartStop ensures that the client
// can sequentially Start and Stop without errors or races.
func TestNeutrinoClientSequentialStartStop(t *testing.T) {
	var (
		nc           = newMockNeutrinoClient()
		wantRestarts = 50
	)

	mockCS, ok := nc.CS.(*mockChainService)
	require.True(t, ok)

	testBestBlock := &headerfs.BlockStamp{
		Hash:   chainhash.Hash(make([]byte, 32)),
		Height: 1,
	}

	mockCS.On("Start").Return(nil).Times(wantRestarts)
	mockCS.On("Stop").Return(nil).Times(wantRestarts)
	mockCS.On("BestBlock").Return(testBestBlock, nil).Maybe()

	// callStartStop starts the neutrino client, requires no error on
	// startup, immediately stops the client and waits for shutdown.
	// The returned channel is closed once shutdown is complete.
	callStartStop := func() <-chan struct{} {
		done := make(chan struct{})

		go func() {
			defer close(done)

			err := nc.Start(t.Context())
			require.NoError(t, err)
			nc.Stop()
			nc.WaitForShutdown()
		}()

		return done
	}

	// For each wanted restart, execute callStartStop and wait until the
	// call is done before continuing to the next execution.  Waiting for
	// a read from done forces all executions of callStartStop to be done
	// sequentially.
	//
	// The test fails if all of the wanted restarts cannot be completed
	// sequentially before the timeout is reached.
	timeout := time.After(maxDur)
	for i := 0; i < wantRestarts; i++ {
		select {
		case <-timeout:
			t.Fatal("timed out")
		case <-callStartStop():
		}
	}
}

// TestNeutrinoClientSubscriptionGeneration ties each reader to one client run.
func TestNeutrinoClientSubscriptionGeneration(t *testing.T) {
	t.Parallel()

	// Arrange a service that supplies a tip for each run. Join the current
	// generation even on a failed assertion so its handler cannot leak.
	client := newMockNeutrinoClient()
	service, ok := client.CS.(*mockChainService)
	require.True(t, ok)
	service.On("Start").Return(nil).Twice()
	service.On("BestBlock").Return(&headerfs.BlockStamp{}, nil).Twice()
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	require.NoError(t, client.Start(t.Context()))
	first := client.SubscribeChainEvents(t.Context())
	hash := chainhash.Hash{1}
	client.onBlockDisconnected(&hash, 1, time.Time{})

	select {
	case ev := <-first.BlockEvents():
		require.Equal(t, EventBlockDisconnected, ev.Type)
		require.Equal(t, hash, ev.Block.Hash)
		require.Equal(t, int32(1), ev.Block.Height)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "first generation missed disconnect event")
	}

	// Act by joining the first run before reopening the same client. The
	// new subscriber and its marker belong to the second handler only.
	client.Stop()
	client.WaitForShutdown()
	require.NoError(t, client.Start(t.Context()))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	second := client.SubscribeChainEvents(ctx)
	nextHash := chainhash.Hash{2}
	client.onBlockDisconnected(&nextHash, 2, time.Time{})

	// Assert the first generation retired and the current generation
	// delivers its own marker before canceling while the client runs.
	select {
	case <-first.Done():
	default:
		require.FailNow(t, "first generation still subscribed")
	}

	select {
	case ev := <-second.BlockEvents():
		require.Equal(t, EventBlockDisconnected, ev.Type)
		require.Equal(t, nextHash, ev.Block.Hash)
		require.Equal(t, int32(2), ev.Block.Height)
	case <-time.After(defaultTestTimeout):
		require.FailNow(t, "second generation missed disconnect event")
	}

	// The second generation also offers the marker to its legacy reader.
	legacyHash := waitForBlockNtfn(t, client.Notifications(), 2, false)
	require.Equal(t, nextHash, legacyHash)
	cancel()

	select {
	case <-second.Done():
	case <-time.After(defaultTestTimeout):
		t.Fatal("the restarted handler did not retire a canceled reader")
	}

	service.AssertExpectations(t)
}

// TestNeutrinoClientNotifyReceived verifies live watch updates preserve the
// birthday selected before the native scan starts, including concurrent hints.
func TestNeutrinoClientNotifyReceived(t *testing.T) {
	t.Parallel()

	// Arrange: Activate the native scan with an early birthday, then route
	// callbacks through its existing notification channels without a service
	// worker. A block between the two birthdays exposes any later mutation.
	const eventCount = 50

	nc := newMockNeutrinoClient()

	// Leave room for an incorrectly emitted control block so a broken
	// birthday filter fails the assertion instead of blocking the callback.
	notifications := make(chan interface{}, eventCount+1)
	nc.enqueueNotification = notifications
	nc.dequeueNotification = notifications
	birthday := time.Unix(100, 0)
	laterBirthday := time.Unix(300, 0)
	blockTime := time.Unix(200, 0)

	service, ok := nc.CS.(*mockChainService)
	require.True(t, ok)

	service.On("BestBlock").Return(testBestBlock, nil).Times(eventCount + 2)

	nc.SetStartTime(birthday)
	require.NoError(t, nc.NotifyReceived(nil))

	start := make(chan struct{})
	updates := make(chan error, 1)

	var workers sync.WaitGroup
	workers.Add(2)

	// Act: A pre-birthday block must stay filtered, proving the initial hint
	// took effect. Later hints overlap post-birthday callbacks while repeated
	// address registration must reuse the already active scan.
	nc.onBlockConnected(&chainhash.Hash{}, 1, time.Unix(50, 0))

	// Offer a later hint first so the delivery assertion is deterministic
	// even if the scheduler runs the callbacks before the remaining updates.
	nc.SetStartTime(laterBirthday)

	go func() {
		defer workers.Done()

		<-start

		for range eventCount - 1 {
			nc.SetStartTime(laterBirthday)

			err := nc.NotifyReceived(nil)
			if err != nil {
				updates <- err
				return
			}
		}

		updates <- nil
	}()
	go func() {
		defer workers.Done()

		<-start

		for range eventCount {
			nc.onBlockConnected(&chainhash.Hash{}, 1, blockTime)
		}
	}()

	close(start)
	workers.Wait()

	// Assert: Only the post-birthday blocks are delivered, and all later
	// registrations extend the same rescan. Join both paths
	// before reading outputs or verifying exact dependency expectations.
	require.NoError(t, <-updates)
	require.Len(t, notifications, eventCount)

	for range eventCount {
		event, ok := (<-nc.Notifications()).(BlockConnected)
		require.True(t, ok)
		require.Equal(t, int32(1), event.Height)
		require.Equal(t, blockTime, event.Time)
	}

	rescan, ok := nc.rescan.(*mockRescanner)
	require.True(t, ok)
	require.Equal(t, eventCount-1, rescan.updateArgs.Len())
	service.AssertExpectations(t)
}

// TestNeutrinoClientNotifyReceivedRescan verifies concurrent calls to
// NotifyBlocks, NotifyReceived and Rescan do not result in a data race
// and that there is no panic on replacing the rescan goroutine single instance.
//
// Each successful method call writes a success message to a buffered channel.
// The channel is buffered so that no concurrent reader is needed.  The buffer
// size is exactly the number of goroutines launched because each goroutine
// must finish successfully or else this test will fail.  Each message is read
// out of the channel to verify the number of messages received is the number
// expected (i.e., wantMsgs == gotMsgs).
func TestNeutrinoClientNotifyReceivedRescan(t *testing.T) {
	var (
		addrs     []address.Address
		nc        = newMockNeutrinoClient()
		wantMsgs  = 100
		gotMsgs   = 0
		msgCh     = make(chan string, wantMsgs)
		msgPrefix = "successfully called"
	)

	mockCS, ok := nc.CS.(*mockChainService)
	require.True(t, ok)

	testBestBlock := &headerfs.BlockStamp{
		Hash:   chainhash.Hash(make([]byte, 32)),
		Height: 1,
	}

	testBlockHeader := &wire.BlockHeader{Timestamp: time.Unix(1, 0)}

	mockCS.On("Start").Return(nil).Once()
	mockCS.On("Stop").Return(nil).Once()
	mockCS.On("BestBlock").Return(testBestBlock, nil).Maybe()
	mockCS.On("GetBlockHeader", mock.Anything).
		Return(testBlockHeader, nil).Maybe()

	// sendMsg writes a message to the buffered message channel.
	sendMsg := func(s string) {
		msgCh <- fmt.Sprintf("%s %s", msgPrefix, s)
	}

	// Define closures to wrap desired neutrino client method calls.

	// cleanup is the shared cleanup function for a closure executing
	// a neutrino client method call.  It sends a message and then
	// decrements the wait group counter.
	cleanup := func(wg *sync.WaitGroup, s string) {
		defer wg.Done()
		sendMsg(s)
	}

	// callRescan calls the Rescan() method and asserts it completes
	// with no errors. Rescan() is called with the hash of an empty header
	// on each call.
	startHash := new(wire.BlockHeader).BlockHash()
	callRescan := func(wg *sync.WaitGroup) {
		defer cleanup(wg, "rescan")

		err := nc.Rescan(&startHash, addrs, nil)
		require.NoError(t, err)
	}

	// callNotifyReceived calls the NotifyReceived() method and asserts it
	// completes with no errors.
	callNotifyReceived := func(wg *sync.WaitGroup) {
		defer cleanup(wg, "notify received")

		err := nc.NotifyReceived(addrs)
		require.NoError(t, err)
	}

	// callNotifyBlocks calls the NotifyBlocks() method and asserts it
	// completes with no errors.
	callNotifyBlocks := func(wg *sync.WaitGroup) {
		defer cleanup(wg, "notify blocks")

		err := nc.NotifyBlocks()
		require.NoError(t, err)
	}

	// executeCalls launches the wanted number of goroutines, waits
	// for them to finish and signals all done by closing the returned
	// channel.
	executeCalls := func(n int) <-chan struct{} {
		done := make(chan struct{})

		go func() {
			defer close(done)

			var wg sync.WaitGroup
			defer wg.Wait()

			wg.Add(n)
			for i := 0; i < n; i++ {
				if i%3 == 0 {
					go callRescan(&wg)
					continue
				}

				if i%10 == 0 {
					go callNotifyBlocks(&wg)
					continue
				}

				go callNotifyReceived(&wg)
			}
		}()

		return done
	}

	// Start the client.
	err := nc.Start(t.Context())
	require.NoError(t, err)

	// Wait for all calls to complete or test to time out.
	timeout := time.After(maxDur)
	select {
	case <-timeout:
		t.Fatal("timed out")
	case <-executeCalls(wantMsgs):
		// Ensure that exactly wantRoutines number of calls were made
		// by counting the results on the message channel.
		close(msgCh)
		for str := range msgCh {
			assert.Contains(t, str, msgPrefix)
			gotMsgs++
		}

		require.Equal(t, wantMsgs, gotMsgs)
	}
}

// TestNeutrinoClientScopedWatch verifies NeutrinoClient delegates WatchAddrs
// to start the native rescan once and scopes EventBlockConnected tx
// delivery strictly to the watched subscription.
func TestNeutrinoClientScopedWatch(t *testing.T) {
	t.Parallel()

	// Configure a mock chain service and reuse mockRescanner while counting
	// rescan starts triggered by WatchAddrs.
	var rescanStarts int

	client := &NeutrinoClient{
		CS:          &mockChainService{},
		chainParams: &chaincfg.RegressionNetParams,
		newRescan: func(...neutrino.RescanOption) rescanner {
			rescanStarts++

			return &mockRescanner{}
		},
	}
	service, ok := client.CS.(*mockChainService)
	require.True(t, ok)
	service.On("Start").Return(nil).Once()
	service.On("BestBlock").Return(&headerfs.BlockStamp{
		Height: 10,
	}, nil).Times(3)
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	require.NoError(t, client.Start(t.Context()))

	// Enroll watched and unwatched subscriptions and register addr on
	// watched.
	addr, pkScript := randTestP2PKHAddr(t)
	watched := client.SubscribeChainEvents(t.Context())
	unwatched := client.SubscribeChainEvents(t.Context())
	require.NoError(
		t, watched.WatchAddrs(t.Context(), []address.Address{addr}),
	)
	require.Equal(t, 1, rescanStarts)

	// Arrange: Build a tx paying to addr and a header with an explicit
	// non-zero PrevBlock so a dropped parent copy cannot pass by zero-value
	// coincidence.
	tx := wire.NewMsgTx(wire.TxVersion)
	tx.AddTxOut(wire.NewTxOut(5000, pkScript))
	txHash := tx.TxHash()
	prevHash := chainhash.Hash{0x0a}
	hdr := &wire.BlockHeader{
		PrevBlock: prevHash,
		Timestamp: time.Now(),
	}

	// Act: Deliver the filtered block through NeutrinoClient's
	// onFilteredBlockConnected callback.
	client.onFilteredBlockConnected(11, hdr, []*btcutil.Tx{
		btcutil.NewTx(tx),
	})

	// Assert: Watched receives the tx and non-zero PrevBlock inside
	// EventBlockConnected; unwatched receives the block with the same
	// PrevBlock and zero relevant txns.
	wBlk := waitChainEvent(t, watched.BlockEvents())
	require.Equal(t, EventBlockConnected, wBlk.Type)
	require.Equal(t, int32(11), wBlk.Block.Height)
	require.Equal(t, prevHash, wBlk.PrevBlock)
	require.Len(t, wBlk.RelevantTxs, 1)
	require.Equal(t, txHash, wBlk.RelevantTxs[0].Hash)

	uBlk := waitChainEvent(t, unwatched.BlockEvents())
	require.Equal(t, EventBlockConnected, uBlk.Type)
	require.Equal(t, int32(11), uBlk.Block.Height)
	require.Equal(t, prevHash, uBlk.PrevBlock)
	require.Empty(t, uBlk.RelevantTxs)
	require.Empty(t, watched.MempoolTxns())
	require.Empty(t, unwatched.MempoolTxns())

	service.AssertExpectations(t)
}

// drainLegacyDisconnectPrefix verifies ClientConnected followed by 19
// BlockDisconnected prefix entries with heights 1..legacyPreActivationCap-1.
func drainLegacyDisconnectPrefix(t *testing.T, legacy <-chan any) {
	t.Helper()

	require.IsType(t, ClientConnected{}, waitLegacyNotification(t, legacy))

	for i := int32(1); i < int32(legacyPreActivationCap); i++ {
		disc, ok := waitLegacyNotification(t, legacy).(BlockDisconnected)
		require.True(t, ok, "expected prefix BlockDisconnected")
		require.Equal(t, i, disc.Height)
	}
}

// TestNeutrinoClientLegacyQueueBoundedUntilNotifications verifies that
// NeutrinoClient caps unread legacy notifications at legacyPreActivationCap
// while delivering SubscribeChainEvents past the cap, activates unbounded FIFO
// delivery once Notifications() is called, and resets the bound on restart.
func TestNeutrinoClientLegacyQueueBoundedUntilNotifications(t *testing.T) {
	t.Parallel()

	// Arrange: start a mock NeutrinoClient without calling Notifications().
	client := newMockNeutrinoClient()
	service, ok := client.CS.(*mockChainService)
	require.True(t, ok)
	service.On("Start").Return(nil).Twice()
	service.On("BestBlock").Return(&headerfs.BlockStamp{}, nil).Twice()
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	require.NoError(t, client.Start(t.Context()))

	sub := client.SubscribeChainEvents(t.Context())
	burst := legacyPreActivationCap + 5

	// Act: emit a burst exceeding legacyPreActivationCap while unactivated,
	// fence handler intake via BlockStamp(), then open Notifications() and
	// emit a sentinel plus a post-activation burst.
	for i := int32(1); i <= int32(burst); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockDisconnected(&hash, i, time.Time{})
		waitChainEvent(t, sub.BlockEvents())
	}

	_, err := client.BlockStamp()
	require.NoError(t, err)

	legacy := client.Notifications()

	const sentinelHeight int32 = 100

	sentinelHash := chainhash.Hash{byte(sentinelHeight)}
	client.onBlockDisconnected(&sentinelHash, sentinelHeight, time.Time{})
	waitChainEvent(t, sub.BlockEvents())

	for i := int32(1); i <= int32(burst); i++ {
		h := sentinelHeight + i
		hash := chainhash.Hash{byte(h)}
		client.onBlockDisconnected(&hash, h, time.Time{})
		waitChainEvent(t, sub.BlockEvents())
	}

	// Assert: ClientConnected and 19 prefix items precede the sentinel,
	// followed by all post-activation entries in FIFO order.
	drainLegacyDisconnectPrefix(t, legacy)

	sentinel, ok := waitLegacyNotification(t, legacy).(BlockDisconnected)
	require.True(t, ok, "expected sentinel BlockDisconnected")
	require.Equal(t, sentinelHeight, sentinel.Height)

	for i := int32(1); i <= int32(burst); i++ {
		disc, ok := waitLegacyNotification(t, legacy).(BlockDisconnected)
		require.True(t, ok, "expected post-activation BlockDisconnected")
		require.Equal(t, sentinelHeight+i, disc.Height)
	}

	// Act: restart into generation 2 without calling Notifications(), burst
	// past the cap again, then activate and send a sentinel.
	client.Stop()
	client.WaitForShutdown()
	require.NoError(t, client.Start(t.Context()))

	sub = client.SubscribeChainEvents(t.Context())
	for i := int32(1); i <= int32(burst); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockDisconnected(&hash, i, time.Time{})
		waitChainEvent(t, sub.BlockEvents())
	}

	_, err = client.BlockStamp()
	require.NoError(t, err)

	legacy = client.Notifications()
	client.onBlockDisconnected(&sentinelHash, sentinelHeight, time.Time{})
	waitChainEvent(t, sub.BlockEvents())

	// Assert: generation 2 reset activation and bounded its startup prefix.
	drainLegacyDisconnectPrefix(t, legacy)

	sentinel, ok = waitLegacyNotification(t, legacy).(BlockDisconnected)
	require.True(t, ok, "expected sentinel BlockDisconnected")
	require.Equal(t, sentinelHeight, sentinel.Height)

	service.AssertExpectations(t)
}

// TestNeutrinoClientRescanActivatesLegacyQueue verifies that calling
// NeutrinoClient.Rescan before Notifications() activates lossless legacy
// delivery so RescanFinished survives a full pre-activation startup prefix.
func TestNeutrinoClientRescanActivatesLegacyQueue(t *testing.T) {
	t.Parallel()

	// Arrange: start a mock NeutrinoClient at a known tip and fill the
	// 20-item startup prefix without opening Notifications().
	client := newMockNeutrinoClient()
	service, ok := client.CS.(*mockChainService)
	require.True(t, ok)

	header := &wire.BlockHeader{
		Version:   1,
		Timestamp: time.Unix(1700000000, 0),
	}
	tip := header.BlockHash()

	service.On("Start").Return(nil).Once()
	service.On("BestBlock").Return(&headerfs.BlockStamp{
		Hash:   tip,
		Height: 20,
	}, nil).Twice()
	service.On("GetBlockHeader", &tip).Return(header, nil).Once()
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	require.NoError(t, client.Start(t.Context()))

	sub := client.SubscribeChainEvents(t.Context())
	for i := int32(1); i <= int32(legacyPreActivationCap); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockDisconnected(&hash, i, time.Time{})
		waitChainEvent(t, sub.BlockEvents())
	}

	_, err := client.BlockStamp()
	require.NoError(t, err)

	// Act: invoke Rescan at the tip before calling Notifications(), assert
	// the per-run activation flag immediately, then open Notifications().
	require.NoError(t, client.Rescan(&tip, nil, nil))
	require.True(t, client.legacyNotificationsActive.Load())

	legacy := client.Notifications()

	// Assert: after the 20-item startup prefix, RescanFinished arrives with
	// the tip hash and height.
	drainLegacyDisconnectPrefix(t, legacy)

	fin, ok := waitLegacyNotification(t, legacy).(*RescanFinished)
	require.True(t, ok, "expected *RescanFinished")
	require.Equal(t, &tip, fin.Hash)
	require.Equal(t, int32(20), fin.Height)

	service.AssertExpectations(t)
}

// TestNeutrinoClientBlockStampAdvancesAtIntake verifies that
// NeutrinoClient.BlockStamp advances on BlockConnected intake while the legacy
// queue is unactivated (including past the 20-item prefix) and switches back
// to advancing only on Notifications() dequeue once activated.
func TestNeutrinoClientBlockStampAdvancesAtIntake(t *testing.T) {
	t.Parallel()

	// Arrange: start a mock NeutrinoClient without calling Notifications()
	// and fill the 20-item unactivated legacy prefix, fencing intake via
	// BlockStamp().
	client := newMockNeutrinoClient()
	service, ok := client.CS.(*mockChainService)
	require.True(t, ok)

	service.On("Start").Return(nil).Once()
	service.On("BestBlock").Return(&headerfs.BlockStamp{}, nil).Times(3)
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	require.NoError(t, client.Start(t.Context()))

	sub := client.SubscribeChainEvents(t.Context())
	for i := int32(1); i <= int32(legacyPreActivationCap); i++ {
		hash := chainhash.Hash{byte(i)}
		client.onBlockDisconnected(&hash, i, time.Time{})
		waitChainEvent(t, sub.BlockEvents())
	}

	_, err := client.BlockStamp()
	require.NoError(t, err)

	// Act: deliver one distinct post-cap BlockConnected callback while
	// Notifications() remains unopened.
	const wantHeight int32 = 25

	wantHash := chainhash.Hash{byte(wantHeight)}
	client.onBlockConnected(&wantHash, wantHeight, time.Unix(1, 0))

	// Assert: BlockStamp() observes the new height and hash without opening
	// or draining Notifications().
	require.Eventually(t, func() bool {
		bs, bsErr := client.BlockStamp()

		return bsErr == nil && bs.Height == wantHeight &&
			bs.Hash == wantHash
	}, defaultTestTimeout, 10*time.Millisecond)

	// Act: activate Notifications(), verify BlockStamp() immediately hands
	// off to the dequeued legacy stamp even before another event arrives,
	// then deliver a newer BlockConnected while leaving legacy unread and
	// fence intake via a trailing disconnect on sub.BlockEvents().
	legacy := client.Notifications()

	bs, err := client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, int32(0), bs.Height)
	require.Equal(t, chainhash.Hash{}, bs.Hash)

	const nextHeight int32 = 26

	nextHash := chainhash.Hash{byte(nextHeight)}
	fenceHash := chainhash.Hash{27}

	client.onBlockConnected(&nextHash, nextHeight, time.Unix(2, 0))
	client.onBlockDisconnected(&fenceHash, 27, time.Time{})
	waitChainEvent(t, sub.BlockEvents())

	// Assert: BlockStamp() still reports the initial/last-dequeued legacy
	// stamp (height 0) after post-activation intake, then advances to
	// nextHeight only once nextHeight is dequeued from Notifications().
	bs, err = client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, int32(0), bs.Height)
	require.Equal(t, chainhash.Hash{}, bs.Hash)

	drainLegacyDisconnectPrefix(t, legacy)

	blk, ok := waitLegacyNotification(t, legacy).(BlockConnected)
	require.True(t, ok, "expected activated BlockConnected")
	require.Equal(t, nextHeight, blk.Height)

	bs, err = client.BlockStamp()
	require.NoError(t, err)
	require.Equal(t, nextHeight, bs.Height)
	require.Equal(t, nextHash, bs.Hash)

	service.AssertExpectations(t)
}

// mockRescanChainSource implements the narrow neutrino.ChainSource methods
// invoked when constructing and running a Neutrino rescan in unit tests.
type mockRescanChainSource struct {
	mock.Mock
	neutrino.ChainSource
}

var (
	_ neutrino.ChainSource = (*mockRescanChainSource)(nil)
	_ rescanner            = (*mockRescan)(nil)
)

// BestBlock returns the mocked chain tip stamp used by newRescanConfig when
// StartBlock is omitted and by StateInitializing/StateSyncing during catch-up.
func (m *mockRescanChainSource) BestBlock() (*headerfs.BlockStamp, error) {
	args := m.Called()
	stamp, _ := args.Get(0).(*headerfs.BlockStamp)

	return stamp, args.Error(1)
}

// GetBlockHeader resolves the initial start block hash in newRescanConfig so
// the rescan cursor anchors on the pinned start block (or the lazily sampled
// tip on the unfixed base).
func (m *mockRescanChainSource) GetBlockHeader(
	hash *chainhash.Hash) (*wire.BlockHeader, uint32, error) {

	args := m.Called(hash)
	header, _ := args.Get(0).(*wire.BlockHeader)
	height, _ := args.Get(1).(uint32)

	return header, height, args.Error(2)
}

// GetBlockHeaderByHeight supplies height-indexed headers for StateSyncing to
// verify that the cursor remains on the active chain and to fetch successor
// blocks past the pinned start height.
func (m *mockRescanChainSource) GetBlockHeaderByHeight(
	height uint32) (*wire.BlockHeader, error) {

	args := m.Called(height)
	header, _ := args.Get(0).(*wire.BlockHeader)

	return header, args.Error(1)
}

// IsCurrent controls StateInitializing's chain-readiness gate so the rescan
// transitions into StateSyncing instead of waiting on a retry timer.
func (m *mockRescanChainSource) IsCurrent() bool {
	args := m.Called()

	return args.Bool(0)
}

// Subscribe supplies an idle block notification subscription delivering no
// live events, ensuring block 464 can arrive only via catch-up from the pinned
// start block.
func (m *mockRescanChainSource) Subscribe(
	bestHeight uint32) (*blockntfns.Subscription, error) {

	args := m.Called(bestHeight)
	sub, _ := args.Get(0).(*blockntfns.Subscription)

	return sub, args.Error(1)
}

// mockRescan implements rescanner using mock.Mock so unit tests can assert
// exact Start invocations and realistic result channels.
type mockRescan struct {
	mock.Mock
	rescanner
}

// Start records the rescan launch and returns the mocked error channel.
func (m *mockRescan) Start() <-chan error {
	args := m.Called()
	errChan, _ := args.Get(0).(<-chan error)

	return errChan
}

// TestNeutrinoClientNotifyReceivedStartBlock verifies that NotifyReceived
// captures the chain service's best block synchronously before returning, so
// when a forward block connects after NotifyReceived and the caller's tip
// check but before the async rescan goroutine initializes, the rescan still
// catches up and delivers that block even with an idle block subscription.
func TestNeutrinoClientNotifyReceivedStartBlock(t *testing.T) {
	t.Parallel()

	// Arrange: Build a two-block chain (463 -> 464), start a
	// NeutrinoClient at tip 463 with a real neutrino.NewRescan, and gate
	// the rescan goroutine's first chain lookup until after NotifyReceived
	// returns and the caller observes tip 463 via GetBestBlock.
	const (
		tipHeight  int32 = 463
		nextHeight int32 = 464
	)

	tipHeader := &wire.BlockHeader{
		Version:   1,
		Timestamp: time.Unix(1700000000, 0),
	}
	tipHash := tipHeader.BlockHash()
	tipStamp := &headerfs.BlockStamp{Hash: tipHash, Height: tipHeight}

	nextHeader := &wire.BlockHeader{
		Version:   1,
		PrevBlock: tipHash,
		Timestamp: time.Unix(1700000600, 0),
	}
	nextHash := nextHeader.BlockHash()
	nextStamp := &headerfs.BlockStamp{Hash: nextHash, Height: nextHeight}

	// Serve tip 463 for Start, NotifyReceived, and the caller's post-call
	// GetBestBlock check, then tip 464 for the two dispatchRescanFinished
	// callbacks emitted when block 464 is delivered.
	service := &mockChainService{}
	service.On("Start").Return(nil).Once()
	service.On("BestBlock").Return(tipStamp, nil).Times(3)
	service.On("BestBlock").Return(nextStamp, nil).Twice()

	releaseRescan := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseRescan) })
	waitRelease := func(mock.Arguments) { <-releaseRescan }

	// Keep the block subscription idle with no live event for block 464 so
	// delivery can succeed only if the rescan catches up from start 463.
	ntfns := make(chan blockntfns.BlockNtfn)
	sub := &blockntfns.Subscription{
		Notifications: ntfns,
		Cancel:        sync.OnceFunc(func() { close(ntfns) }),
	}

	// Gate the rescan source's first lookup on releaseRescan and permit
	// GetBlockHeader for either 463 (fixed) or 464 (unfixed base) so an
	// unfixed base reaches the idle subscription and fails specifically on
	// missing delivery of 464.
	chainSource := &mockRescanChainSource{}
	chainSource.On("GetBlockHeader", &tipHash).Run(waitRelease).
		Return(tipHeader, uint32(tipHeight), nil).Once()
	chainSource.On("GetBlockHeader", &nextHash).Run(waitRelease).
		Return(nextHeader, uint32(nextHeight), nil).Maybe()
	chainSource.On("BestBlock").Run(waitRelease).Return(nextStamp, nil)
	chainSource.On("Subscribe", uint32(0)).Return(sub, nil).Once()
	chainSource.On("IsCurrent").Return(true).Once()
	chainSource.On("GetBlockHeaderByHeight", uint32(tipHeight)).
		Return(tipHeader, nil).Once()
	chainSource.On("GetBlockHeaderByHeight", uint32(nextHeight)).
		Return(nextHeader, nil)

	client := &NeutrinoClient{
		CS:          service,
		chainParams: &chaincfg.RegressionNetParams,
		newRescan: func(opts ...neutrino.RescanOption) rescanner {
			return neutrino.NewRescan(chainSource, opts...)
		},
	}

	// Register mock expectation verification first so LIFO cleanup checks
	// expectations once, after rescan and client shutdown both complete.
	t.Cleanup(func() {
		service.AssertExpectations(t)
		chainSource.AssertExpectations(t)
	})

	require.NoError(t, client.Start(t.Context()))
	t.Cleanup(func() {
		client.Stop()
		client.WaitForShutdown()
	})

	// Fence notificationHandler startup so its initial GetBestBlock call
	// completes before NotifyReceived runs.
	_, err := client.BlockStamp()
	require.NoError(t, err)

	events := client.SubscribeChainEvents(t.Context())

	// Act: Activate notifications at tip 463, register rescan teardown
	// immediately after startup succeeds, verify the caller still observes
	// tip 463, then advance the tip to 464 by releasing the gated lookup.
	err = client.NotifyReceived(nil)
	require.NoError(t, err)

	rescanQuit := client.rescanQuit
	rescan := client.rescan
	t.Cleanup(func() {
		release()
		close(rescanQuit)
		rescan.WaitForShutdown()
	})

	bestHash, bestHeight, err := client.GetBestBlock()
	require.NoError(t, err)
	require.Equal(t, &tipHash, bestHash)
	require.Equal(t, tipHeight, bestHeight)

	release()

	// Assert: Block 464 is delivered on SubscribeChainEvents and advances
	// BlockStamp to 464; registered LIFO cleanups then join the rescan and
	// client before verifying all mock expectations once.
	ev := waitChainEvent(t, events.BlockEvents())
	require.Equal(t, EventBlockConnected, ev.Type)
	require.Equal(t, nextHeight, ev.Block.Height)
	require.Equal(t, nextHash, ev.Block.Hash)

	require.Eventually(t, func() bool {
		bs, bsErr := client.BlockStamp()

		return bsErr == nil && bs.Height == nextHeight &&
			bs.Hash == nextHash
	}, defaultTestTimeout, 10*time.Millisecond)
}

// TestNeutrinoClientNotifyReceivedBestBlockError verifies that a BestBlock
// failure during NotifyReceived returns the error without creating a rescan or
// marking the client as scanning, allowing a subsequent call to succeed.
func TestNeutrinoClientNotifyReceivedBestBlockError(t *testing.T) {
	t.Parallel()

	// Arrange: Fail the first BestBlock lookup and succeed on the retry
	// with a mock.Mock rescanner returning a buffered error channel that
	// matches (*neutrino.Rescan).Start.
	service := &mockChainService{}
	bestBlockErr := errors.New("best block unavailable")
	tipStamp := &headerfs.BlockStamp{
		Hash:   chainhash.Hash{1},
		Height: 10,
	}

	service.On("BestBlock").Return(
		(*headerfs.BlockStamp)(nil), bestBlockErr,
	).Once()
	service.On("BestBlock").Return(tipStamp, nil).Once()

	rescanErrCh := (<-chan error)(make(chan error, 1))
	rescanMock := &mockRescan{}
	rescanMock.On("Start").Return(rescanErrCh).Once()

	client := &NeutrinoClient{
		CS: service,
		newRescan: func(...neutrino.RescanOption) rescanner {
			return rescanMock
		},
	}

	// Act: Call NotifyReceived while BestBlock fails, inspect the
	// untouched state, then retry once BestBlock succeeds.
	err := client.NotifyReceived(nil)

	// Assert: The failed lookup propagates the wrapped error without
	// creating a rescan or setting scanning, and the retry starts and
	// stores the rescan and its error channel cleanly.
	require.ErrorIs(t, err, bestBlockErr)
	require.Nil(t, client.rescan)
	require.False(t, client.scanning)

	err = client.NotifyReceived(nil)
	require.NoError(t, err)
	require.Same(t, rescanMock, client.rescan)
	require.Equal(t, rescanErrCh, client.rescanErr)
	require.True(t, client.scanning)
	service.AssertExpectations(t)
	rescanMock.AssertExpectations(t)
}
