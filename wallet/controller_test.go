package wallet

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bwmock "github.com/btcsuite/btcwallet/bwtest/mock"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	walletmock "github.com/btcsuite/btcwallet/wallet/internal/bwtest/mock"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestPerformRuntimeSetupRoutesStoreStartup verifies that startup setup uses
// the runtime store paths for account loading and lease cleanup.
func TestPerformRuntimeSetupRoutesStoreStartup(t *testing.T) {
	t.Parallel()

	w, deps := createTestWalletWithMocks(t)
	w.id = 51
	birthdayBlock := &db.Block{
		Hash:      chainhash.Hash{51},
		Height:    100,
		Timestamp: time.Unix(1710003700, 0),
	}
	accountNumber0 := uint32(0)

	deps.store.On("GetWallet", mock.Anything, "").Return(&db.WalletInfo{
		Name:          "",
		BirthdayBlock: birthdayBlock,
	}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID: w.id,
	}).Return([]db.AccountInfo{{AccountNumber: &accountNumber0}}, nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything, w.id).Return(nil).
		Once()

	err := w.performRuntimeSetup(t.Context())
	require.NoError(t, err)
}

// TestHandleUnlockReq verifies that handleUnlockReq unlocks the key vault and
// updates the wallet state.
func TestHandleUnlockReq(t *testing.T) {
	t.Parallel()

	// Arrange: Create a test wallet and mock its dependencies.
	w, deps := createTestWalletWithMocks(t)

	// Simulate the wallet being in the 'Started' state, which is a
	// prerequisite for unlocking.
	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	pass := []byte("password")
	req := newUnlockReq(UnlockRequest{Passphrase: pass})

	// Setup the expected call to the key vault's Unlock method.
	deps.vault.On(
		"Unlock", mock.Anything, pass,
	).Return(nil).Once()

	// Act: Dispatch the unlock request to the handler.
	w.handleUnlockReq(req)

	// Assert: Verify that the response indicates success and the wallet
	// state has transitioned to 'Unlocked'.
	resp := <-req.resp
	require.NoError(t, resp)
	require.True(t, w.state.isUnlocked())
}

// TestHandleUnlockReq_Errors verifies that handleUnlockReq rejects a stopped
// wallet and propagates key-vault failures.
func TestHandleUnlockReq_Errors(t *testing.T) {
	t.Parallel()

	t.Run("ErrStateForbidden", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a test wallet. By default, it is in the 'Stopped'
		// state.
		w, _ := createTestWalletWithMocks(t)

		pass := []byte("password")
		req := newUnlockReq(UnlockRequest{Passphrase: pass})

		// Act: Attempt to unlock the wallet while it is stopped.
		w.handleUnlockReq(req)

		// Assert: Verify that the request fails with ErrStateForbidden.
		err := <-req.resp
		require.ErrorIs(t, err, ErrStateForbidden)
	})

	t.Run("key vault failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: Create a test wallet and transition to 'Started'.
		w, deps := createTestWalletWithMocks(t)
		require.NoError(t, w.state.toStarting())
		require.NoError(t, w.state.toStarted())

		pass := []byte("password")
		req := newUnlockReq(UnlockRequest{Passphrase: pass})
		deps.vault.On(
			"Unlock", mock.Anything, pass,
		).Return(
			errDBMock,
		).Once()

		// Act: Attempt to unlock the wallet.
		w.handleUnlockReq(req)

		// Assert: Verify that the key-vault error is propagated.
		err := <-req.resp
		require.ErrorContains(t, err, "db error")
	})
}

// TestControllerChangePassphraseOwnsAcceptedBuffers verifies that cancellation
// releases caller buffers while the accepted handler retains selected inputs.
func TestControllerChangePassphraseOwnsAcceptedBuffers(t *testing.T) {
	t.Parallel()

	// Each selection carries only its chosen halves to the Vault; ignored
	// fields and empty public values must retain their existing semantics.
	//nolint:staticcheck // Tests legacy kvdb public passphrase.
	tests := []struct {
		name string
		req  ChangePassphraseRequest
		want keyvault.ChangePassphraseParams
	}{
		{
			name: "Private",
			req: ChangePassphraseRequest{
				ChangePrivate: true,
				PrivateOld:    []byte("old-private"),
				PrivateNew:    []byte("new-private"),
				PublicOld:     []byte("ignored"),
				PublicNew:     []byte("ignored"),
			},
			want: keyvault.ChangePassphraseParams{
				PrivateOld: []byte("old-private"),
				PrivateNew: []byte("new-private"),
			},
		},
		{
			name: "Public",
			req: ChangePassphraseRequest{
				ChangePublic: true,
				PublicOld:    []byte("old-public"),
				PublicNew:    []byte("new-public"),
				PrivateOld:   []byte("ignored"),
				PrivateNew:   []byte("ignored"),
			},
			want: keyvault.ChangePassphraseParams{
				PublicOld: []byte("old-public"),
				PublicNew: []byte("new-public"),
			},
		},
		{
			name: "Both",
			req: ChangePassphraseRequest{
				ChangePublic:  true,
				PublicOld:     []byte("old-public"),
				PublicNew:     []byte("new-public"),
				ChangePrivate: true,
				PrivateOld:    []byte("old-private"),
				PrivateNew:    []byte("new-private"),
			},
			want: keyvault.ChangePassphraseParams{
				PublicOld:  []byte("old-public"),
				PublicNew:  []byte("new-public"),
				PrivateOld: []byte("old-private"),
				PrivateNew: []byte("new-private"),
			},
		},
		{
			name: "NilPublic",
			req: ChangePassphraseRequest{
				ChangePublic: true,
			},
			want: keyvault.ChangePassphraseParams{
				PublicOld: []byte{},
			},
		},
		{
			name: "EmptyPublic",
			req: ChangePassphraseRequest{
				ChangePublic: true,
				PublicOld:    []byte{},
				PublicNew:    []byte{},
			},
			want: keyvault.ChangePassphraseParams{
				PublicOld: []byte{},
				PublicNew: []byte{},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Accept the call through the real unbuffered channel
			// but hold its handler until the canceled caller has returned.
			w, deps := createTestWalletWithMocks(t)
			require.NoError(t, w.state.toStarting())
			require.NoError(t, w.state.toStarted())

			deps.vault.On("ChangePassphrase", mock.Anything, tc.want).
				Return(nil).Once()

			ctx, cancel := context.WithCancel(t.Context())
			errChan := make(chan error, 1)
			doneChan := make(chan struct{})

			go func() {
				defer close(doneChan)

				errChan <- w.ChangePassphrase(ctx, tc.req)
			}()

			t.Cleanup(func() {
				cancel()
				<-doneChan
			})

			var accepted changePassphraseReq
			select {
			case raw := <-w.requestChan:
				var ok bool

				accepted, ok = raw.(changePassphraseReq)
				require.True(t, ok)

			case <-time.After(time.Second):
				t.Fatal("timeout waiting for request")
			}

			// Act: End only the caller's wait, then clear old credentials
			// and reuse the new buffers before the handler reads its inputs.
			cancel()

			select {
			case err := <-errChan:
				require.ErrorIs(t, err, context.Canceled)

			case <-time.After(time.Second):
				t.Fatal("timeout waiting for cancellation")
			}

			clear(tc.req.PrivateOld)
			clear(tc.req.PrivateNew)
			clear(tc.req.PublicOld)
			clear(tc.req.PublicNew)
			copy(tc.req.PrivateNew, "reused")
			copy(tc.req.PublicNew, "reused")

			// Assert: The mock checks original selected values at call time;
			// the buffered result lets the abandoned request finish normally.
			w.handleChangePassphraseReq(accepted)
			require.NoError(t, <-accepted.resp)
		})
	}
}

// TestControllerChangePassphraseWaitsForAcceptedResultDuringShutdown verifies
// that shutdown does not hide the result of an accepted passphrase change.
func TestControllerChangePassphraseWaitsForAcceptedResultDuringShutdown(
	t *testing.T) {

	t.Parallel()

	// Arrange: Start a wallet and call ChangePassphrase asynchronously so the
	// test can capture the request after the wallet has accepted ownership.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	errChan := make(chan error, 1)
	go func() {
		errChan <- w.ChangePassphrase(t.Context(),
			ChangePassphraseRequest{})
	}()

	var accepted changePassphraseReq
	select {
	case rawReq := <-w.requestChan:
		var ok bool

		accepted, ok = rawReq.(changePassphraseReq)
		require.True(t, ok, "expected a change passphrase request")

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for request")
	}

	// Act: Begin shutdown after admission, then deliver the handler result.
	// This ordering reproduces the race where shutdown previously preempted
	// the response even though the accepted operation could still complete.
	w.cancel()

	accepted.resp <- errDBMock

	// Assert: The caller receives the accepted request's exact result instead
	// of a lifecycle error produced solely because shutdown began.
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, errDBMock)

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerChangePassphraseDrainsDuringManagerStop verifies that accepted
// rotation survives caller and runtime cancellation and drains before teardown.
func TestControllerChangePassphraseDrainsDuringManagerStop(t *testing.T) {
	t.Parallel()

	// Both observation modes share the same accepted work and shutdown path.
	for _, tc := range []struct {
		name         string
		cancelCaller bool
	}{
		{
			name:         "Caller canceled",
			cancelCaller: true,
		},
		{
			name: "Caller waiting",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				t.Helper()

				// Arrange: Run the real request loop under a Manager whose
				// strict backend mock verifies closure follows Vault lock.
				// Existing fixtures join workers and verify all mocks.
				w, deps := createTestWalletWithMocks(t)

				// Publish runtime metadata before starting mainLoop so
				// cancellation can test value retention without a race.
				type runtimeValueKey int

				key := runtimeValueKey(0)
				w.lifetimeCtx = context.WithValue(
					w.lifetimeCtx, key, "runtime-value",
				)
				startLoadedWalletForTest(t, w)

				// Start the empty owner before publishing the synthetic Wallet;
				// public Stop must only run after a successful Manager Start.
				backend := &managerBackendMock{}
				backend.On("listWallets", mock.Anything).
					Return([]*walletData{}, nil).Once()

				source := &bwmock.Chain{}
				manager := newManagerLifecycleTest(t, backend, source)

				_, err := manager.Start(t.Context())
				require.NoError(t, err)

				manager.wallets[w.cfg.Name] = w

				entered := make(chan context.Context, 1)
				release := make(chan struct{})
				returned := make(chan struct{})
				locked := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				t.Cleanup(unblock)

				// Hold the accepted call without honoring cancellation so
				// the test controls completion independently of its context.
				deps.vault.On(
					"ChangePassphrase", mock.Anything,
					keyvault.ChangePassphraseParams{},
				).Run(func(args mock.Arguments) {
					ctx, _ := args.Get(0).(context.Context)
					entered <- ctx
					<-release
					close(returned)
				}).Return(errDBMock).Once()
				vaultLock := deps.vault.On("Lock").Run(
					func(mock.Arguments) {
						// Lock must wait for the held operation to finish.
						select {
						case <-returned:
						default:
							t.Error("Vault locked during rotation")
						}
						close(locked)
					},
				).Return().Once()
				backend.On("close").Return(nil).Once().
					NotBefore(vaultLock)

				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)

				result := make(chan error, 1)
				stopped := make(chan error, 1)

				// Act: Wait for actual Vault entry before canceling the
				// observer, then let Manager Stop cancel the Wallet runtime.
				// Buffered results let either caller finish without a waiter.
				go func() {
					result <- w.ChangePassphrase(
						ctx, ChangePassphraseRequest{},
					)
				}()

				operationCtx := <-entered
				require.NotNil(t, operationCtx)

				if tc.cancelCaller {
					// Caller cancellation must return before Vault release.
					cancel()
					require.ErrorIs(t, <-result, context.Canceled)
				}

				go func() { stopped <- manager.Stop() }()

				<-w.lifetimeCtx.Done()
				synctest.Wait()

				// Assert: With fake time frozen and Stop durably blocked,
				// the operation retains runtime values and a usable deadline.
				// Neither teardown nor a live observer may finish early.
				require.NoError(t, operationCtx.Err())
				require.Equal(
					t, "runtime-value", operationCtx.Value(key),
				)
				deadline, ok := operationCtx.Deadline()
				require.True(t, ok, "rotation needs its own deadline")
				require.True(t, deadline.After(time.Now()))

				select {
				case <-locked:
					t.Fatal("Vault locked before rotation completed")
				case err := <-stopped:
					t.Fatalf("Stop returned during rotation: %v", err)
				case err := <-result:
					t.Fatalf("caller returned during rotation: %v", err)
				default:
				}

				// Completion releases the join and permits teardown. A live
				// observer still receives the Vault's exact result.
				unblock()

				if !tc.cancelCaller {
					require.ErrorIs(t, <-result, errDBMock)
				}

				require.NoError(t, <-stopped)
			})
		})
	}
}

// TestControllerChangePassphrase_Interrupted_WaitTimeout verifies
// ChangePassphrase when response wait times out.
func TestControllerChangePassphrase_Interrupted_WaitTimeout(t *testing.T) {
	t.Parallel()

	// Arrange: Block during response wait and allow timeout.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	ctx, cancel := context.WithTimeout(t.Context(),
		10*time.Millisecond)
	defer cancel()

	errChan := make(chan error, 1)
	go func() {
		errChan <- w.ChangePassphrase(ctx,
			ChangePassphraseRequest{})
	}()

	select {
	case <-w.requestChan:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// Assert: Verify timeout.
	select {
	case err := <-errChan:
		require.ErrorContains(t, err,
			"context deadline exceeded")
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestHandleLockReq verifies that the handleLockReq method correctly processes
// a lock request by invoking the address manager's Lock method and updating
// the wallet state.
func TestHandleLockReq(t *testing.T) {
	t.Parallel()

	// Arrange: Create a test wallet and transition it to 'Started' and
	// then 'Unlocked'.
	w, deps := createTestWalletWithMocks(t)
	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())
	w.state.toUnlocked()

	req := newLockReq()

	// Setup the expected call to the key vault's Lock method.
	deps.vault.On("Lock").Return().Once()

	// Act: Dispatch the lock request to the handler.
	w.handleLockReq(req)

	// Assert: Verify that the response indicates success and the wallet
	// state is no longer 'Unlocked'.
	resp := <-req.resp
	require.NoError(t, resp)
	require.False(t, w.state.isUnlocked())
}

// TestHandleLockReq_Errors verifies that handleLockReq correctly handles error
// conditions, such as attempting to lock a stopped wallet.
func TestHandleLockReq_Errors(t *testing.T) {
	t.Parallel()

	// Arrange: Create a test wallet in the default 'Stopped' state.
	w, _ := createTestWalletWithMocks(t)

	req := newLockReq()

	// Act: Attempt to lock the wallet.
	w.handleLockReq(req)

	// Assert: Verify that the request fails with ErrStateForbidden.
	err := <-req.resp
	require.ErrorIs(t, err, ErrStateForbidden)
}

// TestMainLoop verifies that the wallet's main event loop can start and stop
// correctly in response to context cancellation.
func TestMainLoop(t *testing.T) {
	t.Parallel()

	// Arrange: Create a test wallet and setup a cancellable context to
	// control the main loop's lifecycle.
	w, deps := createTestWalletWithMocks(t)
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	ctx, cancel := context.WithCancel(t.Context())
	w.lifetimeCtx = ctx
	w.cancel = cancel

	var testWg sync.WaitGroup
	testWg.Add(1)
	w.wg.Add(1)

	// Act: Start the main loop in a background goroutine.
	go func() {
		defer testWg.Done()

		w.mainLoop()
	}()

	// Act: Cancel the context to signal the main loop to exit.
	cancel()

	// Assert: Wait for the main loop to exit, ensuring it respects the
	// context cancellation.
	testWg.Wait()
}

// TestHandleChangePassphraseReq verifies that handler completion erases owned
// passphrases on success and Vault failure without changing caller buffers.
func TestHandleChangePassphraseReq(t *testing.T) {
	t.Parallel()

	// Both dependency outcomes must release all four operation-owned inputs.
	tests := []struct {
		name string
		err  error
	}{
		{
			name: "Success",
		},
		{
			name: "VaultFailure",
			err:  errDBMock,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Retain both caller and operation slices so erasure
			// can be checked after the real handler and its defers finish.
			w, deps := createTestWalletWithMocks(t)
			require.NoError(t, w.state.toStarting())
			require.NoError(t, w.state.toStarted())

			caller := ChangePassphraseRequest{
				ChangePublic:  true,
				PublicOld:     []byte("old"),
				PublicNew:     []byte("new"),
				ChangePrivate: true,
				PrivateOld:    []byte("old"),
				PrivateNew:    []byte("new"),
			}
			req := newChangePassphraseReq(caller)

			//nolint:staticcheck // Legacy kvdb public passphrase.
			deps.vault.On(
				"ChangePassphrase", mock.Anything,
				keyvault.ChangePassphraseParams{
					PublicOld:  caller.PublicOld,
					PublicNew:  caller.PublicNew,
					PrivateOld: caller.PrivateOld,
					PrivateNew: caller.PrivateNew,
				},
			).Return(tc.err).Once()

			// Act: Complete the selected rotation through the mocked Vault;
			// its response and deferred cleanup must follow either outcome.
			w.handleChangePassphraseReq(req)

			// Assert: Only owned secrets are zeroed, and the original
			// success or failure still reaches the buffered response.
			require.ErrorIs(t, <-req.resp, tc.err)
			require.Equal(t, []byte{0, 0, 0}, req.req.PublicOld)
			require.Equal(t, []byte{0, 0, 0}, req.req.PublicNew)
			require.Equal(t, []byte{0, 0, 0}, req.req.PrivateOld)
			require.Equal(t, []byte{0, 0, 0}, req.req.PrivateNew)
			require.Equal(t, []byte("old"), caller.PublicOld)
			require.Equal(t, []byte("new"), caller.PublicNew)
			require.Equal(t, []byte("old"), caller.PrivateOld)
			require.Equal(t, []byte("new"), caller.PrivateNew)
		})
	}
}

// TestControllerStart verifies that start correctly initializes the
// wallet, verifying the birthday block, loading accounts, cleaning up locks,
// and preparing the native birthday before starting the syncer.
func TestControllerStart(t *testing.T) {
	t.Parallel()

	// Arrange: Use the existing startup fixture with a native client and
	// verified birthday block, so startup must still prepare its scan hint.
	w, deps := createTestWalletWithMocks(t)
	native := &chain.NeutrinoClient{}
	w.cfg.Chain = native
	birthday := time.Unix(1700000000, 0)
	expected := &chain.NeutrinoClient{}
	expected.SetStartTime(birthday)

	birthdayReady := make(chan bool, 1)

	// 1. Mock verifyBirthday: Expect a call to retrieve the birthday
	//    block.
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{
			Birthday:      birthday,
			BirthdayBlock: &db.Block{Height: 100},
		}, nil,
	).Once()

	// 2. Mock DBGetAllAccounts: Expect a call to load active account
	//    managers.
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()

	// 3. Mock deleteExpiredLeases: Expect a call to cleanup expired
	//    leases through the store.
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()

	// Observe configuration when the worker begins, before it can wait for
	// currency or activate scanning. Compare with the public setter's result
	// and report to the test goroutine, which owns all assertions.
	deps.syncer.On(
		"run", mock.Anything,
	).Return(nil).Run(func(mock.Arguments) {
		birthdayReady <- reflect.DeepEqual(expected, native)
	}).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	// Allow Stop to clear secret material.
	expectStopTeardown(deps)

	// Act: Complete synchronous setup and launch the existing Wallet loops.
	err := w.start(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, w.stop())
	})

	// Assert: Startup publishes Started only after preparing the persisted
	// hint, including when the background worker runs immediately. Cleanup
	// joins both Wallet loops even if this regression assertion fails.
	require.True(t, w.state.isStarted())
	require.True(t, <-birthdayReady, "native birthday precedes sync startup")
}

// TestControllerUnlock_Interrupted_SendCancelled verifies Unlock when the
// request send is interrupted by context cancellation.
func TestControllerUnlock_Interrupted_SendCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and a cancelled context during Unlock.
	w1, _ := createTestWalletWithMocks(t)
	require.NoError(t, w1.state.toStarting())
	require.NoError(t, w1.state.toStarted())

	w1.requestChan = make(chan any) // Unbuffered to block send.
	ctx1, cancel1 := context.WithCancel(t.Context())

	errChan1 := make(chan error, 1)
	go func() {
		errChan1 <- w1.Unlock(ctx1,
			UnlockRequest{Passphrase: []byte("pw")})
	}()

	// Act: Cancel context to interrupt send.
	cancel1()

	// Assert: Verify cancellation error.
	select {
	case err := <-errChan1:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerUnlock_Interrupted_SendShutdown verifies Unlock when the
// request send is interrupted by wallet shutdown.
func TestControllerUnlock_Interrupted_SendShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and trigger shutdown during Unlock.
	w2, _ := createTestWalletWithMocks(t)
	require.NoError(t, w2.state.toStarting())
	require.NoError(t, w2.state.toStarted())

	w2.requestChan = make(chan any)

	errChan2 := make(chan error, 1)
	go func() {
		errChan2 <- w2.Unlock(t.Context(),
			UnlockRequest{Passphrase: []byte("pw")})
	}()

	// Act: Stop wallet.
	w2.cancel()

	// Assert: Verify shutdown error.
	select {
	case err := <-errChan2:
		require.ErrorIs(t, err, ErrWalletStopped)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerUnlock_Interrupted_WaitCancelled verifies Unlock when the
// response wait is interrupted by context cancellation.
func TestControllerUnlock_Interrupted_WaitCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet with a buffered channel to allow send but
	// block on response.
	w3, _ := createTestWalletWithMocks(t)
	require.NoError(t, w3.state.toStarting())
	require.NoError(t, w3.state.toStarted())

	ctx3, cancel3 := context.WithCancel(t.Context())

	errChan3 := make(chan error, 1)
	go func() {
		errChan3 <- w3.Unlock(ctx3,
			UnlockRequest{Passphrase: []byte("pw")})
	}()

	// Wait for request to be sent.
	select {
	case <-w3.requestChan:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for request")
	}

	// Act: Cancel context during response wait.
	cancel3()

	// Assert: Verify cancellation error.
	select {
	case err := <-errChan3:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerUnlockWaitsForAcceptedResultDuringShutdown verifies that
// shutdown does not hide the result of an accepted unlock request.
func TestControllerUnlockWaitsForAcceptedResultDuringShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Start a wallet and call Unlock asynchronously so the test can
	// capture the request after the wallet has accepted ownership.
	w4, _ := createTestWalletWithMocks(t)
	require.NoError(t, w4.state.toStarting())
	require.NoError(t, w4.state.toStarted())

	errChan4 := make(chan error, 1)
	go func() {
		errChan4 <- w4.Unlock(t.Context(),
			UnlockRequest{Passphrase: []byte("pw")})
	}()

	var accepted unlockReq
	select {
	case rawReq := <-w4.requestChan:
		var ok bool

		accepted, ok = rawReq.(unlockReq)
		require.True(t, ok, "expected an unlock request")

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for request")
	}

	// Act: Begin shutdown after admission, then deliver the handler result.
	// This ordering reproduces the race where shutdown previously preempted
	// the response even though the accepted operation could still complete.
	w4.cancel()

	accepted.resp <- errDBMock

	// Assert: The caller receives the accepted request's exact result instead
	// of a lifecycle error produced solely because shutdown began.
	select {
	case err := <-errChan4:
		require.ErrorIs(t, err, errDBMock)

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerVerifyBirthday_Verified verifies that verifyBirthday
// returns early if the birthday block is already verified.
func TestControllerVerifyBirthday_Verified(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet where the birthday block is already verified.
	w, deps := createTestWalletWithMocks(t)
	bs := waddrmgr.BlockStamp{Height: 123, Hash: chainhash.Hash{0x01}}
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{
			BirthdayBlock: &db.Block{
				Height: 123,
				Hash:   chainhash.Hash{0x01},
			},
		}, nil).Once()

	// Act: Verify birthday.
	err := w.verifyBirthday(t.Context())

	// Assert: Verify success.
	require.NoError(t, err)
	require.Equal(t, bs, w.birthdayBlock)
}

// TestControllerVerifyBirthday_LocateFail verifies verifyBirthday failure
// when locateBirthdayBlock fails.
func TestControllerVerifyBirthday_LocateFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where the birthday block is not set
	// and chain lookup fails.
	w, deps := createTestWalletWithMocks(t)

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{Birthday: time.Now()}, nil).Once()
	deps.chain.On("GetBestBlock").Return(nil, int32(0), errChainMock).Once()

	// Act: Attempt to verify birthday.
	err := w.verifyBirthday(t.Context())

	// Assert: Verify failure.
	require.ErrorContains(t, err, "chain error")
}

// TestControllerVerifyBirthday_PutFail verifies verifyBirthday failure
// when DBPutBirthdayBlock fails.
func TestControllerVerifyBirthday_PutFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where block location succeeds but
	// persisting the birthday block fails.
	w, deps := createTestWalletWithMocks(t)

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{Birthday: time.Now()}, nil).Once()
	deps.chain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(100), nil).Once()
	deps.chain.On("GetBlockHash", mock.Anything).Return(
		&chainhash.Hash{}, nil).Maybe()
	deps.chain.On("GetBlockHeader", mock.Anything).Return(
		&wire.BlockHeader{}, nil).Maybe()
	deps.store.On("UpdateWallet", mock.Anything, mock.Anything).Return(
		errPutMock).Once()

	// Act: Attempt to verify birthday.
	err := w.verifyBirthday(t.Context())

	// Assert: Verify failure.
	require.ErrorContains(t, err, "put error")
}

// TestSubmitRescanRequest_Errors verifies submitRescanRequest error paths.
func TestSubmitRescanRequest_Errors(t *testing.T) {
	t.Parallel()

	t.Run("ErrStateForbidden", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a stopped wallet.
		w, _ := createTestWalletWithMocks(t)

		// Act: Attempt to submit rescan.
		err := w.submitRescanRequest(t.Context(), scanTypeRewind, 0, nil)

		// Assert: Verify failure.
		require.ErrorIs(t, err, ErrStateForbidden)
	})

	t.Run("GetBestBlock_Failure", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a started wallet where best block lookup fails.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.syncer.On("syncState").Return(syncStateSynced)
		deps.chain.On("GetBestBlock").Return(
			nil, int32(0), errBestBlock).Once()

		// Act: Attempt to submit rescan.
		err := w.submitRescanRequest(t.Context(), scanTypeRewind,
			0, nil)

		// Assert: Verify failure.
		require.ErrorContains(t, err, "best block fail")
	})

	t.Run("CanceledBeforeAdmission", func(t *testing.T) {
		t.Parallel()

		// Arrange: Start the request loop so it is ready to receive, and
		// allow a wrongly admitted scan to reach the syncer mailbox.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.syncer.On("syncState").Return(syncStateSynced)
		deps.chain.On("GetBestBlock").Return(
			&chainhash.Hash{}, int32(100), nil,
		).Maybe()
		deps.syncer.On("requestScan", mock.Anything, mock.Anything).Return(
			nil,
		).Maybe()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		// Act and Assert: A ready request loop and a canceled caller are
		// both selectable, so repeat the call to expose a random admission.
		for range 64 {
			for _, typ := range []scanType{scanTypeRewind, scanTypeTargeted} {
				err := w.submitRescanRequest(ctx, typ, 50, nil)
				require.ErrorIs(t, err, context.Canceled)
			}
		}

		deps.syncer.AssertNotCalled(
			t, "requestScan", mock.Anything, mock.Anything,
		)
	})
}

// TestControllerStop verifies that stop correctly shuts down the
// wallet, waiting for the syncer and other background processes to exit.
func TestControllerStop(t *testing.T) {
	t.Parallel()

	// Arrange: Start a Wallet whose sync worker observes shutdown but cannot
	// return until released. This proves stop waits for complete teardown.
	// Retain its construction lifetime to observe that scope's cancellation.
	w, deps := createTestWalletWithMocks(t)
	lifetime := w.lifetimeCtx
	draining := make(chan struct{})
	release := make(chan struct{})

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()

	// Keep the worker alive after it observes Wallet cancellation so the test
	// can distinguish shutdown initiation from complete teardown.
	deps.syncer.On("run", mock.Anything).Run(func(args mock.Arguments) {
		ctx, ok := args.Get(0).(context.Context)
		if !ok {
			return
		}

		<-ctx.Done()
		close(draining)
		<-release
	}).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	require.NoError(t, w.start(t.Context()))
	require.True(t, w.state.isStarted())

	// Put the wallet in the unlocked state, mirroring a wallet that holds
	// decrypted vault keys at shutdown. Stop must lock the vault exactly
	// once so no runtime key outlives a serial Stop and a later Unlock does
	// not fail with ErrVaultUnlocked.
	w.state.toUnlocked()
	require.True(t, w.state.isUnlocked())

	deps.vault.On("Lock").Return().Once()

	stopResult := make(chan error, 1)

	// Act: Invoke stop, wait until its worker begins draining, and keep
	// teardown blocked until the test has observed that stop did not return
	// early.
	go func() {
		stopResult <- w.stop()
	}()

	<-draining

	// Assert: stop remains blocked while the Wallet worker is active; after
	// release, it locks the Vault and records the terminal state before
	// returning its result.
	select {
	case err := <-stopResult:
		t.Fatalf("Stop returned before worker drain: %v", err)
	default:
	}

	close(release)
	require.NoError(t, <-stopResult)
	require.ErrorIs(t, lifetime.Err(), context.Canceled)
	require.False(t, w.state.isStarted())
	require.Equal(t, uint32(lifecycleStopped), w.state.lifecycle.Load())

	// Act: Call Stop again to verify idempotency.
	err := w.stop()

	// Assert: A sequential repeated Stop returns the same successful terminal
	// outcome without running Vault cleanup again.
	require.NoError(t, err)

	// Act: Attempt to restart the terminal Wallet after both Stop calls
	// have completed.
	err = w.start(t.Context())

	// Assert: A stopped Wallet cannot create a second runtime and returns
	// the stable terminal sentinel.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestControllerStopBeforeStart verifies that stop makes an Initialized
// Wallet terminal without attempting to cancel workers that do not exist.
func TestControllerStopBeforeStart(t *testing.T) {
	t.Parallel()

	// Arrange: Create a Wallet whose maintained runtime has never started,
	// so no startup dependency or background-worker expectation is needed.
	w, _ := createTestWalletWithMocks(t)

	// Act: Stop the fresh Wallet and then attempt its first Start.
	stopErr := w.stop()
	startErr := w.start(t.Context())

	// Assert: Stop succeeds directly and permanently prevents the retained
	// Wallet instance from starting later.
	require.NoError(t, stopErr)
	require.ErrorIs(t, startErr, ErrWalletStopped)
}

// TestControllerLock verifies the Lock method. It ensures that the wallet
// can only be locked when it is started and currently unlocked.
func TestControllerLock(t *testing.T) {
	t.Parallel()

	// Arrange: Create and start a test wallet.
	w, deps := createTestWalletWithMocks(t)

	// Setup mocks for startup.
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	require.NoError(t, w.start(t.Context()))

	// Transition the wallet to the 'Unlocked' state for testing.
	w.state.toUnlocked()
	require.True(t, w.state.isUnlocked())

	// Expect a call to the key vault's Lock method.
	deps.vault.On("Lock").Return().Once()

	// Act: Call the Lock method.
	err := w.Lock(t.Context())

	// Assert: Verify success and that the wallet state is locked.
	require.NoError(t, err)
	require.False(t, w.state.isUnlocked())

	// Allow Stop's extra Lock. Registered
	// after the operation's Lock().Once() above so that expectation is
	// matched first and this pass-through absorbs only the teardown Lock.
	expectStopTeardown(deps)

	// Cleanup: Stop the wallet to release resources.
	err = w.stop()
	require.NoError(t, err)
	w.wg.Wait()
}

// TestControllerUnlock verifies the Unlock method. It ensures that the wallet
// can be unlocked by providing the correct passphrase.
func TestControllerUnlock(t *testing.T) {
	t.Parallel()

	// Arrange: Create and start a test wallet.
	w, deps := createTestWalletWithMocks(t)

	// Setup mocks for startup.
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	require.NoError(t, w.start(t.Context()))
	require.False(t, w.state.isUnlocked())

	pass := []byte("password")

	// Expect a call to the key vault's Unlock method. Unlock dispatches no
	// Lock; the only Lock here comes from the cleanup Stop below, so it is
	// permitted rather than expected -- TestControllerStop is the sole
	// Stop-to-Vault dispatch falsifier.
	deps.vault.On(
		"Unlock", mock.Anything, pass,
	).Return(nil).Once()

	// Act: Call the Unlock method.
	err := w.Unlock(t.Context(), UnlockRequest{Passphrase: pass})

	// Assert: Verify success and that the wallet state is unlocked.
	require.NoError(t, err)
	require.True(t, w.state.isUnlocked())

	expectStopTeardown(deps)

	err = w.stop()
	require.NoError(t, err)
	w.wg.Wait()
}

// TestControllerUnlockRepeatedPreservesSchedule verifies that repeated Unlock
// rejects both passphrases without changing an active or disabled schedule on
// either maintained Vault backend.
func TestControllerUnlockRepeatedPreservesSchedule(t *testing.T) {
	t.Parallel()

	// Keep timing and diagnostic labels readable above the nested matrix.
	// Repeating partway through the default schedule exposes a timer reset;
	// the first state check stays one second before the reference expiry.
	const (
		repeatDelay = defaultLockDuration / 4
		checkDelay  = defaultLockDuration - repeatDelay - time.Second
		inputLog    = "backend=%s schedule=%s pass=%s repeat=%v"
	)

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Create real backend fixtures inside the fake-time bubble so
		// the request loops and timers share its clock. The fixtures own
		// shutdown and verify their existing chain mocks.
		birthday := chainParams.GenesisBlock.Header.Timestamp
		wantErr := ErrVaultUnlocked

		for _, manager := range []*Manager{
			testKVDBManager(t),
			testSQLiteManager(t),
		} {
			pass := []byte("private")
			w, err := manager.Create(CreateWalletParams{
				Name:              testWalletName,
				Mode:              ModeImportSeed,
				Seed:              fixedTestSeed(),
				PubPassphrase:     []byte(InsecurePubPassphrase),
				PrivatePassphrase: pass,
				Birthday:          birthday,
			})
			require.NoError(t, err)

			// Disabled timers must outlive every retry deadline.
			// A negative repeat can only disable an active timer.
			schedules := []struct {
				name           string
				timeout        time.Duration
				repeatTimeouts []time.Duration
				finalDelay     time.Duration
				wantLocked     bool
			}{
				{
					name:    "active",
					timeout: defaultLockDuration,
					repeatTimeouts: []time.Duration{
						10 * time.Second,
						2 * defaultLockDuration,
						0,
						-1,
					},
					finalDelay: time.Second,
					wantLocked: true,
				},
				{
					name:    "disabled",
					timeout: -1,
					repeatTimeouts: []time.Duration{
						10 * time.Second,
						0,
					},
					finalDelay: w.cfg.AutoLockDuration,
					wantLocked: false,
				},
			}

			// Run cases serially and reset each through public Lock. This keeps
			// timer changes under the real Controller's ownership.
			for _, s := range schedules {
				for _, repeatPass := range [][]byte{
					pass, []byte("wrong-passphrase"),
				} {
					for _, delay := range s.repeatTimeouts {
						t.Logf(inputLog, manager.config.Backend, s.name,
							repeatPass, delay)

						// Arrange: Lock and unlock with the first timeout.
						// Advance fake time so a reset shifts the deadline.
						err = w.Lock(t.Context())
						require.NoError(t, err)

						req := UnlockRequest{
							Passphrase: pass,
							Timeout:    s.timeout,
						}
						err = w.Unlock(t.Context(), req)
						require.NoError(t, err)
						time.Sleep(repeatDelay)

						// Act: Submit the repeat through public Unlock.
						// Vary the passphrase and timeout from the case data.
						req = UnlockRequest{
							Passphrase: repeatPass,
							Timeout:    delay,
						}
						err = w.Unlock(t.Context(), req)

						// Assert: Every repeat must be rejected.
						// A shortened timer would have fired by this check;
						// the original deadline has not expired yet.
						require.ErrorIs(t, err, wantErr)
						time.Sleep(checkDelay)
						synctest.Wait()

						info, err := w.Info(t.Context())
						require.NoError(t, err)
						require.False(t, info.Locked)

						// Observe the original expiry after the loop drains.
						// For a disabled timer, outlive every retry deadline
						// so a new timer cannot escape the state check.
						time.Sleep(s.finalDelay)
						synctest.Wait()

						info, err = w.Info(t.Context())
						require.NoError(t, err)
						require.Equal(t, s.wantLocked, info.Locked)
					}
				}
			}
		}
	})
}

// TestControllerChangePassphrase verifies the ChangePassphrase method. It
// ensures that the wallet forwards the request to the address manager to
// update the passphrases.
func TestControllerChangePassphrase(t *testing.T) {
	t.Parallel()

	// Arrange: Create and start a test wallet.
	w, deps := createTestWalletWithMocks(t)

	// Setup mocks for startup.
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	require.NoError(t, w.start(t.Context()))

	req := ChangePassphraseRequest{
		ChangePrivate: true,
		PrivateOld:    []byte("old"),
		PrivateNew:    []byte("new"),
	}

	// ChangePassphrase rotates the passphrase through the key vault.
	deps.vault.On(
		"ChangePassphrase", mock.Anything,
		keyvault.ChangePassphraseParams{
			PrivateOld: []byte("old"),
			PrivateNew: []byte("new"),
		},
	).Return(nil).Once()

	// Allow Stop to clear secret material.
	expectStopTeardown(deps)

	// Act: Call ChangePassphrase.
	err := w.ChangePassphrase(t.Context(), req)

	// Assert: Verify that the operation completed without error.
	require.NoError(t, err)

	// Cleanup: Stop the wallet to release resources.
	err = w.stop()
	require.NoError(t, err)
	w.wg.Wait()
}

// TestControllerLock_Errors verifies Lock failures.
func TestControllerLock_Errors(t *testing.T) {
	t.Parallel()

	t.Run("ContextCanceled", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a started wallet with an unbuffered request
		// channel and a cancelled context.
		w, _ := createTestWalletWithMocks(t)
		require.NoError(t, w.state.toStarting())
		require.NoError(t, w.state.toStarted())

		w.requestChan = make(chan any) // Unbuffered to block send.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		// Act: Attempt to lock.
		err := w.Lock(ctx)

		// Assert: Verify cancellation error.
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("WalletStopped", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a stopped wallet.
		w, _ := createTestWalletWithMocks(t)
		ctx, cancel := context.WithCancel(t.Context())
		w.lifetimeCtx = ctx
		w.cancel = cancel
		w.cancel() // Stop wallet.

		// Act: Attempt to lock.
		err := w.Lock(t.Context())

		// Assert: Verify forbidden error.
		require.ErrorIs(t, err, ErrStateForbidden)
	})
}

// TestControllerChangePassphrase_Errors verifies ChangePassphrase failures.
func TestControllerChangePassphrase_Errors(t *testing.T) {
	t.Parallel()

	t.Run("ContextCanceled", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a started wallet and a cancelled context.
		w, _ := createTestWalletWithMocks(t)
		require.NoError(t, w.state.toStarting())
		require.NoError(t, w.state.toStarted())

		w.requestChan = make(chan any)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		// Act: Attempt to change passphrase.
		err := w.ChangePassphrase(ctx, ChangePassphraseRequest{})

		// Assert: Verify cancellation error.
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("WalletStopped", func(t *testing.T) {
		t.Parallel()

		// Arrange: Setup a stopped wallet.
		w, _ := createTestWalletWithMocks(t)
		ctx, cancel := context.WithCancel(t.Context())
		w.lifetimeCtx = ctx
		w.cancel = cancel
		w.cancel()

		// Act: Attempt to change passphrase.
		err := w.ChangePassphrase(
			t.Context(), ChangePassphraseRequest{},
		)

		// Assert: Verify forbidden error.
		require.ErrorIs(t, err, ErrStateForbidden)
	})
}

// TestControllerStart_WithAccounts verifies start with existing accounts.
func TestControllerStart_WithAccounts(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet with existing accounts in the address store.
	w, deps := createTestWalletWithMocks(t)
	accountNumber0 := uint32(0)
	accountNumber1 := uint32(1)

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{Height: 100}}, nil,
	).Once()

	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo{
			{AccountNumber: &accountNumber0},
			{AccountNumber: &accountNumber1},
		}, nil).Once()

	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	// Allow Stop to clear secret material.
	expectStopTeardown(deps)

	// Act: Start the wallet.
	err := w.start(t.Context())

	// Assert: Verify success.
	require.NoError(t, err)
	require.True(t, w.state.isStarted())

	// Cleanup.
	require.NoError(t, w.stop())
	w.wg.Wait()
}

// TestMainLoop_AutoLock verifies that the main loop handles auto-lock
// timeouts.
func TestMainLoop_AutoLock(t *testing.T) {
	t.Parallel()

	// Arrange: Setup an unlocked wallet with a short lock timer.
	w, deps := createTestWalletWithMocks(t)
	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	w.state.toUnlocked()

	ctx, cancel := context.WithCancel(t.Context())
	w.lifetimeCtx = ctx
	w.cancel = cancel
	w.lockTimer = time.NewTimer(time.Millisecond * 10)

	lockCalled := make(chan struct{})
	deps.vault.On("Lock").Run(func(args mock.Arguments) {
		close(lockCalled)
	}).Return().Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	// Act: Start main loop.
	w.wg.Add(1)

	go w.mainLoop()

	// Assert: Verify that the auto-lock was triggered.
	select {
	case <-lockCalled:
	case <-time.After(time.Second):
		t.Fatal("Auto-lock not triggered")
	}

	// Clean up.
	cancel()
	w.wg.Wait()
}

// TestMainLoop_UnknownRequest verifies main loop handles unknown requests
// gracefully.
func TestMainLoop_UnknownRequest(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and start the main loop.
	w, deps := createTestWalletWithMocks(t)
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	ctx, cancel := context.WithCancel(t.Context())
	w.lifetimeCtx = ctx
	w.cancel = cancel

	w.wg.Add(1)

	go w.mainLoop()

	// Act: Send an unknown request type.
	w.requestChan <- "unknown"

	// Assert: Ensure it doesn't crash and can be stopped cleanly.
	cancel()
	w.wg.Wait()
}

// TestControllerLock_Interrupted_SendShutdown verifies Lock when request
// send is interrupted by wallet shutdown.
func TestControllerLock_Interrupted_SendShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Trigger shutdown during Lock.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	w.requestChan = make(chan any)
	w.cancel() // Stop wallet.

	// Act: Attempt to lock.
	err := w.Lock(t.Context())

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestControllerLock_Interrupted_WaitCancelled verifies Lock when response
// wait is interrupted by context cancellation.
func TestControllerLock_Interrupted_WaitCancelled(t *testing.T) {
	t.Parallel()

	// Arrange: Block during response wait and cancel context.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	ctx, cancel := context.WithCancel(t.Context())

	errChan := make(chan error, 1)
	go func() {
		errChan <- w.Lock(ctx)
	}()

	// Wait for request.
	select {
	case <-w.requestChan:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for request")
	}

	// Act: Cancel context.
	cancel()

	// Assert: Verify error.
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerLockWaitsForAcceptedResultDuringShutdown verifies that
// shutdown does not hide the result of an accepted lock request.
func TestControllerLockWaitsForAcceptedResultDuringShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Start a wallet and call Lock asynchronously so the test can
	// capture the request after the wallet has accepted ownership.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	errChan := make(chan error, 1)
	go func() {
		errChan <- w.Lock(t.Context())
	}()

	var accepted lockReq
	select {
	case rawReq := <-w.requestChan:
		var ok bool

		accepted, ok = rawReq.(lockReq)
		require.True(t, ok, "expected a lock request")

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for request")
	}

	// Act: Begin shutdown after admission, then deliver the handler result.
	// This ordering reproduces the race where shutdown previously preempted
	// the response even though the accepted operation could still complete.
	w.cancel()

	accepted.resp <- errDBMock

	// Assert: The caller receives the accepted request's exact result instead
	// of a lifecycle error produced solely because shutdown began.
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, errDBMock)

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerLock_Interrupted_WaitTimeout verifies Lock when response
// wait times out.
func TestControllerLock_Interrupted_WaitTimeout(t *testing.T) {
	t.Parallel()

	// Arrange: Block during response wait and allow timeout to occur.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	ctx, cancel := context.WithTimeout(
		t.Context(), 10*time.Millisecond,
	)
	defer cancel()

	errChan := make(chan error, 1)
	go func() {
		errChan <- w.Lock(ctx)
	}()

	select {
	case <-w.requestChan:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// Assert: Verify timeout error.
	select {
	case err := <-errChan:
		require.ErrorContains(t, err,
			"context deadline exceeded")
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for response")
	}
}

// TestControllerChangePassphrase_Interrupted_SendShutdown verifies
// ChangePassphrase when request send is interrupted by wallet shutdown.
func TestControllerChangePassphrase_Interrupted_SendShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Trigger shutdown during send.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	w.requestChan = make(chan any)
	w.cancel() // Stop wallet.

	// Act: Attempt change.
	err := w.ChangePassphrase(t.Context(),
		ChangePassphraseRequest{})

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestHandleChangePassphraseReq_Errors verifies that state rejection erases
// owned passphrases without invoking the Vault or altering caller buffers.
func TestHandleChangePassphraseReq_Errors(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the wallet stopped so an owned request is rejected before
	// the Vault can read it; retain caller slices to distinguish their owner.
	w, _ := createTestWalletWithMocks(t)

	caller := ChangePassphraseRequest{
		ChangePublic:  true,
		PublicOld:     []byte("old"),
		PublicNew:     []byte("new"),
		ChangePrivate: true,
		PrivateOld:    []byte("old"),
		PrivateNew:    []byte("new"),
	}
	req := newChangePassphraseReq(caller)

	// Act: Run the handler's state check and deferred cleanup synchronously.
	w.handleChangePassphraseReq(req)

	// Assert: State rejection releases operation secrets but leaves caller
	// credentials available, with no Vault expectation or extra mock assertion.
	err := <-req.resp
	require.ErrorIs(t, err, ErrStateForbidden)
	require.Equal(t, []byte{0, 0, 0}, req.req.PublicOld)
	require.Equal(t, []byte{0, 0, 0}, req.req.PublicNew)
	require.Equal(t, []byte{0, 0, 0}, req.req.PrivateOld)
	require.Equal(t, []byte{0, 0, 0}, req.req.PrivateNew)
	require.Equal(t, []byte("old"), caller.PublicOld)
	require.Equal(t, []byte("new"), caller.PublicNew)
	require.Equal(t, []byte("old"), caller.PrivateOld)
	require.Equal(t, []byte("new"), caller.PrivateNew)
}

// TestControllerInfoWaitsForAcceptedResult verifies that caller cancellation
// cannot discard an accepted result or let Stop pass unfinished Store work.
func TestControllerInfoWaitsForAcceptedResult(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
	}{
		{
			name: "Success",
		},
		{
			name: "Dependency error",
			err:  errDBMock,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Hold an accepted Store read that ignores cancellation.
			// Its release determines when both Info and shutdown can finish.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			enteredChan := make(chan struct{})
			releaseChan := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(releaseChan) })
			t.Cleanup(unblock)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			deps.store.On("GetWallet", ctx, "").Run(
				func(mock.Arguments) {
					close(enteredChan)
					<-releaseChan
				},
			).Return(&db.WalletInfo{}, tc.err).Once()
			deps.vault.On("Lock").Return().Once()

			if tc.err == nil {
				deps.chain.On("BackEnd").Return("mock").Once()
			}

			resultChan := make(chan infoResp, 1)
			go func() {
				info, err := w.Info(ctx)
				resultChan <- infoResp{info: info, err: err}
			}()

			<-enteredChan

			// Act: Cancel after admission and begin shutdown while Store is
			// held. Neither path may abandon the accepted operation.
			cancel()

			stoppedChan := make(chan error, 1)
			go func() { stoppedChan <- w.stop() }()

			<-w.lifetimeCtx.Done()

			// Assert: Both calls stay joined until release, then Info returns
			// the ordinary result and Stop completes its vault teardown.
			select {
			case result := <-resultChan:
				t.Fatalf("Info returned before Store completion: %v",
					result.err)
			case err := <-stoppedChan:
				t.Fatalf("Stop returned before Store completion: %v", err)
			case <-time.After(20 * time.Millisecond):
			}

			unblock()

			result := <-resultChan
			require.ErrorIs(t, result.err, tc.err)

			if tc.err == nil {
				require.Equal(t, "mock", result.info.Backend)
			} else {
				require.Nil(t, result.info)
			}

			require.NoError(t, <-stoppedChan)
		})
	}
}

// TestControllerRescanFullMailboxStops prevents an accepted scan from
// stranding Stop when the syncer stops consuming its already-full mailbox.
func TestControllerRescanFullMailboxStops(t *testing.T) {
	t.Parallel()

	// Arrange: Use the real mailboxChan transfer with a queued scan and no
	// consumer, matching the syncer's shutdown state. Chain entry proves the
	// new request is accepted before shutdown begins.
	w, deps := createTestWalletWithMocks(t)

	mailboxChan := make(chan *scanReq, 1)
	mailboxChan <- &scanReq{}

	w.sync = &syncer{scanReqChan: mailboxChan}
	startLoadedWalletForTest(t, w)
	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.vault.On("Lock").Return().Once()

	enteredChan := make(chan struct{})
	deps.chain.On("GetBestBlock").Run(func(mock.Arguments) {
		close(enteredChan)
	}).Return(&chainhash.Hash{}, int32(100), nil).Once()

	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Resync(t.Context(), 10) }()

	<-enteredChan

	// Act: Stop while the accepted transfer cannot enqueue another scan.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	// Assert: Wallet cancellation releases the mailbox send and its handler;
	// the original queued scan stays intact and the new caller gets the
	// transfer's cancellation error rather than a substituted shutdown error.
	select {
	case err := <-stoppedChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("full scan mailboxChan stranded Stop")
	}

	require.ErrorIs(t, <-resultChan, context.Canceled)
	require.Len(t, mailboxChan, 1)
}

// TestControllerInfo verifies Info returns stored birthday and tip metadata
// with the wallet's local configuration and lock state without a tip query.
func TestControllerInfo(t *testing.T) {
	t.Parallel()

	// Arrange: Create and start a test wallet with mocked subsystems.
	w, deps := createTestWalletWithMocks(t)
	w.cfg.Name = "test-wallet"

	birthday := time.Unix(1_700_000_000, 0).UTC()
	syncedTo := &db.Block{
		Hash:   chainhash.Hash{100},
		Height: 100,
	}
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{
			BirthdayBlock: &db.Block{Height: 100},
		}, nil).Once()
	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	// Supply the backend name only. This metadata read must succeed
	// without an expectation for a live chain-tip query.
	deps.chain.On("BackEnd").Return("mock").Once()

	// Allow Stop to clear secret material.
	expectStopTeardown(deps)

	require.NoError(t, w.start(t.Context()))

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{
			Name:     "test-wallet",
			Birthday: birthday,
			SyncedTo: syncedTo,
		}, nil,
	).Once()

	// Act: Read local metadata from the started Wallet.
	info, err := w.Info(t.Context())

	// Assert: The snapshot includes the stored birthday and committed tip
	// along with the configured name, backend, and local lock state.
	require.NoError(t, err)
	require.Equal(t, "test-wallet", info.Name)
	require.Equal(t, "mock", info.Backend)
	require.Equal(t, int32(100), info.BirthdayBlock.Height)
	require.Equal(t, birthday, info.Birthday)
	require.Equal(t, int32(syncedTo.Height), info.SyncedTo.Height)
	require.Equal(t, syncedTo.Hash, info.SyncedTo.Hash)
	require.True(t, info.Locked)

	// Cleanup: Stop the wallet to release resources.
	err = w.stop()
	require.NoError(t, err)
	w.wg.Wait()
}

// TestControllerInfoCopiesChainParams verifies the information API never
// exposes the Wallet's retained network policy through a mutable pointer.
func TestControllerInfoCopiesChainParams(t *testing.T) {
	t.Parallel()

	const mutatedName = "mutated"

	// Arrange: Build a started Wallet around strict Store and Chain mocks.
	// Two calls are expected so a mutation of the first result can be checked
	// against a separately produced second snapshot.
	store := &walletmock.Store{}
	chain := &bwmock.Chain{}

	store.On("GetWallet", mock.Anything, "isolated").Return(
		&db.WalletInfo{}, nil,
	).Twice()
	chain.On("BackEnd").Return("mock").Twice()

	params := chaincfg.MainNetParams
	// This fixture assembles its own runtime; the shared start helper
	// only starts the request loop and joins it before storage cleanup.
	ctx, cancel := context.WithCancel(t.Context())

	w := &Wallet{
		lifetimeCtx: ctx,
		cancel:      cancel,
		requestChan: make(chan any),
		lockTimer:   time.NewTimer(time.Hour),
		store:       store,
		cfg: Config{
			Name:        "isolated",
			Chain:       chain,
			ChainParams: &params,
		},
		state: newWalletState(nil),
	}
	// Disable auto-lock timing so this fixture exercises only its API call.
	w.lockTimer.Stop()
	startLoadedWalletForTest(t, w)

	// Act: Mutate nested values in the first Info result, then request a new
	// snapshot from the same retained Wallet configuration.
	first, err := w.Info(t.Context())
	require.NoError(t, err)

	first.ChainParams.Name = mutatedName
	first.ChainParams.PowLimit.SetInt64(1)

	second, err := w.Info(t.Context())

	// Assert: Verify the second result still matches the Wallet's policy and
	// every mocked interaction occurred with its exact planned cardinality.
	require.NoError(t, err)
	require.Equal(t, params.Name, second.ChainParams.Name)
	require.Equal(t, params.PowLimit, second.ChainParams.PowLimit)
	store.AssertExpectations(t)
	chain.AssertExpectations(t)
}

// TestControllerInfoSyncTipErrors checks that local Info preserves Store
// errors and SyncInfo reports the legacy unknown height for an absent tip.
func TestControllerInfoSyncTipErrors(t *testing.T) {
	t.Parallel()

	t.Run("Store error", func(t *testing.T) {
		t.Parallel()

		// Arrange: Start the request loop with a Store that cannot read
		// the wallet record needed for local metadata.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.store.On("GetWallet", mock.Anything, "").Return(
			nil, errDBMock,
		).Once()

		// Act: Request local information without a usable Store record.
		_, err := w.Info(t.Context())

		// Assert: The public result retains the cause of the failed read.
		require.ErrorIs(t, err, errDBMock)
	})

	t.Run("No synced tip", func(t *testing.T) {
		t.Parallel()

		// Arrange: Set a live source tip but leave the wallet's
		// committed tip absent.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.store.On("GetWallet", mock.Anything, "").Return(
			&db.WalletInfo{}, nil,
		).Once()
		deps.syncer.On("syncState").Return(syncStateSynced).Once()
		deps.chain.On("GetBestBlock").Return(
			&chainhash.Hash{}, int32(0), nil,
		).Once()

		// Act: Compare the missing wallet tip with the live chain tip.
		info, err := w.SyncInfo(t.Context())

		// Assert: The successful check reports an unknown wallet height
		// and does not treat the wallet as caught up.
		require.NoError(t, err)
		require.Equal(t, int32(-1), info.SyncedTo.Height)
		require.False(t, info.Synced)
	})
}

// TestControllerSyncInfoExactStatus verifies that SyncInfo reports synchronized
// only when live delivery is ready and the committed Wallet tip exactly matches
// the observed chain tip.
func TestControllerSyncInfoExactStatus(t *testing.T) {
	t.Parallel()

	syncedHash := chainhash.Hash{100}
	otherHash := chainhash.Hash{101}

	testCases := []struct {
		name        string
		syncState   syncState
		walletTip   *db.Block
		chainHash   chainhash.Hash
		chainHeight int32
		expectSync  bool
	}{
		{
			name:        "exact ready tip",
			syncState:   syncStateSynced,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   syncedHash,
			chainHeight: 100,
			expectSync:  true,
		},
		{
			name:        "backend not ready",
			syncState:   syncStateBackendSyncing,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   syncedHash,
			chainHeight: 100,
			expectSync:  false,
		},
		{
			name:        "targeted rescan at exact live tip",
			syncState:   syncStateRescanning,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   syncedHash,
			chainHeight: 100,
			expectSync:  true,
		},
		{
			name:        "targeted rescan with height mismatch",
			syncState:   syncStateRescanning,
			walletTip:   &db.Block{Hash: syncedHash, Height: 99},
			chainHash:   syncedHash,
			chainHeight: 100,
		},
		{
			name:        "targeted rescan with hash mismatch",
			syncState:   syncStateRescanning,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   otherHash,
			chainHeight: 100,
		},
		{
			name:        "live delivery not ready",
			syncState:   syncStateSyncing,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   syncedHash,
			chainHeight: 100,
			expectSync:  false,
		},
		{
			name:        "height mismatch",
			syncState:   syncStateSynced,
			walletTip:   &db.Block{Hash: syncedHash, Height: 99},
			chainHash:   syncedHash,
			chainHeight: 100,
			expectSync:  false,
		},
		{
			name:        "same height hash mismatch",
			syncState:   syncStateSynced,
			walletTip:   &db.Block{Hash: syncedHash, Height: 100},
			chainHash:   otherHash,
			chainHeight: 100,
			expectSync:  false,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start a Wallet with independently controlled
			// committed, observed, and live-delivery state.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)

			deps.store.On("GetWallet", mock.Anything, "").Return(
				&db.WalletInfo{SyncedTo: testCase.walletTip}, nil,
			).Once()
			deps.syncer.On("syncState").Return(
				testCase.syncState,
			).Once()
			deps.chain.On("GetBestBlock").Return(
				&testCase.chainHash, testCase.chainHeight, nil,
			).Once()

			// Act: Compare the committed Wallet tip with the source tip.
			info, err := w.SyncInfo(t.Context())

			// Assert: Readiness alone is insufficient; both tip fields
			// must identify the same block.
			require.NoError(t, err)
			require.Equal(t, testCase.expectSync, info.Synced)
		})
	}
}

// TestControllerSyncInfoWorkerBackoff verifies that a real sync worker error
// clears readiness during retry backoff even when both tips still match.
func TestControllerSyncInfoWorkerBackoff(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Use the real worker with the existing Wallet fixture.
		w, deps := createTestWalletWithMocks(t)
		w.sync = newSyncer(
			w.cfg, w.addrStore, w.txStore, w, w.store, w.id,
		)
		w.state = newWalletState(w.sync)

		tip := &db.Block{
			Hash:      chainhash.Hash{100},
			Height:    100,
			Timestamp: time.Unix(1710003700, 0),
		}
		deps.store.On("GetWallet", mock.Anything, "").Return(
			&db.WalletInfo{SyncedTo: tip}, nil,
		).Times(5)
		expectMatchingRollbackBatch(deps.store, deps.chain)
		deps.chain.On("IsCurrent").Return(true).Once()
		ev := newMockEventSub(deps.chain)
		deps.chain.On("SubscribeChainEvents", mock.Anything).
			Return(ev.sub).Once()
		deps.chain.On("NotifyBlocks").Return(nil).Once()
		deps.chain.On("GetBestBlock").Return(
			&tip.Hash, int32(tip.Height), nil,
		).Times(4)

		// Complete startup registration with no stored watches so the
		// worker reaches the maintenance failure exercised below.
		deps.store.On("LoadWatchSet", mock.Anything, w.id).
			Return(db.WatchSet{}, nil).Once()
		deps.chain.On(
			"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
		).Return(nil).Once()

		// Hold maintenance after advanceChainSync marks the worker
		// ready, then release a real Store error without changing tips.
		failWorker := make(chan struct{})
		deps.store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
			WalletID:    w.id,
			UnminedOnly: true,
		}).Run(func(mock.Arguments) {
			select {
			case <-failWorker:
			case <-w.lifetimeCtx.Done():
			}
		}).Return(nil, errDBMock).Once()

		startLoadedWalletForTest(t, w)
		w.wg.Go(w.runSyncLoop)

		synctest.Wait()

		// Verify the worker reached the blocked maintenance call before
		// querying SyncInfo and releasing the error. Cleanup's Once check
		// only verifies the final count, not this checkpoint.
		deps.store.AssertNumberOfCalls(t, "ListTxns", 1)
		before, err := w.SyncInfo(t.Context())
		require.NoError(t, err)
		require.True(t, before.Synced)

		// Act: Drain error handling into the real retry timer. Wait
		// returns only once the worker is durably blocked; fake time
		// stays frozen, so backoff cannot race the SyncInfo call.
		close(failWorker)
		synctest.Wait()

		after, err := w.SyncInfo(t.Context())

		// Assert: The stopped worker is not ready, but its committed
		// tip remains intact. No retry has run or elapsed.
		require.NoError(t, err)
		require.Equal(t, before.SyncedTo, after.SyncedTo)
		require.False(t, after.Synced)
	})
}

// TestControllerTargetedScanFailureKeepsWorker verifies that a failed mailbox
// scan leaves the same worker consuming and persisting live notifications.
func TestControllerTargetedScanFailureKeepsWorker(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start the real worker at a matching tip and fail
		// the batch commit only for the queued historical scan.
		w, deps := createTestWalletWithMocks(t)
		s := newSyncer(
			w.cfg, w.addrStore, w.txStore, w, w.store, w.id,
		)
		w.sync = s
		w.state = newWalletState(s)

		ev := newMockEventSub(deps.chain)

		tip := &db.Block{Hash: chainhash.Hash{100}, Height: 100}
		deps.store.On("GetWallet", mock.Anything, "").Return(
			&db.WalletInfo{SyncedTo: tip}, nil,
		).Times(6)
		expectMatchingRollbackBatch(deps.store, deps.chain)
		deps.chain.On("IsCurrent").Return(true).Once()
		deps.chain.On("SubscribeChainEvents", mock.Anything).
			Return(ev.sub).Once()
		deps.chain.On("NotifyBlocks").Return(nil).Once()
		deps.chain.On("GetBestBlock").Return(
			&tip.Hash, int32(tip.Height), nil,
		).Twice()
		deps.store.On("ListTxns", mock.Anything, db.ListTxnsQuery{
			WalletID: w.id, UnminedOnly: true,
		}).Return(nil, nil).Once()

		// Complete startup from one empty snapshot, then keep historical
		// scan reads empty so the rescan of one account with no
		// addresses reaches its failing commit.
		deps.store.On("LoadWatchSet", mock.Anything, w.id).
			Return(db.WatchSet{}, nil).Once()

		account := newRescanTestAccount(waddrmgr.KeyScopeBIP0084, 0, 1)
		deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
			WalletID:      w.id,
			SkipBalance:   true,
			ChainSyncOnly: true,
		}).Return([]db.AccountInfo{account}, nil).Twice()
		deps.store.On("IterAddresses", mock.Anything, mock.MatchedBy(
			func(query db.ListAddressesQuery) bool {
				return query.AccountName != nil &&
					*query.AccountName == account.AccountName
			},
		)).Return(addressIter()).Once()
		deps.store.On("ListOutputsToWatch", mock.Anything, w.id).
			Return([]db.UtxoInfo(nil), nil).Once()
		deps.chain.On(
			"WatchAddrsFromTip", mock.Anything, []address.Address(nil),
		).Return(nil).Once()

		expectImportedScanAddresses(deps.store, w.id)

		// Fail after scanning one historical block but before a commit,
		// where missing live watches must not trigger worker backoff.
		deps.chain.On("GetBlockHashes", int64(100), int64(100)).
			Return([]chainhash.Hash{tip.Hash}, nil).Once()
		deps.chain.On("GetBlockHeaders", []chainhash.Hash{tip.Hash}).
			Return([]*wire.BlockHeader{{}}, nil).Once()
		deps.chain.On("GetBlockHash", int64(100)).
			Return(&tip.Hash, nil).Once()
		deps.store.On("ApplyScanBatch", mock.Anything, db.ScanBatchParams{
			WalletID: w.id,
			Horizons: []db.ScanHorizon{},
		}).Return(errDBMock).Once()

		block := &wtxmgr.BlockMeta{
			Block: wtxmgr.Block{Hash: chainhash.Hash{101}, Height: 101},
			Time:  time.Unix(1710004300, 0).UTC(),
		}
		deps.store.On("ApplyTxBatch", mock.Anything, db.TxBatchParams{
			WalletID:     w.id,
			Transactions: []db.CreateTxParams{},
			SyncedTo: &db.Block{
				Hash:      block.Hash,
				Height:    uint32(block.Height),
				Timestamp: block.Time,
			},
		}).Return(nil).Once()

		startLoadedWalletForTest(t, w)
		w.wg.Go(w.runSyncLoop)
		synctest.Wait()

		// Act: Finish the failed scan before delivering the next block.
		require.NoError(t, s.requestScan(t.Context(), &scanReq{
			typ:        scanTypeTargeted,
			startBlock: waddrmgr.BlockStamp{Height: 100},
			targets:    []scanTarget{rescanTestTarget(account)},
		}))

		synctest.Wait()

		ev.blockEvents <- chain.Event{
			Type:      chain.EventBlockConnected,
			Block:     block,
			PrevBlock: tip.Hash,
		}

		// Assert: Let the worker settle before cleanup verifies persistence
		// and the single initialization through the mock expectations.
		synctest.Wait()
	})
}

// TestControllerSyncInfoChainTipError verifies SyncInfo propagates the
// source error when a live tip is unavailable.
func TestControllerSyncInfoChainTipError(t *testing.T) {
	t.Parallel()

	// Arrange: Start a Wallet with a committed tip while the chain source
	// fails to provide its observed tip.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	deps.store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: &db.Block{
			Hash: chainhash.Hash{100}, Height: 100,
		}}, nil,
	).Once()
	deps.chain.On("GetBestBlock").Return(
		(*chainhash.Hash)(nil), int32(0), errBestBlock,
	).Once()

	// Act: Request live sync status while the chain tip is unavailable.
	_, err := w.SyncInfo(t.Context())

	// Assert: The source error remains identifiable through the public call.
	require.ErrorIs(t, err, errBestBlock)
}

// TestControllerSmallGapAllowsRescan verifies that scan admission remains
// available while SyncInfo reports the wallet one block behind the source.
func TestControllerSmallGapAllowsRescan(t *testing.T) {
	t.Parallel()

	// Arrange: Keep the live delivery state ready while the persisted Wallet
	// tip trails the observed source by one block.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	walletHash := chainhash.Hash{99}
	bestHash := chainhash.Hash{100}
	deps.store.On("GetWallet", mock.Anything, "").Return(
		&db.WalletInfo{SyncedTo: &db.Block{
			Hash: walletHash, Height: 99,
		}}, nil,
	).Once()
	deps.syncer.On("syncState").Return(syncStateSynced).Twice()
	deps.chain.On("GetBestBlock").Return(
		&bestHash, int32(100), nil,
	).Twice()

	targets := []AccountSelector{
		NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 0),
	}
	account := newRescanTestAccount(waddrmgr.KeyScopeBIP0084, 0, 1)
	expectRescanAccounts(deps.store, w.id, account)
	deps.syncer.On("requestScan", mock.Anything, &scanReq{
		typ:        scanTypeTargeted,
		startBlock: waddrmgr.BlockStamp{Height: 50},
		targets:    []scanTarget{rescanTestTarget(account)},
	}).Return(nil).Once()

	// Establish that exact public status is false before exercising the
	// operation's real admission and request-dispatch path.
	info, err := w.SyncInfo(t.Context())
	require.NoError(t, err)
	require.False(t, info.Synced)

	// Act: Submit a scan while the live delivery state is still ready.
	err = w.Rescan(t.Context(), 50, targets)

	// Assert: The public call succeeds and reaches the syncer mailbox
	// boundary despite the one-block gap reported by SyncInfo.
	require.NoError(t, err)
}

// TestControllerResync verifies the Resync method.
func TestControllerResync(t *testing.T) {
	t.Parallel()

	t.Run("StartHeightTooHigh", func(t *testing.T) {
		t.Parallel()

		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.syncer.On("syncState").Return(syncStateSynced)
		deps.chain.On("GetBestBlock").Return(
			&chainhash.Hash{}, int32(100), nil,
		).Once()

		err := w.Resync(t.Context(), 101)
		require.ErrorIs(t, err, ErrStartHeightTooHigh)
	})

	t.Run("Success", func(t *testing.T) {
		t.Parallel()

		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.syncer.On("syncState").Return(syncStateSynced)
		deps.chain.On("GetBestBlock").Return(
			&chainhash.Hash{}, int32(100), nil,
		).Once()
		deps.syncer.On("requestScan", mock.Anything, mock.MatchedBy(
			func(req *scanReq) bool {
				return req.typ == scanTypeRewind &&
					req.startBlock.Height == 50 &&
					req.done != nil
			},
		)).Run(func(args mock.Arguments) {
			req, ok := args.Get(1).(*scanReq)
			require.True(t, ok)

			req.finish(nil)
		}).Return(nil).Once()

		err := w.Resync(t.Context(), 50)
		require.NoError(t, err)
	})

	t.Run("LiveSyncing", func(t *testing.T) {
		t.Parallel()

		// Arrange: Start a wallet whose mocked syncer reports
		// syncStateLiveSyncing. Omit Chain.GetBestBlock expectations so
		// bypassing the strict scan gate fails the strict mock.
		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)
		deps.syncer.On("syncState").Return(syncStateLiveSyncing).Once()

		// Act: Request a wallet rewind resync during live syncing.
		err := w.Resync(t.Context(), 50)

		// Assert: Confirm Resync rejects syncStateLiveSyncing with
		// ErrStateForbidden before querying the chain tip.
		require.ErrorIs(t, err, ErrStateForbidden)
	})
}

// setupPendingResync starts a mocked wallet whose syncer captures a single
// rewind request without resolving its done channel, letting tests drive error
// delivery, caller cancellation, or shutdown deterministically.
func setupPendingResync(t *testing.T) (*Wallet, *mockWalletDeps,
	<-chan *scanReq) {

	t.Helper()

	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	submitted := make(chan *scanReq, 1)

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.chain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(100), nil,
	).Once()
	deps.syncer.On(
		"requestScan",
		mock.Anything,
		mock.MatchedBy(func(req *scanReq) bool {
			return req.typ == scanTypeRewind && req.done != nil
		}),
	).Run(func(args mock.Arguments) {
		req, ok := args.Get(1).(*scanReq)
		require.True(t, ok)

		submitted <- req
	}).Return(nil).Once()

	return w, deps, submitted
}

// TestControllerResyncRewindError verifies that Wallet.Resync waits for the
// syncer's done channel and propagates any rewind commit error.
func TestControllerResyncRewindError(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a started wallet whose mocked syncer holds the
	// rewind request open until the test delivers an error on done.
	w, _, submitted := setupPendingResync(t)
	rewindErr := errors.New("rewind commit failed")

	// Act: Start Resync, verify it remains blocked until done resolves,
	// then resolve done with the rewind error.
	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Resync(t.Context(), 50) }()

	req := <-submitted

	select {
	case err := <-resultChan:
		require.Failf(t, "Resync returned before rewind commit", "%v", err)
	default:
	}

	req.finish(rewindErr)

	// Assert: Resync returns the rewind commit error delivered on done.
	require.ErrorIs(t, <-resultChan, rewindErr)
}

// TestControllerResyncCallerCancel verifies that canceling the caller context
// unblocks Wallet.Resync while waiting in waitForRewindCommit without blocking
// a later syncer completion write.
func TestControllerResyncCallerCancel(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start a mocked wallet that holds the rewind request
		// open until the test cancels after handoff completes.
		w, _, submitted := setupPendingResync(t)
		ctx, cancel := context.WithCancel(t.Context())

		resultChan := make(chan error, 1)
		go func() { resultChan <- w.Resync(ctx, 50) }()

		// Wait until handleRescanReq has returned and Resync is
		// durably blocked in waitForRewindCommit, not waitForReq.
		req := <-submitted

		synctest.Wait()

		// Act: Cancel the caller during the commit wait, then resolve
		// done afterward to verify the buffered channel never blocks.
		cancel()

		err := <-resultChan

		req.finish(nil)

		// Assert: Caller observes context.Canceled immediately.
		require.ErrorIs(t, err, context.Canceled)
	})
}

// TestControllerResyncHandoffCallerCancel verifies that canceling the caller
// context cancels the scanCtx passed to syncer.requestScan during a blocked
// rewind mailbox handoff.
func TestControllerResyncHandoffCallerCancel(t *testing.T) {
	t.Parallel()

	// Arrange: Block requestScan on its context argument so cancellation
	// must propagate from the caller's ctx into the mailbox handoff.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	entered := make(chan struct{})
	handoffCanceled := make(chan struct{})

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.chain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(100), nil,
	).Once()
	deps.syncer.On(
		"requestScan", mock.Anything, mock.Anything,
	).Run(func(args mock.Arguments) {
		scanCtx, ok := args.Get(0).(context.Context)
		require.True(t, ok)

		close(entered)
		<-scanCtx.Done()
		close(handoffCanceled)
	}).Return(context.Canceled).Once()

	ctx, cancel := context.WithCancel(t.Context())

	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Resync(ctx, 50) }()

	// Act: Cancel the caller once handleRescanReq has entered requestScan.
	<-entered

	cancel()

	// Assert: Both the mailbox handoff context and Resync observe
	// context.Canceled promptly.
	select {
	case <-handoffCanceled:
	case <-time.After(time.Second):
		require.Fail(t, "rewind handoff ignored caller cancellation")
	}

	require.ErrorIs(t, <-resultChan, context.Canceled)
}

// TestControllerResyncStopUnblocks verifies that Wallet.stop completes cleanly
// and unblocks a caller waiting outside mainLoop on a rewind commit.
func TestControllerResyncStopUnblocks(t *testing.T) {
	t.Parallel()

	// Arrange: Start a mocked wallet whose syncer accepts the rewind
	// request but never resolves done before shutdown.
	w, deps, submitted := setupPendingResync(t)
	deps.vault.On("Lock").Return().Once()

	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Resync(t.Context(), 50) }()

	<-submitted

	// Act: Stop the wallet while Resync is waiting on resp.done.
	stoppedChan := make(chan error, 1)
	go func() { stoppedChan <- w.stop() }()

	// Assert: Stop finishes promptly and Resync unblocks with
	// ErrWalletStopped.
	select {
	case err := <-stoppedChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.Fail(t, "Resync commit wait stranded Stop")
	}

	require.ErrorIs(t, <-resultChan, ErrWalletStopped)
}

// TestControllerWaitForRewindCommitPrefersDoneOnShutdown verifies that when
// both done and lifetimeCtx are ready, waitForRewindCommit deterministically
// returns the outcome on done rather than ErrWalletStopped.
func TestControllerWaitForRewindCommitPrefersDoneOnShutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet with an already-canceled lifetime context
	// and a sentinel rewind error ready on done.
	w, _ := createTestWalletWithMocks(t)
	w.cancel()

	rewindErr := errors.New("rewind commit failed")

	// Repeat enough iterations that random select choice hits
	// lifetimeCtx.Done() and exercises the non-blocking done check.
	for range 64 {
		done := make(chan error, 1)
		done <- rewindErr

		// Wait for rewind commit with both done and lifetimeCtx ready.
		err := w.waitForRewindCommit(t.Context(), done)

		// Verify the already-signaled rewind error is never masked by
		// ErrWalletStopped.
		require.ErrorIs(t, err, rewindErr)
	}
}

// TestControllerRescanPostAdmissionCancelPreservesTransfer verifies ADR 0015
// admission semantics: canceling the caller context after mainLoop admits a
// targeted Rescan does not cancel its syncer mailbox transfer or hide success.
func TestControllerRescanPostAdmissionCancelPreservesTransfer(t *testing.T) {
	t.Parallel()

	// Arrange: Gate handleRescanReq inside GetBestBlock so the test can
	// cancel the caller context after mainLoop admission and before
	// requestScan runs.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	entered := make(chan struct{})
	release := make(chan struct{})

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.chain.On("GetBestBlock").Run(func(mock.Arguments) {
		close(entered)
		<-release
	}).Return(&chainhash.Hash{}, int32(100), nil).Once()
	deps.syncer.On(
		"requestScan",
		mock.MatchedBy(func(scanCtx context.Context) bool {
			return scanCtx.Err() == nil
		}),
		mock.MatchedBy(func(req *scanReq) bool {
			return req.typ == scanTypeTargeted && req.done == nil
		}),
	).Return(nil).Once()

	expectRescanAccounts(
		deps.store, w.id, newRescanTestAccount(waddrmgr.KeyScope{}, 1, 1),
	)

	ctx, cancel := context.WithCancel(t.Context())
	targets := []AccountSelector{
		NewAccountSelectorByNumber(waddrmgr.KeyScope{}, 1),
	}

	// Act: Submit Rescan, cancel the caller after admission, then release
	// GetBestBlock so handleRescanReq transfers the job to the syncer.
	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Rescan(ctx, 50, targets) }()

	<-entered
	cancel()
	close(release)

	// Assert: The admitted targeted Rescan still completes transfer and
	// reports its real transfer outcome.
	require.NoError(t, <-resultChan)
}

// TestControllerRescanAdmissionReadOutlivesCaller verifies ADR 0015 admission
// semantics for target resolution: canceling the caller while mainLoop's
// handler reads the account snapshot neither cancels that read nor hides the
// accepted scan.
func TestControllerRescanAdmissionReadOutlivesCaller(t *testing.T) {
	t.Parallel()

	// Arrange: Gate the admission read so the test can cancel the caller
	// while it runs, and capture the context the read used.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	entered := make(chan struct{})
	release := make(chan struct{})
	readErr := make(chan error, 1)

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:    w.id,
		SkipBalance: true,
	}).Run(func(args mock.Arguments) {
		close(entered)
		<-release

		// Report the read context's state after the caller canceled.
		err := fmt.Errorf("unexpected context %T", args.Get(0))
		if readCtx, ok := args.Get(0).(context.Context); ok {
			err = readCtx.Err()
		}

		readErr <- err
	}).Return(
		[]db.AccountInfo{newRescanTestAccount(waddrmgr.KeyScope{}, 1, 1)},
		nil,
	).Once()
	deps.chain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(100), nil,
	).Once()
	deps.syncer.On("requestScan", mock.Anything, mock.Anything).
		Return(nil).Once()

	ctx, cancel := context.WithCancel(t.Context())
	targets := []AccountSelector{
		NewAccountSelectorByNumber(waddrmgr.KeyScope{}, 1),
	}

	// Act: Submit Rescan, cancel the caller during the admission read, then
	// let the read finish.
	resultChan := make(chan error, 1)
	go func() { resultChan <- w.Rescan(ctx, 50, targets) }()

	<-entered
	cancel()
	close(release)

	// Assert: The read ran under a context the caller could not cancel,
	// and the accepted scan still reports its transfer outcome.
	require.NoError(t, <-resultChan)
	require.NoError(t, <-readErr)
}

// TestControllerRescan verifies the Rescan method.
func TestControllerRescan(t *testing.T) {
	t.Parallel()

	t.Run("NoTargets", func(t *testing.T) {
		t.Parallel()

		w, _ := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		err := w.Rescan(t.Context(), 50, nil)
		require.ErrorIs(t, err, ErrNoScanTargets)
	})

	t.Run("InvalidSelector", func(t *testing.T) {
		t.Parallel()

		w, _ := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		err := w.Rescan(t.Context(), 50, []AccountSelector{{}})
		require.ErrorIs(t, err, ErrInvalidAccountSelector)
	})

	t.Run("Success", func(t *testing.T) {
		t.Parallel()

		w, deps := createTestWalletWithMocks(t)
		startLoadedWalletForTest(t, w)

		deps.syncer.On("syncState").Return(syncStateSynced)
		expectRescanAccounts(
			deps.store, w.id,
			newRescanTestAccount(waddrmgr.KeyScope{}, 1, 1),
		)

		targets := []AccountSelector{
			NewAccountSelectorByNumber(waddrmgr.KeyScope{}, 1),
		}

		deps.chain.On("GetBestBlock").Return(
			&chainhash.Hash{}, int32(100), nil,
		).Once()
		deps.syncer.On("requestScan", mock.Anything, mock.MatchedBy(
			func(req *scanReq) bool {
				return req.typ == scanTypeTargeted &&
					req.startBlock.Height == 50 &&
					len(req.targets) == 1
			},
		)).Return(nil).Once()

		err := w.Rescan(t.Context(), 50, targets)
		require.NoError(t, err)
	})
}

// TestControllerRescanClonesTargets verifies that Wallet.Rescan resolves the
// caller's targets before returning, so later caller mutations cannot alter
// the accounts retained by the syncer.
func TestControllerRescanClonesTargets(t *testing.T) {
	t.Parallel()

	// Arrange: Set up a started mock wallet that captures the scanReq
	// transferred to the syncer.
	w, deps := createTestWalletWithMocks(t)
	startLoadedWalletForTest(t, w)

	original := NewAccountSelectorByNumber(waddrmgr.KeyScopeBIP0084, 1)
	targets := []AccountSelector{original}
	account := newRescanTestAccount(waddrmgr.KeyScopeBIP0084, 1, 4)
	expectRescanAccounts(deps.store, w.id, account)

	var submitted *scanReq

	deps.syncer.On("syncState").Return(syncStateSynced).Once()
	deps.chain.On("GetBestBlock").Return(
		&chainhash.Hash{}, int32(100), nil,
	).Once()
	deps.syncer.On("requestScan", mock.Anything, mock.MatchedBy(
		func(req *scanReq) bool {
			submitted = req

			return true
		},
	)).Return(nil).Once()

	// Act: Submit the rescan and immediately overwrite the caller's slice.
	err := w.Rescan(t.Context(), 50, targets)
	targets[0] = NewAccountSelectorByNumber(
		waddrmgr.KeyScope{Purpose: 999, Coin: 0}, 9,
	)

	// Assert: The syncer request retains the original target snapshot.
	require.NoError(t, err)
	require.NotNil(t, submitted)
	require.Equal(
		t, []scanTarget{rescanTestTarget(account)}, submitted.targets,
	)
	deps.chain.AssertExpectations(t)
	deps.syncer.AssertExpectations(t)
}

// TestControllerStart_VerifyBirthdayFail verifies start fails when
// verifyBirthday fails.
func TestControllerStart_VerifyBirthdayFail(t *testing.T) {
	t.Parallel()

	// Arrange: Fail the existing metadata read before native hint setup, so
	// startup must preserve the Store error without reaching any backend call.
	// Retain the construction lifetime to observe cleanup of that scope.
	w, deps := createTestWalletWithMocks(t)
	lifetime := w.lifetimeCtx
	w.cfg.Chain = &chain.NeutrinoClient{}

	deps.store.On(
		"GetWallet", mock.Anything, mock.Anything,
	).Return(nil, errDBMock).Once()

	// Act: Start while the persisted metadata lookup fails, before either
	// background worker can be activated.
	err := w.start(t.Context())

	// Assert: Setup preserves its causal error, cancels the original lifetime
	// and leaves the Wallet inactive for the terminal restart check below.
	require.ErrorIs(t, err, errDBMock)
	require.ErrorIs(t, lifetime.Err(), context.Canceled)
	require.False(t, w.state.isStarted())

	// Act: Attempt to start again after setup canceled the Wallet-owned
	// runtime and moved the lifecycle to terminal Stopped.
	err = w.start(t.Context())

	// Assert: Startup failure is terminal for this Wallet instance.
	require.ErrorIs(t, err, ErrWalletStopped)
}

// TestControllerStart_DBGetAllAccountsFail verifies start fails when
// DBGetAllAccounts fails.
func TestControllerStart_DBGetAllAccountsFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where account lookup fails during
	// startup.
	w, deps := createTestWalletWithMocks(t)

	deps.store.On(
		"GetWallet", mock.Anything, mock.Anything,
	).Return(&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()

	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), errDBMock).Once()

	// Act: Attempt to start the wallet.
	err := w.start(t.Context())

	// Assert: Verify failure.
	require.ErrorIs(t, err, errDBMock)
	require.False(t, w.state.isStarted())
}

// TestControllerStart_BirthdayNotSet verifies the flow when birthday block is
// not set in DB.
func TestControllerStart_BirthdayNotSet(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where the birthday block is not set
	// and must be located from the chain.
	w, deps := createTestWalletWithMocks(t)

	birthday := time.Now()
	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{Birthday: birthday}, nil).Once()

	deps.chain.On(
		"GetBestBlock",
	).Return(&chainhash.Hash{}, int32(100), nil).Once()
	deps.chain.On(
		"GetBlockHash", int64(50),
	).Return(&chainhash.Hash{}, nil).Once()

	header := &wire.BlockHeader{Timestamp: birthday}
	deps.chain.On(
		"GetBlockHeader", mock.Anything,
	).Return(header, nil).Once()

	deps.store.On(
		"UpdateWallet", mock.Anything,
		mock.MatchedBy(func(p db.UpdateWalletParams) bool {
			return p.BirthdayBlock != nil &&
				p.BirthdayBlock.Height == 50
		}),
	).Return(nil).Once()

	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).
		Return([]db.AccountInfo(nil), nil).Once()
	deps.store.On("DeleteExpiredLeases", mock.Anything,
		mock.Anything).Return(nil).Once()
	deps.syncer.On("run", mock.Anything).Return(nil).Once()
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	// Allow Stop to clear secret material.
	expectStopTeardown(deps)

	// Act: Start the wallet.
	err := w.start(t.Context())

	// Assert: Verify success.
	require.NoError(t, err)
	require.True(t, w.state.isStarted())

	// Clean up.
	require.NoError(t, w.stop())
	w.wg.Wait()
}

// TestControllerUnlockDefaultTimeout verifies an omitted request timeout is
// replaced with the Manager-normalized Wallet policy before timer handling.
func TestControllerUnlockDefaultTimeout(t *testing.T) {
	t.Parallel()

	// Arrange: Put a Wallet in the state accepted by Unlock and configure a
	// distinctive default. Leave its main loop stopped so the test can inspect
	// the serialized request at the boundary immediately before handleUnlockReq
	// uses the request timeout to reset the auto-lock timer.
	w, _ := createTestWalletWithMocks(t)
	autoLockDuration := time.Minute
	w.cfg.AutoLockDuration = autoLockDuration

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	// Act: Invoke Unlock asynchronously because it waits for the main loop's
	// response, then intercept the exact request the main loop would handle.
	errChan := make(chan error, 1)
	go func() {
		errChan <- w.Unlock(t.Context(), UnlockRequest{
			Passphrase: []byte("pass"),
		})
	}()

	var req unlockReq
	select {
	case rawReq := <-w.requestChan:
		var ok bool

		req, ok = rawReq.(unlockReq)
		require.True(t, ok)

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for unlock request")
	}

	// Assert: The serialized request carries the configured default into the
	// timer handler. Complete the intercepted request and verify Unlock returns
	// successfully so its caller-facing response path is not left blocked.
	require.Equal(t, autoLockDuration, req.req.Timeout)

	req.resp <- nil

	select {
	case err := <-errChan:
		require.NoError(t, err)

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for unlock response")
	}
}

// TestControllerStart_DeleteExpiredFail verifies start fails when
// deleteExpiredLockedOutputs fails.
func TestControllerStart_DeleteExpiredFail(t *testing.T) {
	t.Parallel()

	// Arrange: Setup mock expectations where cleanup of expired locks
	// fails.
	w, deps := createTestWalletWithMocks(t)

	deps.store.On("GetWallet", mock.Anything, mock.Anything).Return(
		&db.WalletInfo{BirthdayBlock: &db.Block{}}, nil).Once()

	deps.store.On("ListAccounts", mock.Anything,
		mock.AnythingOfType("db.ListAccountsQuery")).Return(
		[]db.AccountInfo(nil), nil).Once()

	deps.store.On("DeleteExpiredLeases", mock.Anything, mock.Anything).
		Return(errDBMock).Once()

	// Act: Attempt to start.
	err := w.start(t.Context())

	// Assert: Verify failure.
	require.ErrorIs(t, err, errDBMock)
	require.False(t, w.state.isStarted())
}

// TestControllerUnlock_NegativeTimeout verifies Unlock with negative
// timeout.
func TestControllerUnlock_NegativeTimeout(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and start the main loop.
	w, deps := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	w.wg.Add(1)

	go w.mainLoop()

	pass := []byte("pass")
	req := UnlockRequest{Passphrase: pass, Timeout: -1}
	deps.vault.On(
		"Unlock", mock.Anything, pass,
	).Return(nil).Once()

	// Act: Perform Unlock with negative timeout (no auto-lock).
	err := w.Unlock(t.Context(), req)

	// Assert: Verify success.
	require.NoError(t, err)

	// Clean up.
	w.cancel()
	w.wg.Wait()
}

// TestControllerUnlockVaultFailure verifies Unlock reports a key-vault error.
func TestControllerUnlockVaultFailure(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and mock an unlock failure.
	w, deps := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())
	deps.syncer.On("syncReadyChan").Return((<-chan struct{})(nil)).Once()

	w.wg.Add(1)

	go w.mainLoop()

	pass := []byte("pass")
	deps.vault.On("Unlock", mock.Anything, pass).Return(
		errDBMock).Once()

	// Act: Attempt Unlock.
	err := w.Unlock(t.Context(), UnlockRequest{Passphrase: pass})

	// Assert: Verify failure.
	require.ErrorIs(t, err, errDBMock)

	// Clean up.
	w.cancel()
	w.wg.Wait()
}

// TestSubmitRescanRequest_HeightOverflow verifies large start height rejection.
func TestSubmitRescanRequest_HeightOverflow(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a wallet and attempt a rescan with an invalid height.
	w, deps := createTestWalletWithMocks(t)

	startLoadedWalletForTest(t, w)

	deps.syncer.On("syncState").Return(syncStateSynced).Maybe()

	height := uint32(math.MaxInt32 + 1)

	// Act: Attempt to submit rescan request.
	err := w.submitRescanRequest(t.Context(), scanTypeTargeted,
		height, nil)

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrStartHeightTooLarge)
}

// TestChangePassphrase_StateError verifies early failure when state forbids
// change.
func TestChangePassphrase_StateError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a stopped wallet.
	w, _ := createTestWalletWithMocks(t)

	// Act: Attempt change.
	err := w.ChangePassphrase(t.Context(),
		ChangePassphraseRequest{})

	// Assert: Verify forbidden error.
	require.ErrorIs(t, err, ErrStateForbidden)
}

// TestControllerStart_AlreadyStarted verifies start fails if already started.
func TestControllerStart_AlreadyStarted(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a started wallet.
	w, _ := createTestWalletWithMocks(t)

	require.NoError(t, w.state.toStarting())
	require.NoError(t, w.state.toStarted())

	// Act: Attempt to start again.
	err := w.start(t.Context())

	// Assert: Verify error.
	require.ErrorIs(t, err, errWalletAlreadyStarted)
}

// TestControllerUnlock_StateError verifies Unlock fails if not started.
func TestControllerUnlock_StateError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a stopped wallet.
	w, _ := createTestWalletWithMocks(t)

	// Act: Attempt Unlock.
	err := w.Unlock(t.Context(), UnlockRequest{})

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrStateForbidden)
}

// TestControllerLock_StateError verifies Lock fails if not started.
func TestControllerLock_StateError(t *testing.T) {
	t.Parallel()

	// Arrange: Setup a stopped wallet.
	w, _ := createTestWalletWithMocks(t)

	// Act: Attempt Lock.
	err := w.Lock(t.Context())

	// Assert: Verify error.
	require.ErrorIs(t, err, ErrStateForbidden)
}

// TestWaitForBackoffStableRun verifies a stable sync run resets to the
// Wallet-local retry policy instead of an independent controller constant.
func TestWaitForBackoffStableRun(t *testing.T) {
	t.Parallel()

	// Arrange: Give a Wallet a distinctive Manager-owned retry interval and a
	// timer seam that records the reset value while firing immediately.
	retryInterval := 3 * time.Second
	w := &Wallet{
		sync:        &syncer{},
		lifetimeCtx: context.Background(),
		cfg: Config{
			WalletSyncRetryInterval: retryInterval,
		},
	}
	startTime := time.Now().Add(-stableRunTime - time.Minute)
	currentBackoff := maxBackoff
	timerFn := func(d time.Duration) <-chan time.Time {
		require.Equal(t, retryInterval, d)

		c := make(chan time.Time, 1)
		c <- time.Now()

		return c
	}

	// Act: Apply retry backoff after a run long enough to be stable.
	nextBackoff, ok := w.waitForBackoff(startTime, currentBackoff, timerFn)

	// Assert: Verify the configured interval was used and exponential growth
	// continues from that Manager-owned reset point.
	require.True(t, ok)
	require.Equal(t, retryInterval*2, nextBackoff)
}

// TestWaitForBackoff_UnstableRun verifies that the backoff duration doubles
// when the syncer fails quickly (unstable run).
func TestWaitForBackoff_UnstableRun(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet with an idle syncer.
	w := &Wallet{
		sync:        &syncer{},
		lifetimeCtx: context.Background(),
	}

	// Mock a start time that is recent (unstable).
	startTime := time.Now()
	currentBackoff := time.Second

	// Mock the timer function.
	timerFn := func(d time.Duration) <-chan time.Time {
		// Verify that the backoff was NOT reset.
		require.Equal(t, currentBackoff, d)

		c := make(chan time.Time, 1)
		c <- time.Now()

		return c
	}

	// Act: Wait for backoff.
	nextBackoff, ok := w.waitForBackoff(startTime, currentBackoff, timerFn)

	// Assert: Verify that the operation continued and backoff doubled.
	require.True(t, ok)
	require.Equal(t, currentBackoff*2, nextBackoff)
}

// TestWaitForBackoff_MaxBackoffCap verifies that the backoff duration is
// capped at maxBackoff.
func TestWaitForBackoff_MaxBackoffCap(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet.
	w := &Wallet{
		sync:        &syncer{},
		lifetimeCtx: context.Background(),
	}

	startTime := time.Now()
	// Current backoff is already high enough that doubling it would exceed
	// maxBackoff.
	currentBackoff := maxBackoff

	timerFn := func(d time.Duration) <-chan time.Time {
		require.Equal(t, currentBackoff, d)

		c := make(chan time.Time, 1)
		c <- time.Now()

		return c
	}

	// Act: Wait for backoff.
	nextBackoff, ok := w.waitForBackoff(startTime, currentBackoff, timerFn)

	// Assert: Verify that the backoff is capped.
	require.True(t, ok)
	require.Equal(t, maxBackoff, nextBackoff)
}

// TestWaitForBackoff_Shutdown verifies that waitForBackoff returns early if
// the wallet is shutting down.
func TestWaitForBackoff_Shutdown(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet with a canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	w := &Wallet{
		sync:        &syncer{},
		lifetimeCtx: ctx,
	}

	startTime := time.Now()
	currentBackoff := time.Second

	// Mock a timer that never fires, ensuring we select on the context.
	timerFn := func(d time.Duration) <-chan time.Time {
		return make(chan time.Time)
	}

	// Act: Wait for backoff.
	nextBackoff, ok := w.waitForBackoff(startTime, currentBackoff, timerFn)

	// Assert: Verify that the operation was aborted.
	require.False(t, ok)
	require.Equal(t, time.Duration(0), nextBackoff)
}

// TestPassphraseSentinelIsReachable pins that the wallet's exported
// passphrase sentinel is the same value the key vault returns, wrapped as a
// real return path wraps them. External callers cannot import
// wallet/internal/keyvault, so if these ever became independent copies instead
// of aliases, errors.Is would silently stop matching for every caller outside
// this module.
func TestPassphraseSentinelIsReachable(t *testing.T) {
	t.Parallel()

	require.ErrorIs(
		t, fmt.Errorf("vault: %w", keyvault.ErrInvalidPassphrase),
		ErrInvalidPassphrase,
	)
	require.ErrorIs(
		t, fmt.Errorf("vault: %w", keyvault.ErrEmptyPassphrase),
		ErrEmptyPassphrase,
	)
}

// requireWaiterPending asserts that a WaitForSync error channel has not
// received a result yet.
func requireWaiterPending(t *testing.T, errCh <-chan error, name string) {
	t.Helper()

	select {
	case err := <-errCh:
		require.FailNowf(t, name+" returned early", "%v", err)
	default:
	}
}

// newSyncingTestWallet creates a started test Wallet wired to a real syncer
// initialized in syncStateSyncing.
func newSyncingTestWallet(t *testing.T) (*Wallet, *mockWalletDeps, *syncer) {
	t.Helper()

	w, deps := createTestWalletWithMocks(t)
	s := newSyncer(w.cfg, w.addrStore, w.txStore, w, w.store, w.id)
	s.setState(syncStateSyncing)

	w.sync = s
	w.state = newWalletState(s)
	startLoadedWalletForTest(t, w)

	return w, deps, s
}

// TestControllerWaitForSyncImmediate verifies WaitForSync returns nil at once
// for live-ready states without backend or store calls.
func TestControllerWaitForSyncImmediate(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		state syncState
	}{
		{
			name:  "synced state",
			state: syncStateSynced,
		},
		{
			name:  "rescanning state",
			state: syncStateRescanning,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Start mainLoop reporting the live-ready state.
			w, deps := createTestWalletWithMocks(t)
			startLoadedWalletForTest(t, w)
			deps.syncer.On("syncState").Return(testCase.state).Once()

			// Act: Wait for sync on the already-ready wallet.
			err := w.WaitForSync(t.Context())

			// Assert: Succeeds at once with no chain/store calls.
			require.NoError(t, err)
		})
	}
}

// TestControllerWaitForSyncBlocksUntilSynced verifies callers park off
// mainLoop, ignore stale buffered tokens, keep mainLoop responsive, and wake
// together when live readiness resumes.
func TestControllerWaitForSyncBlocksUntilSynced(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start a syncing Wallet and stub Info dependencies.
		w, deps, s := newSyncingTestWallet(t)
		deps.store.On("GetWallet", mock.Anything, mock.Anything).
			Return(&db.WalletInfo{}, nil).
			Once()
		deps.chain.On("BackEnd").Return("mock").Once()

		errCh1 := make(chan error, 1)
		errCh2 := make(chan error, 1)

		// Act: Park two WaitForSync callers, then inject a stale token.
		go func() { errCh1 <- w.WaitForSync(t.Context()) }()
		go func() { errCh2 <- w.WaitForSync(t.Context()) }()

		synctest.Wait()

		s.syncReady <- struct{}{}

		synctest.Wait()

		// Assert: Neither waiter wakes from the stale signal.
		requireWaiterPending(t, errCh1, "first WaitForSync")
		requireWaiterPending(t, errCh2, "second WaitForSync")

		// Act: Call Info while both waiters are parked on mainLoop.
		info, err := w.Info(t.Context())

		// Assert: Info succeeds immediately with mainLoop unblocked.
		require.NoError(t, err)
		require.Equal(t, "mock", info.Backend)

		// Act: Transition to syncStateSynced and drain scheduled work.
		s.setState(syncStateSynced)
		synctest.Wait()

		// Assert: Both parked waiters complete with nil error.
		require.NoError(t, <-errCh1)
		require.NoError(t, <-errCh2)
	})
}

// TestControllerWaitForSyncLifecycleErrors verifies WaitForSync returns
// ErrStateForbidden before start and ErrWalletStopped after stop.
func TestControllerWaitForSyncLifecycleErrors(t *testing.T) {
	t.Parallel()

	t.Run("unstarted wallet", func(t *testing.T) {
		t.Parallel()

		// Arrange: Construct an unstarted Wallet.
		w, _ := createTestWalletWithMocks(t)

		// Act: Attempt WaitForSync before start.
		err := w.WaitForSync(t.Context())

		// Assert: Fails with ErrStateForbidden.
		require.ErrorIs(t, err, ErrStateForbidden)
	})

	t.Run("stopped wallet", func(t *testing.T) {
		t.Parallel()

		// Arrange: Transition an unstarted Wallet to stopped.
		w, _ := createTestWalletWithMocks(t)
		require.NoError(t, w.stop())

		// Act: Attempt WaitForSync on the stopped Wallet.
		err := w.WaitForSync(t.Context())

		// Assert: Fails with ErrWalletStopped.
		require.ErrorIs(t, err, ErrWalletStopped)
	})
}

// TestControllerWaitForSyncContextCanceled verifies pre-canceled and parked
// context cancellation, plus pruning of canceled entries before sync.
func TestControllerWaitForSyncContextCanceled(t *testing.T) {
	t.Parallel()

	t.Run("already canceled", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			t.Helper()

			// Arrange: Park mainLoop with a ready mock syncer
			// before calling WaitForSync with a canceled context.
			w, deps := createTestWalletWithMocks(t)
			deps.syncer.On("syncState").
				Return(syncStateSynced).
				Maybe()
			startLoadedWalletForTest(t, w)
			synctest.Wait()

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			// Act: Repeatedly invoke WaitForSync and let any
			// admitted request settle on mainLoop.
			const attempts = 32

			errs := make([]error, 0, attempts)

			for range attempts {
				errs = append(errs, w.WaitForSync(ctx))

				synctest.Wait()
			}

			// Assert: Every call returns context.Canceled without
			// admitting a control request to syncState.
			for _, err := range errs {
				require.ErrorIs(t, err, context.Canceled)
			}

			deps.syncer.AssertNotCalled(t, "syncState")
		})
	})

	t.Run("canceled while parked", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			t.Helper()

			// Arrange: Start syncing Wallet, register canceled
			// entry, and park a cancellable WaitForSync caller.
			w, _, s := newSyncingTestWallet(t)

			ctx1, cancel1 := context.WithCancel(t.Context())
			done1 := make(chan struct{})
			require.NoError(t, w.sendReq(ctx1, waitSyncReq{
				done:   done1,
				cancel: ctx1.Done(),
			}))
			cancel1()

			ctxMid, cancelMid := context.WithCancel(t.Context())
			midErr := make(chan error, 1)

			go func() { midErr <- w.WaitForSync(ctxMid) }()

			synctest.Wait()

			// Act: Cancel the parked waiter while still syncing.
			cancelMid()

			// Assert: Canceled waiter fails with context.Canceled.
			require.ErrorIs(t, <-midErr, context.Canceled)

			// Act: Register a live waiter so handleWaitSyncReq
			// prunes canceled entries, then transition to synced.
			liveErr := make(chan error, 1)

			go func() { liveErr <- w.WaitForSync(t.Context()) }()

			synctest.Wait()
			s.setState(syncStateSynced)

			// Assert: Live waiter succeeds and done1 stays open.
			require.NoError(t, <-liveErr)

			select {
			case <-done1:
				require.FailNow(t, "pruned waiter was closed")
			default:
			}
		})
	})
}

// TestControllerWaitForSyncWalletStoppedWhileWaiting verifies Wallet.stop
// wakes parked WaitForSync callers with ErrWalletStopped and stops cleanly.
func TestControllerWaitForSyncWalletStoppedWhileWaiting(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		t.Helper()

		// Arrange: Start mainLoop on a syncing Wallet expecting Lock.
		w, deps, _ := newSyncingTestWallet(t)
		deps.vault.On("Lock").Return().Once()

		waitErr := make(chan error, 1)

		// Act: Park WaitForSync and stop the Wallet concurrently.
		go func() { waitErr <- w.WaitForSync(t.Context()) }()

		synctest.Wait()

		stopErr := w.stop()

		// Assert: Shutdown finishes cleanly with ErrWalletStopped.
		require.NoError(t, stopErr)
		require.ErrorIs(t, <-waitErr, ErrWalletStopped)
	})
}

// newRescanTestAccount returns a wallet-derived account row for Rescan
// admission fixtures.
func newRescanTestAccount(scope waddrmgr.KeyScope, number,
	id uint32) db.AccountInfo {

	return db.AccountInfo{
		AccountID:     &id,
		AccountNumber: &number,
		AccountName:   fmt.Sprintf("account-%d", number),
		KeyScope:      db.KeyScope(scope),
	}
}

// rescanTestTarget returns the scan target admission resolves for account.
func rescanTestTarget(account db.AccountInfo) scanTarget {
	return scanTarget{
		Scope:     waddrmgr.KeyScope(account.KeyScope),
		AccountID: *account.AccountID,
	}
}

// expectRescanAccounts serves accounts as the one snapshot Rescan admission
// reads before transferring a targeted scan.
func expectRescanAccounts(store *walletmock.Store, walletID uint32,
	accounts ...db.AccountInfo) {

	store.On("ListAccounts", mock.Anything, db.ListAccountsQuery{
		WalletID:    walletID,
		SkipBalance: true,
	}).Return(accounts, nil).Once()
}
