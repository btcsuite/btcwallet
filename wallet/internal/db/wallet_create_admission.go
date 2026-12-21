package db

import (
	"context"
	"sync"
)

// WalletCreateAdmission allows the caller to cancel backend write admission
// until the backend claims the first genesis mutation. The context remains
// valid for the transaction and follows only Manager work after that claim.
//
//nolint:containedctx // Keep caller and work lifetimes at the write cutoff.
type WalletCreateAdmission struct {
	caller context.Context
	work   context.Context

	mu      sync.Mutex
	claimed bool
}

// NewWalletCreateAdmission links caller cancellation to the Manager's bounded
// work context until Claim. Release unregisters that link and cancels work.
func NewWalletCreateAdmission(caller, owner context.Context) (
	*WalletCreateAdmission, func()) {

	work, cancel := context.WithCancel(owner)
	a := &WalletCreateAdmission{caller: caller, work: work}

	stop := context.AfterFunc(caller, func() {
		a.mu.Lock()
		defer a.mu.Unlock()

		if !a.claimed {
			cancel()
		}
	})

	return a, func() {
		stop()
		cancel()
	}
}

// Context returns the context for backend admission and transaction lifetime.
func (a *WalletCreateAdmission) Context() context.Context {
	return a.work
}

// Claim marks the cutoff immediately before the first mutation. The caller
// error check is the cutoff: if it succeeds, a racing cancellation callback
// cannot cancel this work. A nil admission is an ordinary Store write.
func (a *WalletCreateAdmission) Claim() error {
	if a == nil {
		return nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.claimed {
		return nil
	}

	err := a.work.Err()
	if err != nil {
		return err
	}

	err = a.caller.Err()
	if err != nil {
		return err
	}

	a.claimed = true

	return nil
}

// CallerError returns the caller's error only if the mutation is unclaimed.
func (a *WalletCreateAdmission) CallerError() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.claimed {
		return nil
	}

	return a.caller.Err()
}
