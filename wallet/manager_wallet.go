package wallet

import (
	"context"
	"time"
)

// newManagedWallet constructs a Wallet from backend-validated storage data and
// binds fatalStopChan so fatal sync subscription loss routes single-Wallet
// teardown back to Manager's actor loop. The backend remains the owner of every
// resource referenced by data.
func newManagedWallet(cfg Config, data *walletData,
	fatalStopChan chan<- *Wallet) *Wallet {

	lockTimer := time.NewTimer(0)
	if !lockTimer.Stop() {
		<-lockTimer.C
	}

	lifetimeCtx, cancel := context.WithCancel(context.Background())

	w := &Wallet{
		cfg:               cfg,
		id:                data.id,
		addrStore:         data.addressStore,
		store:             data.store,
		cache:             newStoreRuntimeCache(data.store),
		keyVault:          data.vault,
		unsafeVault:       data.vault,
		txStore:           data.transactionStore,
		requestChan:       make(chan any),
		fatalStopChan:     fatalStopChan,
		lifetimeCtx:       lifetimeCtx,
		cancel:            cancel,
		lockTimer:         lockTimer,
		masterFingerprint: data.masterFingerprint,
		isWatchOnly:       data.isWatchOnly,
	}

	processor := newSyncer(
		cfg, w.addrStore, w.txStore, w, w.store, w.id,
	)
	w.sync = processor
	w.state = newWalletState(w.sync)

	return w
}
