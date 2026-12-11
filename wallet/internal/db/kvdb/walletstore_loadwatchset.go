package kvdb

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
)

// ListRecoveryAddresses returns the persisted receiving addresses eligible for
// KVDB recovery. It uses the same scope and branch selection as LoadWatchSet
// and reads all addresses from one walletdb snapshot.
func (s *Store) ListRecoveryAddresses(ctx context.Context) (
	[]address.Address, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	var addrs []address.Address

	err = s.db.View(func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		return s.addrStore.ForEachWatchAddress(
			ctx, ns, func(addr address.Address) error {
				addrs = append(addrs, addr)

				return nil
			},
		)
	}, func() {
		addrs = nil
	})
	if err != nil {
		return nil, fmt.Errorf("list recovery addresses: %w", err)
	}

	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	return addrs, nil
}

// LoadWatchSet reads legacy address and output interests in one native view.
// The single-wallet adapter ignores walletID, as its other Wallet reads do.
func (s *Store) LoadWatchSet(ctx context.Context, _ uint32) (db.WatchSet,
	error) {

	// Opening a Bolt view cannot be canceled. Reject expired requests
	// before starting the transaction.
	err := ctx.Err()
	if err != nil {
		return db.WatchSet{}, err
	}

	var watches db.WatchSet

	err = s.db.View(func(tx walletdb.ReadTx) error {
		ns := tx.ReadBucket(waddrmgr.NamespaceKey)
		if ns == nil {
			return errMissingAddrmgrNamespace
		}

		// Read scopes and addresses from this view so a scope committed
		// after the view opens cannot affect the persisted selection.
		err := s.addrStore.ForEachWatchAddress(
			ctx, ns, func(addr address.Address) error {
				script, err := txscript.PayToAddrScript(addr)
				if err != nil {
					return fmt.Errorf("watch address script: %w", err)
				}

				watches.AddressScripts = append(
					watches.AddressScripts, script,
				)

				return nil
			},
		)
		if err != nil {
			return fmt.Errorf("read watch addresses: %w", err)
		}

		// Read outputs from the same view so the two collections describe
		// one persisted state rather than independently timed reads.
		txns := tx.ReadBucket(wtxmgrNamespaceKey)
		if txns == nil {
			return errMissingTxmgrNamespace
		}

		watches.Outputs, err = s.watchOutputs(txns)

		return err
	}, func() {
		// Both interest lists must come from the successful attempt.
		watches = db.WatchSet{}
	})
	if err != nil {
		return db.WatchSet{}, fmt.Errorf("load watch set: %w", err)
	}

	return watches, nil
}

// watchOutputs returns the credits to watch (with their output scripts)
// followed by the foreign inputs of the owned branch of unmined transactions
// (with nil PkScript). A confirmed competitor that spends a foreign input is
// then delivered and removes the unmined claimant. Competing claimants can
// share an input, so each input outpoint is returned once.
func (s *Store) watchOutputs(ns walletdb.ReadBucket) ([]db.WatchedOutput,
	error) {

	credits, err := s.txStore.OutputsToWatch(ns)
	if err != nil {
		return nil, fmt.Errorf("read watch outputs: %w", err)
	}

	inputs, err := s.unminedForeignInputs(ns, credits)
	if err != nil {
		return nil, fmt.Errorf("read watch inputs: %w", err)
	}

	outputs := make([]db.WatchedOutput, 0, len(credits)+len(inputs))
	for _, credit := range credits {
		outputs = append(outputs, db.WatchedOutput{
			OutPoint: credit.OutPoint,
			PkScript: credit.PkScript,
		})
	}

	seen := make(map[wire.OutPoint]struct{}, len(inputs))
	for _, txIn := range inputs {
		op := txIn.PreviousOutPoint
		if _, ok := seen[op]; ok {
			continue
		}

		seen[op] = struct{}{}
		outputs = append(outputs, db.WatchedOutput{OutPoint: op})
	}

	return outputs, nil
}
