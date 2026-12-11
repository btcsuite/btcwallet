package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/txgraph"
)

// This file is the imperative shell around the pure transaction state
// machine in wallet/internal/txgraph (ADR 0023). The shell reads the rows a
// decision needs into a txgraph view, calls txgraph.Step, and performs the
// effects it returns against the store. Only the #1631 rebroadcast verdict
// goes through it so far; the other lifecycle paths move over in later
// slices of the series.

// errUnexpectedEffect reports an effect a shell path does not perform. It
// means the core and the shell disagree about a transition's table row.
var errUnexpectedEffect = errors.New("unexpected txgraph effect")

// txInterner maps txids to txgraph ids in first-seen order. Callers intern
// parents before children, which keeps the ids topological, as the core's
// ancestor walks require.
type txInterner struct {
	ids map[chainhash.Hash]txgraph.TxID
}

// newTxInterner returns an empty interner.
func newTxInterner() *txInterner {
	return &txInterner{ids: make(map[chainhash.Hash]txgraph.TxID)}
}

// id returns the txgraph id of a txid, assigning the next one on first use.
func (in *txInterner) id(h chainhash.Hash) txgraph.TxID {
	id, ok := in.ids[h]
	if !ok {
		id = txgraph.TxID(len(in.ids) + 1)
		in.ids[h] = id
	}

	return id
}

// coreStatus maps a stored status to the core's. The core does not model
// orphaned coinbase rows (Lean's Status has no such value); like Replaced and
// Failed they are terminal and not live, which is all a view reads of them.
func coreStatus(s db.TxStatus) txgraph.Status {
	switch s {
	case db.TxStatusPending:
		return txgraph.StatusPending

	case db.TxStatusPublished:
		return txgraph.StatusPublished

	case db.TxStatusReplaced:
		return txgraph.StatusReplaced

	case db.TxStatusFailed, db.TxStatusOrphaned:
		return txgraph.StatusFailed

	default:
		return txgraph.StatusFailed
	}
}

// deadTxView reads the read footprint of the #1631 decision for tx: the
// recorded parent of each input, in input order, and the row of tx itself.
// Lean's Store.shouldInvalidate reads only whether each recorded parent is
// confirmed, so a parent row carries its status and block but no inputs or
// outputs. The view has no owned scripts, so Step derives no watch effects
// from it; the store's own watch set refresh covers the invalidated branch as
// before.
//
// Both callers have established that tx is an unmined row with a live status
// (handleRebroadcast reads it Published, the explicit Broadcast's preflight
// reads it retained), and InvalidateUnminedTx re-checks that atomically. The
// view records the root as a Published unmined row without reading its
// status. For a retained Pending row this departs from Lean's
// shouldInvalidate, which requires Published: the pre-refactor code
// invalidated Pending rows here too, and presenting the root as Published
// keeps that behaviour. ADR 0023 records the departure under its risks.
//
// The view stops at the first unconfirmed parent: with one such parent in
// it, no further row can change the verdict, and the reads match the
// pre-refactor loop exactly.
func (w *Wallet) deadTxView(ctx context.Context,
	tx *wire.MsgTx) (txgraph.State, txgraph.TxID, error) {

	ids := newTxInterner()
	state := txgraph.State{Rule: txgraph.RuleCreditsOnly}
	ins := make([]txgraph.OutPoint, 0, len(tx.TxIn))

	for _, txIn := range tx.TxIn {
		prev := txIn.PreviousOutPoint
		ins = append(ins, txgraph.OutPoint{
			TxID: ids.id(prev.Hash), Index: uint64(prev.Index),
		})

		parent, err := w.store.GetTx(ctx, db.GetTxQuery{
			WalletID: w.id,
			Txid:     prev.Hash,
		})
		switch {
		case errors.Is(err, db.ErrTxNotFound):
			continue

		case err != nil:
			return txgraph.State{}, 0, err
		}

		row := txgraph.Row{
			Tx:     txgraph.Tx{ID: ids.id(prev.Hash)},
			Status: coreStatus(parent.Status),
		}
		if parent.Block != nil {
			row.Mined = true
			row.Height = uint64(parent.Block.Height)
		}
		// A parent spent by several inputs is read once per input, as
		// before, and enters the view once.
		if _, ok := state.Find(row.Tx.ID); !ok {
			state.Rows = append(state.Rows, row)
		}

		if !row.Mined {
			break
		}
	}

	root := ids.id(tx.TxHash())
	state.Rows = append(state.Rows, txgraph.Row{
		Tx:     txgraph.Tx{ID: root, Ins: ins},
		Status: txgraph.StatusPublished,
	})

	return state, root, nil
}

// performDeadTxEffects performs the effects of the #1631 verdict and reports
// whether the store invalidated the branch. The only effect the verdict
// emits on a deadTxView is EffInvalidate of the root.
func (w *Wallet) performDeadTxEffects(ctx context.Context, tx *wire.MsgTx,
	effs []txgraph.Effect) (bool, error) {

	txHash := tx.TxHash()
	for _, eff := range effs {
		if eff.Kind != txgraph.EffInvalidate {
			return false, fmt.Errorf("%w: kind %d on tx %v",
				errUnexpectedEffect, eff.Kind, txHash)
		}

		err := w.store.InvalidateUnminedTx(
			ctx, db.InvalidateUnminedTxParams{
				WalletID: w.id,
				Txid:     txHash,
			},
		)

		switch {
		// The row was confirmed, removed or made terminal after the
		// view was read, so there is nothing left to invalidate.
		case errors.Is(err, db.ErrInvalidateTx),
			errors.Is(err, db.ErrTxNotFound):

			return false, nil

		case err != nil:
			return false, fmt.Errorf("invalidate tx %v: %w", txHash,
				err)
		}
	}

	return len(effs) > 0, nil
}
