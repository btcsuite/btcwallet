package wallet

import (
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/txgraph"
	"github.com/stretchr/testify/require"
)

// TestDeadTxViewFootprint checks the read footprint the shell builds for the
// #1631 verdict: recorded parents in input order with their confirmation,
// no row for an unrecorded parent, ids that are topological, and a root
// recorded as a Published unmined row. It then checks that Step on the view
// makes the decision the pre-refactor loop made: invalidate when every
// recorded parent is confirmed, defer to an unconfirmed parent otherwise.
func TestDeadTxViewFootprint(t *testing.T) {
	t.Parallel()

	// Arrange: A confirmed funding tx and an unconfirmed child of it.
	client := createTestChain(t)
	w := createSQLiteWallet(t, client)
	script, fundingOut := storeConfirmedFunding(t, w)

	parent := wire.NewMsgTx(wire.TxVersion)
	parent.AddTxIn(&wire.TxIn{PreviousOutPoint: fundingOut})
	parent.AddTxOut(wire.NewTxOut(30_000, script))
	recordPublished(t, w, parent)

	foreign := wire.OutPoint{Hash: chainhash.Hash{9}}

	// A tx spending the confirmed funding output and a foreign coin.
	dead := wire.NewMsgTx(wire.TxVersion)
	dead.AddTxIn(&wire.TxIn{PreviousOutPoint: foreign})
	dead.AddTxIn(&wire.TxIn{PreviousOutPoint: fundingOut})

	// A tx spending the unconfirmed parent.
	child := wire.NewMsgTx(wire.TxVersion)
	child.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: parent.TxHash()},
	})

	// Act: Build both views and run the verdict on them.
	deadView, deadRoot, err := w.deadTxView(t.Context(), dead)
	require.NoError(t, err)

	childView, childRoot, err := w.deadTxView(t.Context(), child)
	require.NoError(t, err)

	verdict := func(s txgraph.State, id txgraph.TxID) []txgraph.Effect {
		_, effs := txgraph.Step(s, txgraph.Event{
			Kind:    txgraph.EvRebroadcastVerdict,
			ID:      id,
			Verdict: txgraph.VerdictMissingInputs,
		})

		return effs
	}

	// Assert: The foreign parent has an id but no row, the confirmed
	// parent is a mined row, and the root comes last.
	require.Len(t, deadView.Rows, 2)
	require.True(t, deadView.Rows[0].Mined)
	require.Equal(t, txgraph.TxID(2), deadView.Rows[0].Tx.ID)
	require.Equal(t, txgraph.TxID(3), deadRoot)
	require.Equal(t, []txgraph.OutPoint{
		{TxID: 1, Index: 0}, {TxID: 2, Index: 0},
	}, deadView.Rows[1].Tx.Ins)
	require.Equal(t, []txgraph.Effect{{
		Kind: txgraph.EffInvalidate, ID: deadRoot,
	}}, verdict(deadView, deadRoot))

	// The unconfirmed parent is in the view and decides the child's fate.
	require.Len(t, childView.Rows, 2)
	require.False(t, childView.Rows[0].Mined)
	require.Empty(t, verdict(childView, childRoot))
}
