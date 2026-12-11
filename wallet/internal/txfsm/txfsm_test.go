package txfsm

import (
	"testing"

	"github.com/btcsuite/btcwallet/wallet/internal/txgraph"
	"github.com/stretchr/testify/require"
)

// TestMachineMatchesStep checks that the protofsm runner is a transparent
// host: a sequence of events asked through the runner yields, turn by turn,
// the same effects and the same final state as calling txgraph.Step
// directly.
func TestMachineMatchesStep(t *testing.T) {
	t.Parallel()

	owned := []txgraph.Script{1}
	fund := txgraph.Tx{
		ID: 1, Outs: []txgraph.TxOut{{Script: 1, Value: 5}},
	}
	spend := txgraph.Tx{
		ID:   2,
		Ins:  []txgraph.OutPoint{{TxID: 1}},
		Outs: []txgraph.TxOut{{Script: 2, Value: 4}},
	}
	rival := txgraph.Tx{
		ID:   3,
		Ins:  []txgraph.OutPoint{{TxID: 1}},
		Outs: []txgraph.TxOut{{Script: 2, Value: 3}},
	}
	events := []txgraph.Event{
		{Kind: txgraph.EvBlockConnected, Txs: []txgraph.Tx{fund}},
		{Kind: txgraph.EvAuthorTx, Tx: spend},
		{Kind: txgraph.EvBlockConnected, Height: 1,
			Txs: []txgraph.Tx{rival}},
		{Kind: txgraph.EvBlockDisconnected, Height: 1},
		{Kind: txgraph.EvRemoveTx, ID: 3},
	}

	initial := txgraph.State{Owned: owned, Rule: txgraph.RuleOwnedBranch}
	m := NewMachine(initial, nil)
	m.Start(t.Context())
	t.Cleanup(m.Stop)

	direct := initial
	for _, ev := range events {
		var want []txgraph.Effect

		direct, want = txgraph.Step(direct, ev)

		got, err := m.AskEvent(t.Context(), ev).Await(t.Context()).Unpack()
		require.NoError(t, err)
		require.Equal(t, want, got)
	}

	st, err := m.CurrentState()
	require.NoError(t, err)

	snap, ok := Snapshot(st)
	require.True(t, ok)
	require.Equal(t, direct, snap)
}
