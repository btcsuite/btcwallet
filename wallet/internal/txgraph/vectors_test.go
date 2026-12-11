package txgraph

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// vectorFile is the Lean wallet vectors (EmitWalletVectors.lean) at
// formal-models 727859a81.
type vectorFile struct {
	Traces []struct {
		Name   string       `json:"name"`
		Rule   string       `json:"rule"`
		Events []modelEvent `json:"events"`
		Steps  []stepRecord `json:"steps"`
	} `json:"traces"`
}

// replayVectors replays every trace of a vector file through the pure core
// and requires every step to match: the watch set before the event, the
// delivered ids, the rows, both store views, the balance and the spec's
// views.
func replayVectors(t *testing.T, path string, traces int) {
	t.Helper()

	raw, err := os.ReadFile(path)
	require.NoError(t, err)

	var vf vectorFile
	require.NoError(t, json.Unmarshal(raw, &vf))
	require.Len(t, vf.Traces, traces)

	for _, tr := range vf.Traces {
		rule, err := ruleByName(tr.Rule)
		require.NoError(t, err)

		got, err := runTrace(rule, tr.Events,
			func(x *sim, _ int, obs []stepObs) error {
				return checkStore(x, obs, false)
			})
		require.NoError(t, err, "%s/%s", tr.Name, tr.Rule)
		require.NoError(t, diffSteps(got, tr.Steps), "%s/%s", tr.Name,
			tr.Rule)
	}
}

// TestLeanVectorsReplay replays every trace the Lean model emits
// (EmitWalletVectors.lean): the model's own scenarios, checked in plain go
// test.
func TestLeanVectorsReplay(t *testing.T) {
	t.Parallel()

	replayVectors(t, "testdata/lean_wallet_vectors.json", 75)
}

// TestTransitionTableCoversEvents checks that every event kind has exactly
// one row in Transitions, so a new event kind cannot ship without a
// reviewable row.
func TestTransitionTableCoversEvents(t *testing.T) {
	t.Parallel()

	kinds := []EventKind{
		EvMempoolTx, EvBlockConnected, EvBlockDisconnected,
		EvRebroadcastVerdict, EvAuthorTx, EvSendResult, EvRemoveTx,
	}

	rows := map[EventKind]int{}
	for _, tr := range Transitions() {
		rows[tr.Event]++
		require.NotEmpty(t, tr.Lean)
		require.NotEmpty(t, tr.Description)
	}

	require.Len(t, rows, len(kinds))

	for _, k := range kinds {
		require.Equal(t, 1, rows[k], "event kind %d", k)
	}

	// An unknown kind is inert.
	s := State{Owned: []Script{ownedScript}}
	next, effs := Step(s, Event{Kind: 99})
	require.Equal(t, s, next)
	require.Empty(t, effs)
}
