// Package txfsm hosts the pure transaction state machine of
// wallet/internal/txgraph in lightninglabs/stateactor's protofsm, so the
// shell drives it the way lnd's protofsm users drive theirs: an event goes
// in, the effects come out as the outbox, and the runner keeps the state
// between turns (ADR 0023).
//
// The adapter is the only place the core meets the generic State interface
// and fn.Option. txgraph itself stays in the Goose subset with no imports;
// this package is ordinary Go.
package txfsm

import (
	"context"
	"fmt"

	"github.com/btcsuite/btclog/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/txgraph"
	"github.com/lightninglabs/stateactor/protofsm"
	"github.com/lightningnetwork/lnd/fn/v2"
)

// Env is the machine's environment. Step reads nothing outside its
// arguments, so the environment is empty; it exists to satisfy protofsm.
type Env struct{}

// State is protofsm's State over txgraph's events and effects.
type State = protofsm.State[txgraph.Event, txgraph.Effect, *Env]

// Machine is the inline runner that hosts the core.
type Machine = protofsm.InlineStateMachine[
	txgraph.Event, txgraph.Effect, *Env,
]

// coreState adapts a txgraph.State to protofsm's State interface.
type coreState struct {
	s txgraph.State
}

// A compile-time check that coreState is a protofsm State.
var _ State = (*coreState)(nil)

// ProcessEvent runs txgraph.Step and returns its effects as the outbox. The
// core emits no internal events: every follow-up (a store refusal, a send
// result) is a new observation the shell feeds in on a later turn.
func (c *coreState) ProcessEvent(_ context.Context, ev txgraph.Event,
	_ *Env) (*protofsm.StateTransition[txgraph.Event, txgraph.Effect, *Env],
	error) {

	next, effs := txgraph.Step(c.s, ev)

	return &protofsm.StateTransition[txgraph.Event, txgraph.Effect, *Env]{
		NextState: &coreState{s: next},
		NewEvents: fn.Some(protofsm.EmittedEvent[
			txgraph.Event, txgraph.Effect,
		]{Outbox: effs}),
	}, nil
}

// IsTerminal reports false: the transaction lifecycle has no final state.
func (c *coreState) IsTerminal() bool {
	return false
}

// String summarizes the state for the runner's transition log.
func (c *coreState) String() string {
	return fmt.Sprintf("txgraph(rows=%d)", len(c.s.Rows))
}

// Snapshot returns the core state a machine state holds, or false when the
// state did not come from this package.
func Snapshot(st State) (txgraph.State, bool) {
	c, ok := st.(*coreState)
	if !ok {
		return txgraph.State{}, false
	}

	return c.s, true
}

// NewMachine returns an inline runner that starts from initial. The caller
// must Start it before asking events and owns it on one actor turn at a
// time.
func NewMachine(initial txgraph.State, log btclog.Logger) *Machine {
	if log == nil {
		log = btclog.Disabled
	}

	return protofsm.NewInlineStateMachine(protofsm.StateMachineCfg[
		txgraph.Event, txgraph.Effect, *Env,
	]{
		Logger:       log,
		InitialState: &coreState{s: initial},
		Env:          &Env{},
	})
}
