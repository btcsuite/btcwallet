package txgraph

// Transition is one row of the reviewable transition table: an event kind,
// every effect kind Step may emit for it, in the order it emits them, and
// the Lean definition the row transcribes.
type Transition struct {
	// Event is the event kind of this row.
	Event EventKind

	// Effects lists the effect kinds Step may emit for Event, in emission
	// order. Step emits these kinds in this order, each zero or more
	// times.
	Effects []EffectKind

	// Lean names the Lean definition the transition transcribes.
	Lean string

	// Description says what the transition does, for a reviewer.
	Description string
}

// Transitions is the single source of the transition table. The tests check
// that every EventKind Step handles has exactly one row and that every
// effect list Step returns follows its row, so the table cannot
// drift from the code. ADR 0023 renders it for review.
func Transitions() []Transition {
	return []Transition{
		{
			Event:   EvMempoolTx,
			Effects: []EffectKind{EffRecordTx, EffWatch},
			Lean:    "Sys.mempoolStepD, Store.recordUnmined",
			Description: "Insert a delivered unconfirmed tx as " +
				"Published unless a recorded parent is " +
				"ineligible or a confirmed row conflicts it.",
		},
		{
			Event:   EvBlockConnected,
			Effects: []EffectKind{EffRecordTx, EffWatch},
			Lean:    "Sys.blockTxStepD, Store.recordMined",
			Description: "Confirm each delivered tx in block order; " +
				"live unmined conflicters become Replaced and " +
				"their descendants Failed.",
		},
		{
			Event:   EvBlockDisconnected,
			Effects: []EffectKind{EffDisconnect, EffWatch},
			Lean:    "Sys.disconnectStep, Store.disconnect",
			Description: "Unmine every row at or above the height, " +
				"keeping statuses.",
		},
		{
			Event: EvRebroadcastVerdict,
			Effects: []EffectKind{
				EffInvalidate, EffWatch, EffPublish,
			},
			Lean: "Store.rebroadcast, Store.shouldInvalidate",
			Description: "Missing inputs with confirmed parents " +
				"invalidate the branch (#1631); accept relays a " +
				"Published unmined row.",
		},
		{
			Event: EvAuthorTx,
			Effects: []EffectKind{
				EffReject, EffRecordTx, EffWatch, EffPublish,
			},
			Lean: "Sys.stepMB author, Store.recordUnminedE",
			Description: "Record the wallet's tx before sending it, " +
				"unless the backend knows it; a refused record " +
				"is rejected to the caller.",
		},
		{
			Event:   EvSendResult,
			Effects: []EffectKind{EffRemove, EffWatch},
			Lean:    "Sys.stepMB sendFail, Store.remove",
			Description: "A malformed or script rejection deletes " +
				"the branch; any other outcome keeps it.",
		},
		{
			Event:   EvRemoveTx,
			Effects: []EffectKind{EffRemove, EffWatch},
			Lean:    "Store.removeE, Store.remove",
			Description: "Delete an unmined live row and its " +
				"unmined descendants.",
		},
	}
}
