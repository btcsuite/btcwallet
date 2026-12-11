package txgraph

// TxID identifies a transaction inside the core. It stands for the txid
// (chainhash.Hash); the shell interns hashes into TxIDs. The Lean model's
// TxId is a Nat numbered so that every input refers to a smaller id, and the
// ancestor walks below take their fuel from the id, so the shell must intern
// in a topological order: a parent's TxID is smaller than its child's.
type TxID uint64

// Script is an output script, abstracted to a number the shell interns. It
// stands for the address manager's answer to "is this script mine".
type Script uint64

// OutPoint is Lean's OutPoint (Basic.lean): wire.OutPoint with an interned
// txid.
type OutPoint struct {
	// TxID is the funding transaction.
	TxID TxID

	// Index is the output index.
	Index uint64
}

// TxOut is Lean's TxOut (Basic.lean): an output script and its value in
// satoshis.
type TxOut struct {
	// Script is the interned output script.
	Script Script

	// Value is the output value in satoshis.
	Value uint64
}

// Tx is Lean's Tx (Basic.lean): wire.MsgTx reduced to its txid, the
// outpoints it spends and the outputs it creates. Witnesses, sequences and
// fees are absent because no lifecycle decision reads them.
type Tx struct {
	// ID is the interned txid.
	ID TxID

	// Ins lists the spent outpoints in input order.
	Ins []OutPoint

	// Outs lists the outputs in output order.
	Outs []TxOut
}

// Status is Lean's Status (Store.lean), the tx_status column. Orphaned
// coinbase (4) is out of the model's scope and has no value here.
type Status uint64

const (
	// StatusPending is tx_status 0: a live, locally retained row.
	StatusPending Status = 0

	// StatusPublished is tx_status 1: a live row.
	StatusPublished Status = 1

	// StatusReplaced is tx_status 2: terminal history, a confirmed
	// conflict won.
	StatusReplaced Status = 2

	// StatusFailed is tx_status 3: terminal history, an ancestor was
	// replaced or invalidated.
	StatusFailed Status = 3
)

// IsLive is Lean's Status.isLive: tx_status IN (0, 1).
func (s Status) IsLive() bool {
	return s == StatusPending || s == StatusPublished
}

// Row is Lean's Row (Store.lean): one transactions row. Mined and Height
// together are Lean's `block : Option Nat`; Height is meaningful only when
// Mined is true, and every constructor in this package keeps it zero
// otherwise so that rows compare with ==.
type Row struct {
	// Tx is the recorded transaction.
	Tx Tx

	// Status is the row's tx_status.
	Status Status

	// Mined reports whether the row is confirmed (block IS NOT NULL).
	Mined bool

	// Height is the confirming block height when Mined is true.
	Height uint64
}

// WatchRule is Lean's WatchRule (Store.lean): which unmined rows contribute
// their foreign inputs to the watch set.
type WatchRule uint64

const (
	// RuleCreditsOnly is master before #1632: credits only.
	RuleCreditsOnly WatchRule = 0

	// RuleAllUnmined is #1632: foreign inputs of every eligible unmined
	// row.
	RuleAllUnmined WatchRule = 1

	// RuleOwnedOnly adds the foreign inputs of eligible unmined rows that
	// pay an owned script or spend a wallet credit.
	RuleOwnedOnly WatchRule = 2

	// RuleOwnedBranch adds the foreign inputs of every row on an owned
	// unmined branch.
	RuleOwnedBranch WatchRule = 3

	// RuleOwnedBranchConflicts is RuleOwnedBranch plus the direct
	// conflicters of an owned branch.
	RuleOwnedBranchConflicts WatchRule = 4
)

// State is the wallet's transaction state: Lean's Store (its rows, oldest
// first) plus the two parameters every Lean step takes, the owned scripts
// and the watch rule. The world (Lean's World) is not part of it: the core
// sees the world only through events.
type State struct {
	// Rows are the transactions rows in insertion order. Order matters:
	// Find returns the first match, as Lean's List.find? does.
	Rows []Row

	// Owned are the scripts the wallet owns.
	Owned []Script

	// Rule is the watch rule the shell's watch set follows.
	Rule WatchRule
}

// StoreErr is Lean's Store.StoreErr: the errors a store write can return.
// ErrNone is the zero value and means success, since the core has no error
// interface.
type StoreErr uint64

const (
	// ErrNone is success.
	ErrNone StoreErr = 0

	// ErrInputConflict is ErrTxInputConflict: a confirmed row already
	// spends an input.
	ErrInputConflict StoreErr = 1

	// ErrInvalidParent is ErrTxInputInvalidParent: a recorded parent is
	// ineligible.
	ErrInvalidParent StoreErr = 2

	// ErrAlreadyExists is ErrTxAlreadyExists: the row is confirmed in
	// another block.
	ErrAlreadyExists StoreErr = 3

	// ErrNotFound is ErrTxNotFound: no unmined live row with this id.
	ErrNotFound StoreErr = 4

	// ErrRequiresUnmined is ErrDeleteRequiresUnmined: the row to delete is
	// confirmed.
	ErrRequiresUnmined StoreErr = 5
)

// EventKind tags an Event.
type EventKind uint64

const (
	// EvMempoolTx is a mempool transaction the backend delivered: Lean's
	// `mempool t` and `sendOk t` after delivery. Field: Tx.
	EvMempoolTx EventKind = 1

	// EvBlockConnected is a block connected at Height, with the
	// transactions the backend delivered, in block order: Lean's
	// `block txs` after delivery. Fields: Height, Txs.
	EvBlockConnected EventKind = 2

	// EvBlockDisconnected is the disconnect of every block at Height and
	// above: Lean's `disconnect` on the store. Field: Height.
	EvBlockDisconnected EventKind = 3

	// EvRebroadcastVerdict is the backend's verdict on retrying row ID:
	// Lean's `rebroadcast id` and `applyVerdict id missing`. Fields: ID,
	// Verdict.
	EvRebroadcastVerdict EventKind = 4

	// EvAuthorTx is the wallet recording its own transaction before
	// sending it: Lean's `author t`. Fields: Tx, Known (the backend's
	// preflight already knows the transaction).
	EvAuthorTx EventKind = 5

	// EvSendResult is the backend's answer to the wallet's send of Tx:
	// Lean's `sendFail t why`. An accepted send changes nothing here; the
	// backend's mempool notification is a separate EvMempoolTx. Fields:
	// Tx, Send.
	EvSendResult EventKind = 6

	// EvRemoveTx is DeleteUnminedTx on row ID by the user: Lean's
	// `remove id`. Field: ID.
	EvRemoveTx EventKind = 7
)

// Verdict is the backend's mempool-acceptance answer for a rebroadcast.
type Verdict uint64

const (
	// VerdictAccept means the backend would accept the transaction, or
	// cannot test it; the shell should relay it.
	VerdictAccept Verdict = 0

	// VerdictKnown means the backend already has it, in its mempool or on
	// chain.
	VerdictKnown Verdict = 1

	// VerdictMissingInputs is chain.ErrMissingInputs or
	// ErrMissingInputsOrSpent: Lean's `missing = true`.
	VerdictMissingInputs Verdict = 2

	// VerdictRefused is any other refusal (policy, fee); it changes no
	// history.
	VerdictRefused Verdict = 3
)

// SendOutcome is Lean's SendFail plus the accepted case.
type SendOutcome uint64

const (
	// SendAccepted is Lean's `sendOk`: the backend accepted the send.
	SendAccepted SendOutcome = 0

	// SendInvalid is Lean's `SendFail.invalid`: shouldRemoveTx matched a
	// malformed or script rejection, so the branch is removed.
	SendInvalid SendOutcome = 1

	// SendRetained is Lean's `SendFail.retained`: policy or an uncertain
	// outcome, so the row stays (ErrTxRetained).
	SendRetained SendOutcome = 2
)

// Event is one thing the shell observed, as a tagged struct: Kind selects
// the variant and only that variant's fields are meaningful. Lean's world
// events with no store effect (`drop`, `missedDisconnect`) have no variant,
// because the wallet does not observe them.
type Event struct {
	// Kind selects the variant.
	Kind EventKind

	// Tx is the transaction of EvMempoolTx, EvAuthorTx and EvSendResult.
	Tx Tx

	// Txs are the delivered transactions of EvBlockConnected.
	Txs []Tx

	// Height is the block height of EvBlockConnected and
	// EvBlockDisconnected.
	Height uint64

	// ID is the row of EvRebroadcastVerdict and EvRemoveTx.
	ID TxID

	// Verdict is the backend's answer for EvRebroadcastVerdict.
	Verdict Verdict

	// Known reports, for EvAuthorTx, that the backend already has the
	// transaction (Lean's Sys.knows).
	Known bool

	// Send is the outcome of EvSendResult.
	Send SendOutcome
}

// EffectKind tags an Effect.
type EffectKind uint64

const (
	// EffRecordTx is one CreateTx call: insert or confirm Tx, unmined or
	// at Height, with the store's own conflict handling. Fields: Tx,
	// Mined, Height.
	EffRecordTx EffectKind = 1

	// EffInvalidate is InvalidateUnminedTx(ID): the row and its unmined
	// descendants become Failed. Field: ID.
	EffInvalidate EffectKind = 2

	// EffRemove is DeleteUnminedTx(ID): the row and its unmined
	// descendants are deleted. Field: ID.
	EffRemove EffectKind = 3

	// EffDisconnect is the block-delete trigger from Height up: every row
	// confirmed there becomes unmined with its status kept. Field: Height.
	EffDisconnect EffectKind = 4

	// EffWatch asks the backend to watch outpoints the watch set gained
	// in this step (NotifySpent / watchTxInputs). Field: OutPoints.
	EffWatch EffectKind = 5

	// EffPublish sends Tx to the backend. Field: Tx.
	EffPublish EffectKind = 6

	// EffReject answers the caller of an authored transaction with a store
	// error and writes nothing. Fields: ID, Err.
	EffReject EffectKind = 7
)

// Effect is one thing the shell must do, as a tagged struct. Write effects
// (record, invalidate, remove, disconnect) of one Step must be applied in
// one database transaction, in order.
type Effect struct {
	// Kind selects the variant.
	Kind EffectKind

	// Tx is the transaction of EffRecordTx and EffPublish.
	Tx Tx

	// Mined and Height place EffRecordTx in a block; Height is also the
	// first disconnected height of EffDisconnect.
	Mined bool

	// Height is the block height of EffRecordTx and EffDisconnect.
	Height uint64

	// ID is the row of EffInvalidate, EffRemove and EffReject.
	ID TxID

	// OutPoints are the outpoints of EffWatch.
	OutPoints []OutPoint

	// Err is the store error of EffReject.
	Err StoreErr
}
