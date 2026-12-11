// Package txgraph is the functional core of the wallet's transaction
// lifecycle: one pure state machine, Step, that takes the wallet's
// transaction state and one event and returns the next state and the
// effects the shell must perform.
//
// The package is a transcription of the Lean model on branch formal-models
// (formal/lean/Formal/Wallet/Store.lean and Run.lean). Every function that
// has a Lean counterpart names it in its doc comment, so a reader can check
// the Go against the model definition by definition, and a later Goose
// refinement proof can state one theorem per function. See ADR 0023 for the
// design, the shell boundary and the migration plan.
//
// # What the core owns
//
// State is the wallet's view of its transaction rows: each row's
// transaction, status and confirmation height, in insertion order, plus the
// owned scripts and the watch rule. Event is what the shell observed (a
// delivered mempool transaction, a connected or disconnected block, a
// rebroadcast verdict, an authored transaction, a send result, a user
// removal). Effect is what the shell must do about it (record a row,
// invalidate a branch, delete a branch, unmine a block range, watch
// outpoints, publish a transaction, reject a request).
//
// The core never reads a store, a clock or a backend. Every fact a decision
// needs is either in State or carried by the Event. The shell may run Step
// on a view of the state that holds only the rows a decision reads (its
// read footprint); the effects are then exact, while the returned state is
// correct only on that footprint and the shell discards it.
//
// # Goose subset rules
//
// The package must stay translatable by Goose (mit-pdos/perennial, the
// commit btclean pins), so that the Go can be proved against the Lean model.
// Code in this package follows these rules:
//
//   - Only concrete types: structs, slices, bool, uint64 and named integer
//     types over uint64. No interfaces, no type parameters, no function
//     values and no closures.
//   - Sum types are tagged structs: a Kind field plus the fields of every
//     variant, as Event and Effect do. No sealed interfaces and no type
//     switches.
//   - No maps. Lookups are linear scans over slices, in the order the Lean
//     model uses, so that "first match" means the same thing on both sides.
//   - No goroutines, channels, select, defer, panics, reflection, unsafe,
//     package-level mutable state or init functions.
//   - Loops are plain three-clause or range loops over slices. Recursion is
//     allowed only where the Lean definition recurses on explicit fuel, and
//     then it carries the same fuel argument.
//   - Functions do not mutate their arguments. A write that changes rows
//     returns a fresh State whose Rows slice shares no backing array with
//     its input, and a no-op write returns its input, so the caller can keep
//     the old state (the DST compares before and after).
//   - Errors are values: StoreErr is a plain enum, never the error
//     interface. The shell maps it to the db sentinels.
//   - Imports are limited to nothing at all. Logging, formatting and the
//     standard library stay in the shell and in tests.
//
// A test in this package (TestGooseSubset) checks the mechanical rules on
// the package's source, so a violation fails `go test` before it fails the
// Goose translation.
package txgraph
