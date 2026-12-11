# Lean proofs: tx-build vsize, fee and dust (btcwallet v0.18.1 → v0.19.0)

Checks audit `.notes/audit/02-txbuild-utxo-lease-psbt.md` F7 and E7/E8
against transcriptions of the Go code. Lean 4.36.0, no Mathlib.

Build (from this directory):

```
lake build
```

Result: `Build completed successfully (22 jobs)`, no warnings, no `sorry`.
`Formal/Axioms.lean` prints the axioms of every headline theorem; only
`propext`, `Quot.sound` and (for `fee_covers_actual`) `Classical.choice`
appear. The counterexamples use no axioms at all. `CE1` uses
`decide +kernel` (kernel evaluation, no `native_decide`).

Paths: NEW = repo root `wallet/...`, OLD = `.worktrees/old-v0181/wallet/...`,
lnd = `lnd-walletdiff-new/...`, btcd = `btcd@v0.26.0` (both versions).

## Lean definition ↔ Go source

| Lean | Go |
|---|---|
| `varIntSize` | btcd `wire.VarIntSerializeSize` |
| `txOutSize` | btcd `wire.TxOut.SerializeSize` |
| `sumOutputSerializeSizes` | NEW/OLD `txsizes/size.go:171` |
| `RedeemP2PKHInputSize` … `RedeemP2TRInputWitnessWeight` | `txsizes/size.go:14-168` (identical in OLD) |
| `estimateNew` | NEW `txsizes/size.go:216-272` |
| `estimateOld` | OLD `txsizes/size.go:203-245` |
| `witnessWeightNew` / `witnessWeightOld` | NEW `size.go:259-266` / OLD `size.go:231-243` |
| `ActualTx`, `weight`, `vsize` | BIP 141/144 serialization (comment in `Actual.lean`) |
| `ActualTx.ChangeFits` | NEW `txauthor/author.go:433` (`Complete` checks script info); OLD contract `author.go:85-86` |
| `lndWeight` | lnd `input/size.go:1137-1148` plus `Add*Input`/`AddTxOutput` (604, 611, 991-1000, 1053-1060, 1076-1081) |
| `checkedFee` | NEW `txauthor/amounts.go:159-193` (`CheckedFeeForSerializeSize`) |
| `feeForSerializeSizeOld` | OLD `txrules/rules.go:57-69` |
| `satPerKVByteVal` | NEW `pkg/btcunit/rates.go:270-284, 292-294, 152-156, 88-110`; `txsize.go:85-87` |
| `4 * kw` | lnd `lnwallet/chainfee/rates.go:95-97` → `btcwallet.go:1311`, `psbt.go:95` |
| `getDustThreshold`, `isDustOld` | btcd `mempool/policy.go:235-307, 314-332`; OLD `txrules/rules.go:24-31`; OLD `author.go:154-155` |
| `isDustChangeNew` | NEW `txauthor/author.go:482-506`, used at `:416-419` |
| `ChangeType.info` | NEW `waddrmgr/addr_type.go:291-329`, `wallet/tx_creator.go:583-601`; OLD `createtx.go:468-476` |

Integer modeling: sizes and counts are `Nat`. Go `int` is 64-bit, and
`estimateNew_lt_int64` shows the estimate stays below 2^63 for up to 2^32
inputs and 2^40 output bytes. Fee and dust arithmetic is `Int` with explicit
int64 two's-complement wrap (`wrapInt64`). Go's signed `/` is modeled as
`Int.tdiv`, and `big.Int.Div` as Euclidean `/`.

## Theorems

### Claim 1: vsize upper bound (`UpperBound.lean`)

- `upper_bound_new`: for every count of P2PKH, P2TR key-path, P2WPKH and
  P2SH-P2WPKH inputs (the four classes `countInputTypes` maps prevouts to),
  every per-input signature length up to the consensus maximum (ECDSA ≤ 73
  including the sighash byte, so high-S too; Schnorr ≤ 65), every output set,
  and change kept or dropped with `ChangeFits`, we have
  `actual vsize ≤ estimateNew`. **NEW is an upper bound, and F7 is
  confirmed.**
- `upper_bound_new_slack`: with low-S ECDSA (≤ 72),
  `4·vsize + 4·nP2PKH ≤ 4·estimateNew + 3`.
- `upper_bound_old`: OLD is an upper bound only under two extra hypotheses,
  low-S ECDSA and "change does not widen the output-count compact int". Both
  are necessary (CE1, CE2).
- `new_old_difference` gives the exact identity:
  `estOld + vi(nOut+chg) + ⌈Wnew/4⌉ = estNew + vi(len txOuts) + ⌈Wold/4⌉`, with
  `Wnew = 2 + nP2PKH + Σ` and `Wold = 2 + vi(nWitIns) + Σ`.
- `f7_new_within_one_of_old`: with no P2PKH inputs, at most 65535 witness
  inputs, and no output compact-int boundary,
  `estNew ≤ estOld ≤ estNew + 1`. That is the audit's "≤ 1 vB lower" claim,
  stated exactly.
- `new_le_old_plus`: with P2PKH inputs, NEW can be larger than OLD, by at
  most `⌈nP2PKH/4⌉ + 8`.
- `estimateNew_eq_lnd` (`Lnd.lean`): NEW equals lnd's
  `TxWeightEstimator.VSize()` exactly, with taproot sized for an explicit
  sighash. `lnd_default_sighash_le_new` shows lnd's default-sighash estimate
  is ≤ NEW.

### Claim 2: fee (`Fee.lean`)

- `overflow_check_exact`: the overflow test at `amounts.go:178` passes iff
  `rate·size < 2^63`.
- `checkedFee_spec` and `fee_new_eq_old`: on the no-overflow domain, NEW's
  fee is `max-floor(rate·size/1000)` (or `rate` when that is 0), and it equals
  OLD's whenever NEW succeeds. Where NEW reports out of range, OLD clamps to
  MaxSatoshi.
- `fee_domain_no_overflow`: for every rate the builder admits
  (≤ `DefaultMaxFeeRate` = 1,000,000 sat/kvB, `tx_creator.go:118, :485`) and
  every size ≤ 2^40, the computation never errors.
- `val_exact`: `NewSatPerKVByte(x).Val() = x` whenever `x·1000` fits in
  int64. E7 holds on that domain.
- `fee_covers_actual`: for a lnd rate of `kw` sat/kw, the NEW fee for
  `estimateNew + extra` satisfies
  `fee ≥ ⌊kw·actualWeight/1000⌋` and `fee ≥ ⌊4kw·actualVSize/1000⌋`
  for every actual tx under `upper_bound_new`'s hypotheses. **There is no
  underpayment at floor rounding**, which is the rounding lnd itself uses
  (`SatPerKWeight.FeeForWeight`).

### Claim 3: dust (`Dust.lean`)

- `dust_new_eq_old`: `isDustChange` (NEW) equals OLD's
  `IsDustOutput → mempool.IsDust` for every amount, script size, witness flag
  and relay fee. The int64 wrap is modeled the same way on both sides.
- `dust_no_wrap`: `amount·1000` does not wrap for any amount ≤ MaxSatoshi.
- `dust_limits`: at 1000 sat/kvB the smallest non-dust change is P2PKH 546,
  NP2WPKH 540, P2WPKH 294, P2WSH 330 and P2TR 330. Both sides of each
  boundary are checked.
- Assumption (not arithmetic): wallet change scripts are never NullData or
  unspendable, and the address-type witness flag matches
  `IsWitnessProgram` of the derived script. NEW's `Complete` enforces the
  second point for kept change.

## Counterexamples (`Counterexamples.lean`)

- **CE1 (OLD bug, fixed in NEW).** One P2TR input, 252 P2WPKH outputs, and
  P2TR change kept as the 253rd output. Actual vsize is 7925 (64-byte sig) or
  7926 (65-byte), OLD estimates 7924, and NEW estimates 7926. At 1 sat/vB, OLD
  pays 7924 sat for ≥ 7925 vB.
- **CE2 (OLD needs low-S).** Five P2PKH inputs with 73-byte sigs and one P2TR
  input. Actual vsize is 846, OLD gives 845 and NEW gives 846. This cannot
  happen with btcec, which always signs low-S.
- **CE3 (`rate × weight / 1000` is not met exactly).** 253 sat/kw, two P2TR
  inputs with 64-byte sigs, and one P2WPKH output. NEW estimates 157 vB and
  charges 158 sat. Actual weight is 626, so `253·626/1000 = 158.378`. The
  shortfall is under 1 sat and comes from truncating division, the same
  rounding as OLD and lnd. OLD estimates 158 vB here and charges 159, so this
  is F7 showing up in the fee.
- **CE4 (int64 wrap in `NewSatPerKVByte`).** `Val(18446744073709553) = 1` and
  `Val(18446744073710000) = 448`. The wrap happens before the
  `DefaultMaxFeeRate` check, so an absurd requested rate (lnd
  `sat_per_vbyte = 18446744073710`, which has no cap in
  `lnrpc/rpc_utils.go:273`) is silently turned into a tiny one. Low severity:
  it needs garbage user input.
- **CE5 (`ChangeFits` is necessary).** In legacy `NewUnsignedTransaction`,
  `ScriptSize = 0` with an empty kept change script gives actual vsize 108
  against an estimate of 100. OLD behaves the same. lnd does not use this
  path in NEW.

## Scope not covered

The proofs assume compressed pubkeys only. The estimator treats every
non-P2SH, non-P2WPKH, non-P2TR prevout as P2PKH and every P2SH prevout as
nested P2WPKH. An imported P2WSH or script-path UTXO would be misestimated in
both versions, apart from the `witnessSizes` bound for taproot. That bound
(`extra`) appears in `fee_covers_actual` only as an additive term and is not
checked against real script witnesses.

# Wallet transaction graph (`Formal/Wallet/`)

A sequential, executable model of what the wallet watches and records, and of
the spendable set that results, checked against an ideal spec. Work in
progress; this section grows with the model.

## Layers

| Lean | Stands for |
|---|---|
| `Tx`, `OutPoint`, `TxOut` (`Basic.lean`) | `wire.MsgTx` reduced to txid, prevouts and outputs |
| `World` (`Spec.lean`) | canonical chain (flattened) plus every tx the backend accepted to its mempool |
| `World.live` | "can still confirm": not spent against by a chain tx, and every parent live |
| `World.specSpendable` | the ideal minconf-0 selection and balance set |
| `Store`, `Row`, `Status` (`Store.lean`) | sqlite `transactions` + `tx_inputs` + `utxos` (migrations 000006, 000007) |
| `Store.eligible` / `badAncF` | `eligible_transactions`, `000006_transactions.up.sql:208` |
| `Store.conflictAffected` | `conflict_affected_transactions`, `000006:264` (`HasConflictingTx`) |
| `Store.utxos`, `Store.spendable`, `Store.balance` | `LoadUtxoCacheRows` and `Balance`, `queries/utxos.sql:70, :158`; selection skips `HasConflictingTx` (`wallet/tx_creator.go:1676`) |
| `Store.creditArm` | `outputs_to_watch`, `000007_utxos.up.sql:82` |
| `Store.foreignArm` | #1632's `UNION ALL` arm, `queries/addresses.sql:431`, `queries/utxos.sql:333` (branch `unmined-input-watch`) |
| `Store.recordUnmined` | `ApplyBatchTxWithOps` with no block; `validateCreateTxInputs` (`txstore_common.go:1297`) via `GetTxInputValidity` (`queries/tx_inputs.sql:43`) |
| `Store.recordMined` | `ApplyBatchTxWithOps` with a block; reuse of unmined rows (`checkReuseCreateTx`, `:1057`) then `handleTxConflicts` (`:1247`, `ListConflictingTransactions` `tx_inputs.sql:23`) |
| `Store.invalidate` | `InvalidateUnminedTx` (#1631) |
| `relevant` (`Run.lean`) | `chain/bitcoind_client.go:1363` `filterTx`: pays a watched script or spends a watched outpoint |
| `Sys.step` | the syncer recording every delivered tx (`wallet/wallet_syncer.go:1243` `applyStoreTxBatch`) |

Watch rules (`WatchRule`): `creditsOnly` (master), `allUnmined` (#1632),
`ownedOnly` (depth 1: unmined rows that pay an owned script or spend a
credit), `ownedBranch` (owned unmined rows and their unmined recorded
ancestors), `ownedBranchConflicts` (`ownedBranch` plus direct conflicters of
an owned branch).

## Ordering assumptions (for the TLA+ lane)

* Events are applied one at a time (`Sys.stepD`); there is no interleaving
  of a delivery with a store write. Every invariant and safety theorem below
  relies on this.
* Delivery is a parameter `D : Sys → Tx → Bool` evaluated against the store
  as it is just before the transaction is applied. The theorems assume only
  `BranchDelivery`: `D` delivers every transaction relevant to the
  owned-branch watch set of that store (any superset, including a stale
  superset, satisfies this). The mempool step needs only `CreditDelivery`.
* Within a block the transactions are applied in block order, each against
  the store the previous one produced.
* World validity is enforced at ingest: `World.acceptsMempool` (fresh id,
  inputs refer to existing outputs with smaller ids, the tx is live) and
  `World.acceptsBlockTx` (not yet confirmed, the same tx as any seen tx with
  its id, every input confirmed and unspent on the chain). Invalid events are
  no-ops.

## Scenario theorems (`Scenarios.lean`, all by `decide`)

* `replaced_payment_confirms_master_phantom`: #1620 on master, the store keeps `2:0` spendable after
  the replacement confirms, the spec has nothing.
* `replaced_payment_confirms_input_watch_exact`, `replacement_in_mempool_master_overselects`.
* `rbf_cascade_grows_only_1632`, `rbf_cascade_20_hops`: under #1632 each RBF hop
  `c i = {B(i-1), B i}` is recorded and extends the watch set (21 rows and 22
  watched outpoints after 20 hops); depth 1 and owned branches stay at 2 rows,
  owned branches plus conflicters at 3.
* `conflicter_dies_by_other_input_depth1_understates`, `conflicter_dies_by_other_input_verdict_heals`: a direct
  conflicter that dies through its other input keeps the payment contested
  under depth 1 and owned branches (understates); #1632 and owned branches
  plus conflicters are exact.
* `two_hop_residue_all_exact`: the `tx2{O,P}, tx3{P,R}, tx4{R,S}` residue matches the
  spec under every input-watching rule.
* `conflicter_parent_dies_all_understate`: the conflicter dies through a foreign unconfirmed
  parent; every rule understates.
* `payment_parent_dies_all_overstate`: the payment dies through a foreign unconfirmed parent;
  every rule overstates; only #1631 heals it.
* `owned_parent_dies_depth1_overstates`, `owned_parent_dies_verdict_on_parent_heals`: depth 1 overstates when an
  owned row's recorded non-owned parent dies through an unwatched input.
* `unrecorded_parent_dies_owned_branch_overstates`: owned branches are not
  equivalent to #1632 in general; #1632 records an unrecorded foreign parent
  of an owned row only because it happens to spend a watched outpoint.
* `parent_dropped_verdict_fails_payment_then_confirm_heals`: a missing-inputs verdict on a row
  whose parent is still live (an orphan) makes #1631 drop a coin that later
  confirms; the confirmation heals it.
* `payer_rbf_chain_grows_all_rules_equally`: a chain of 20 self-payments grows every
  input-watching rule equally (20 rows, 41 outpoints), so growth alone does
  not separate the rules.
* `rbf_cascade_confirms_1632_keeps_foreign_rows`: after the last RBF hop confirms,
  #1632 keeps the foreign rows `c1..c(n-2)` eligible (ids 11 to 16) while
  owned branches keep only the payment and the last hop; both views agree
  with the spec.
* `double_spend_block_tx_rejected`: a block tx that spends a confirmed coin a
  second time is rejected at ingest.

## Invariant and safety theorems

Files: `Facts.lean` (unfolding and stability lemmas), `WorldInv.lean` (world
validity `WInv`, preserved by both ingest steps), `StoreInv.lean` (`Inv0`,
`Inv`), `MempoolStep.lean`, `Weakens.lean` (store writes that only demote
statuses or confirm rows), `BlockStep.lean` (`handleConflicts` as a row map),
`BlockInv.lean`, `Safety.lean`. All proved, no `sorry`, standard axioms only
(`propext`, `Classical.choice`, `Quot.sound`).

`Inv0 owned w s` holds that the world is valid; every row is a world tx; ids
are unique; a confirmed row is on the chain and Published; a row with a
non-live status is dead in the spec; every live seen payment is a row
(`recorded`); every confirmed payment and every confirmed spend of a wallet
coin is a confirmed row (confirmed completeness, `ccPay`, `ccSpend`); every
live unconfirmed spend of a wallet coin is a row (`mpSpend`). `Inv` adds
watch sufficiency (`main`): no eligible unmined row on an owned branch has a
confirmed competitor.

* `mempoolStepD_inv`: a valid mempool tx preserves `Inv` under any
  `CreditDelivery`.
* `blockTxStepD_inv`: a valid block tx preserves `Inv` under any
  `BranchDelivery`. Cases: not delivered (`blockTx_not_delivered`), an
  existing unmined row is confirmed (`confirm_existing`), a new confirmed row
  is pushed (`confirm_new`); both then go through `handleConflicts_inv`.
  A confirmed existing row or a confirmed conflict is ruled out by ingest
  validity.
* `stepD_inv`, `runD_inv`, `run_inv`: every trace of mempool, block and drop
  events preserves `Inv`, under every delivery covering owned branches; in
  particular under `ownedBranch`, `allUnmined` and `ownedBranchConflicts`.
* `Inv0.not_spent`: a coin the store lists as unclaimed is unspent in the
  spec (no rule hypothesis beyond `Inv0`).
* `Inv.live_of_branch`: with `Closed` (every unconfirmed parent of an
  eligible unmined row is a row), every eligible unmined owned-branch row is
  live in the spec.
* `Inv.utxos_safe`, `Inv.spendable_safe`, `runD_safe`: under `Inv` and
  `Closed`, `store.utxos ⊆ world.specUtxos` and `store.spendable ⊆
  world.specUtxos`. The target is `specUtxos`, not `specSpendable`: the trace
  `[.block [fund 0], .mempool tx2, .mempool tx1]` makes every rule overstate
  `specSpendable`, because the spec's contest check reads the full mempool
  history.

`Closed` is a hypothesis, not a consequence: U2 and the orphan scenario
violate it (a recorded child of an unrecorded foreign parent). It is the
condition under which #1631's invalidation is not needed.

## Open items

See `formal/README.md` for the full list. In short:

* `PoolOk` and `ParentsPooled`, the hypotheses behind #1631's soundness
  (`Formal/Wallet/Rebroadcast.lean`), are assumed, not shown to hold after
  the steps.
* `Closed` is not reached by an invalidate pass in general
  (`recorded_parent_guard_keeps_phantom`); the safety theorem factors
  through `OwnedLive` instead.
* Reorgs are covered by traces (`Formal/Wallet/Reorg.lean`), not by a
  general convergence theorem, and `Inv0.dead` does not survive a
  disconnect.
* `creditsOnly` (master's rule) has no run-level theorem; the kvdb
  refinement models the insert and coin view but not hard delete.
* The JSON vectors exist (`scripts/EmitWalletVectors.lean`); the Go
  conformance test that consumes them, the mathlib pin, the `GoProof`
  library and the Goose kernel signatures are not done.
