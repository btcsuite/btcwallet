import Formal.Wallet.Import
import Formal.Wallet.Vectors
import Formal.Wallet.Anchor
/-!
# Axiom audit for the wallet lane

`lake build` prints the axioms of every headline wallet theorem listed
below. The output must show only `propext`, `Classical.choice` and
`Quot.sound`, never `sorryAx` (a hole) or `Lean.ofReduceBool`
(`native_decide`, which trusts the compiler). Importing `Import`, `Vectors` and
`Anchor` pulls in every other wallet module, so this file is the one place to look. Helper
lemmas are covered through the theorems that use them. -/
open Formal.Wallet Formal.Wallet.Scenarios

-- The invariant and safety.
#print axioms run_inv
#print axioms runD_inv
#print axioms runD_safe
#print axioms Inv.utxos_safe
#print axioms Inv.spendable_safe
#print axioms Inv0.utxos_safe
#print axioms Inv.ownedLive_of_closed

-- The #1631 verdict.
#print axioms verdict_dead
#print axioms verdict_complete
#print axioms rebroadcast_inv
#print axioms heal_on_confirm
#print axioms invalidate_then_confirm

-- Balance and reorgs.
#print axioms balance_eq_of_agrees
#print axioms specUtxos_nodup
#print axioms Inv0.utxos_nodup
#print axioms disconnect_keeps_status
#print axioms invalidParent_refuses
#print axioms confirmedConflict_refuses

-- Store errors.
#print axioms recordUnmined_swallow
#print axioms recordMined_ok

-- Confirmed coins are exact.
#print axioms confirmed_exact
#print axioms blockErr_none

-- The wallet's own transactions.
#print axioms no_self_double_spend
#print axioms rbf_bounds

-- Interleaving.
#print axioms stale_verdict_inv
#print axioms record_known_noop

-- The derive-or-store experiment.
#print axioms runV_master
#print axioms derive_dead
#print axioms revive_fails_child
#print axioms verdict_death_stays_stale
#print axioms derive_keeps_dead_rows_unmined

-- The kvdb import.
#print axioms import_inv0
#print axioms import_inv
#print axioms import_ok
#print axioms import_confirmed_exact
#print axioms import_confirmedCoins
#print axioms utxos_eq_utxosKvdb
#print axioms import_utxos
#print axioms import_safe
#print axioms import_keeps_1620
#print axioms import_hides_dead_loser
#print axioms import_keeps_orphan_child
#print axioms import_rejects_double_spend

-- The anchor invariant.
#print axioms anchored_prune
#print axioms prune_of_anchored
#print axioms Store.utxos_prune
#print axioms Store.spendable_prune
#print axioms Store.balance_prune
#print axioms Store.mem_branchArm_prune
#print axioms watched_of_anchored
#print axioms delivered_of_anchored
#print axioms Inv.prune
#print axioms XInv.prune
#print axioms runDA_inv
#print axioms runDA_safe
#print axioms runDA_watched
#print axioms confirmedA_exact
#print axioms blockErrA_none
#print axioms runMBA_anchored
#print axioms runMBA_watched
#print axioms d1_raw_strands_competitor
#print axioms d1_raw_late_notice_strands_competitor
#print axioms d1_anchored_no_stale
#print axioms d1_anchored_keeps_live_competitor
#print axioms d1_anchored_late_notice

-- Scenarios (kernel evaluation).
#print axioms replaced_payment_confirms_master_phantom
#print axioms replacement_first_every_rule_overselects
#print axioms rbf_cascade_grows_only_1632
#print axioms payment_parent_dies_all_overstate
#print axioms recorded_parent_guard_keeps_phantom
#print axioms replacement_disconnected_revived_spend_phantom
#print axioms late_notice_unseen_killer_both_phantom
#print axioms double_spend_block_tx_rejected
#print axioms missed_disconnect_stalls_block_path
#print axioms authored_change_not_coin_fails
#print axioms claim_release_sound_fails_on_user_remove
#print axioms own_bump_replaces_only_its_branch
#print axioms eventually_released_fails_unconfirmed_parent
#print axioms stale_verdict_after_disconnect_fails_live_payment
