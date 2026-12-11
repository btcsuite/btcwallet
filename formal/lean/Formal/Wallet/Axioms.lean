import Formal.Wallet.Exact
import Formal.Wallet.Vectors
/-!
# Axiom audit for the wallet lane

`lake build` prints the axioms of every headline wallet theorem listed
below. The output must show only `propext`, `Classical.choice` and
`Quot.sound`, never `sorryAx` (a hole) or `Lean.ofReduceBool`
(`native_decide`, which trusts the compiler). Importing `Exact` and `Vectors`
pulls in every other wallet module, so this file is the one place to look. Helper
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
