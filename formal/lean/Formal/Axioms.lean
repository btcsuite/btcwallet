import Formal.Counterexamples
import Formal.Lnd
/-!
# Axiom audit for the transaction-building lane

`lake build` prints the axioms each headline theorem of `UpperBound`, `Lnd`,
`Fee`, `Dust` and `Counterexamples` depends on. The output must show only
`propext`, `Classical.choice` and `Quot.sound`. A `sorryAx` in the list means
a proof has a hole, and `Lean.ofReduceBool` means it relied on
`native_decide`, which trusts the compiler. Neither is allowed. The list
names the theorems a reader is asked to trust; helper lemmas are covered
through them. -/
open Formal
#print axioms upper_bound_new
#print axioms upper_bound_new_slack
#print axioms upper_bound_old
#print axioms new_old_difference
#print axioms f7_new_within_one_of_old
#print axioms new_le_old_plus
#print axioms estimateNew_eq_lnd
#print axioms lnd_default_sighash_le_new
#print axioms estimateNew_lt_int64
#print axioms overflow_check_exact
#print axioms fee_new_eq_old
#print axioms fee_domain_no_overflow
#print axioms val_exact
#print axioms fee_covers_actual
#print axioms dust_new_eq_old
#print axioms dust_no_wrap
#print axioms dust_limits
#print axioms ce1_old_underestimates
#print axioms ce1_old_fee_below_rate
#print axioms ce2_old_needs_low_s
#print axioms fee_rational_shortfall
#print axioms val_wraps
#print axioms ce5_change_size_zero
