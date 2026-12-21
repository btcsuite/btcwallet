import Formal.Migration.Vectors
/-!
# Axiom audit for the migration lane

`lake build` prints the axioms of every migration theorem listed below. The
output must show only `propext`, `Classical.choice` and `Quot.sound`, never
`sorryAx` (a hole) or `Lean.ofReduceBool` (`native_decide`). Importing
`Vectors` pulls in every other migration module, so this file is the one
place to look. -/
open Formal.Migration
#print axioms dec32_enc32
#print axioms readNew_writeNew
#print axioms readLF_writeLF
#print axioms sql_roundtrip
#print axioms cross_new_sql
#print axioms cross_lf_sql
#print axioms upgrade_new_iff
#print axioms s1_counterexample
#print axioms upgrade_lf
#print axioms lf_reads_new_nil_as_zero
#print axioms lf_reads_new_some
#print axioms lf_bucket_shape
#print axioms downgrade_lf_to_new
#print axioms downgrade_lf_to_old
#print axioms downgrade_empty_marker_breaks
#print axioms store_numberless_diverges
#print axioms wallet_number_agree
#print axioms admission_diverges
#print axioms l1_psbt_path_preserved
#print axioms l1_family_differs
#print axioms d1_child_vs_account
#print axioms a6_counterexample
#print axioms a6_general
#print axioms safe_postgres
#print axioms safe_fixed
#print axioms unsafe_sqlite
#print axioms up_normal_clean
#print axioms up_fresh
#print axioms kvdbGate_same
#print axioms mapAccount_facts
#print axioms mapAccount_total
#print axioms mapAccount_drops
#print axioms s1_migration
#print axioms mapTx_history
#print axioms kv_label_fits_sql
#print axioms sql_label_not_kv
#print axioms downgrade_status_pending_differs
#print axioms mapCredits_utxos
#print axioms mapCredits_balance
#print axioms mapLeases_observable
#print axioms import_idempotent
#print axioms resume_rerun
#print axioms resume_from_cursor
