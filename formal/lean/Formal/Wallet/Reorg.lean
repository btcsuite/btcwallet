import Formal.Wallet.Balance
/-!
# 16. Reorgs and late notices

The invariant files cover mempool, block and drop events; this file says
what a disconnect does to the store and why the invariant does not survive
it. The traces are in `Scenarios`, section 5.

A disconnect (`Store.disconnect`, standing for
`trg_disconnect_transactions_before_block_delete` in sqlite migration
`000006_transactions.up.sql`) unmines the rows of the tip block and keeps
every status (`disconnect_keeps_status`). A row that the disconnected block
had Replaced or Failed therefore stays non-live, while its transaction is
live again in the spec: the `dead` field of `Inv0` fails. Two consequences
follow, both shown by evaluation:

* A child of the revived transaction is refused at record time, because
  `has_invalid_parent` (`validateCreateTxInputs`,
  `wallet/internal/db/txstore_common.go:1297`) sees an ineligible parent
  (`invalidParent_refuses`, and
  `Scenarios.replacement_disconnected_payment_stays_replaced`). The store
  understates until the revived transaction confirms.
* A wallet coin that the revived transaction spends is listed although the
  live transaction spends it
  (`Scenarios.replacement_disconnected_revived_spend_phantom`). This is a
  phantom, the one way a reorg makes the store overstate.

Both heal when either competitor confirms: a confirmation reuses the
Replaced row, or re-mines the replacement, whose conflict pass is then a
no-op.
-/
namespace Formal.Wallet
open World Store

variable {s : Store}

/-- A disconnect changes blocks only: every row keeps its transaction and
its status. In particular a Replaced or Failed row is not revived. -/
theorem disconnect_keeps_status (h : Nat) :
    ∀ r' ∈ (s.disconnect h).rows, ∃ r ∈ s.rows, r'.tx = r.tx ∧ r'.status = r.status := by
  intro r' hr'
  simp only [Store.disconnect, List.mem_map] at hr'
  obtain ⟨r, hr, rfl⟩ := hr'
  refine ⟨r, hr, ?_, ?_⟩ <;> split <;> rfl

/-- A new transaction that spends an output of an ineligible recorded row is
refused: `has_invalid_parent`. -/
theorem invalidParent_refuses {t : Tx} {op : OutPoint} {p : Row} (hop : op ∈ t.ins)
    (hp : s.find op.txid = some p) (he : s.eligible p = false) (hf : s.find t.id = none) :
    s.recordUnmined t = s := by
  have hip : s.invalidParent t = true := by
    simp only [invalidParent, List.any_eq_true]
    exact ⟨op, hop, by rw [hp]; simp [he]⟩
  unfold recordUnmined
  rw [hf]
  simp [hip]

/-! ## Late notices

The SQL insert refuses a late notice exactly when the store holds a
confirmed row that conflicts it (or a recorded parent is ineligible); the
kvdb insert needs the contested input to be a confirmed wallet credit.
`Scenarios`, section 6, shows the gap between the two, and the case neither
covers, a winner that was never delivered. -/

/-- A new transaction that conflicts a recorded confirmed row is refused. -/
theorem confirmedConflict_refuses {t : Tx} (hc : s.confirmedConflict t = true)
    (hf : s.find t.id = none) : s.recordUnmined t = s := by
  unfold recordUnmined
  rw [hf]
  simp [hc]

end Formal.Wallet
