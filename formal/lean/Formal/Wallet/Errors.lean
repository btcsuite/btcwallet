import Formal.Wallet.Reorg
/-!
# 18. Store errors: which writes can fail, and on which path

`Store` gave each write an `Except`-valued transcription (`recordUnminedE`,
`recordMinedE`, `removeE`) next to the plain one the step function uses.
This file relates the two and asks the question the error paths raise. On
the mempool path an error is swallowed (`isStaleMempoolTxErr`,
`wallet/wallet_syncer.go:2643`), so the plain write is exactly the
swallowed form (`recordUnmined_swallow`). On the block path an error aborts
the batch and the syncer retries the same block forever, so an error there
is a permanent stall. `recordMined_ok` shows it cannot happen in a
reachable state: whenever the confirmed rows are on the chain (`Inv0.conf`)
and the block transaction is valid, the block write succeeds, with the
result the plain write computes. The stall needs a store whose confirmed
rows have left the chain, which only a disconnect the store never applied
produces; `Scenarios`, section 8, has that trace.
-/
namespace Formal.Wallet
open World Store

variable {w : World} {s : Store}

/-! ## The mempool path swallows

`recordUnmined` keeps the old store exactly when `recordUnminedE` fails,
and otherwise agrees with it. -/

/-- The plain unconfirmed write is the swallowed `Except` write. -/
theorem recordUnmined_swallow (t : Tx) :
    s.recordUnmined t = s.swallow (s.recordUnminedE t) := by
  unfold recordUnmined recordUnminedE validate
  cases hf : s.find t.id with
  | some r =>
    simp only
    by_cases hb : (r.block.isSome || !r.status.isLive) = true
    · simp [hb, swallow]
    · simp only [hb, Bool.false_eq_true, ite_false]
      cases s.invalidParent t <;> cases s.confirmedConflict t <;> rfl
  | none =>
    simp only
    cases s.invalidParent t <;> cases s.confirmedConflict t <;> rfl

/-! ## The block path never fails in a reachable state

A valid block transaction spends only confirmed outputs that no chain
transaction spends. A confirmed row is a chain transaction, so it cannot
share an input with the block transaction, and the transaction cannot
already have a confirmed row. Both error branches of `recordMinedE` are
therefore unreachable, and the reuse-path replay of
`validateCreateTxInputs` that the plain `recordMined` omits never fires. -/

/-- No confirmed row conflicts a valid block transaction. -/
theorem no_confirmed_conflict
    (hconf : ∀ r ∈ s.rows, r.block.isSome = true → r.tx ∈ w.chain)
    {c : Tx} (ha : w.acceptsBlockTx c = true) : s.confirmedConflict c = false := by
  have ⟨_, _, _, hins⟩ := (acceptsBlockTx_iff w c).mp ha
  simp only [confirmedConflict, List.any_eq_false, Bool.and_eq_true, not_and,
    Bool.not_eq_true]
  intro o ho hb
  cases hcf : o.tx.conflicts c with
  | false => rfl
  | true =>
    obtain ⟨_, op, hop, hop'⟩ := (Tx.conflicts_iff o.tx c).mp hcf
    exact absurd hop ((hins op hop').2 o.tx (hconf o ho hb))

/-- The confirm-in-place store has no confirmed conflict with `c` either:
its newly confirmed rows carry `c`'s own id. -/
theorem no_confirmed_conflict_confirmInPlace
    (hconf : ∀ r ∈ s.rows, r.block.isSome = true → r.tx ∈ w.chain)
    {c : Tx} (ha : w.acceptsBlockTx c = true) (h : Nat) :
    (s.confirmInPlace c h).confirmedConflict c = false := by
  have hno := no_confirmed_conflict hconf ha
  simp only [confirmedConflict, List.any_eq_false, Bool.and_eq_true, not_and,
    Bool.not_eq_true] at hno ⊢
  simp only [confirmInPlace, List.mem_map]
  rintro o ⟨x, hx, rfl⟩
  by_cases hid : x.tx.id = c.id
  · intro _
    simp [hid, Tx.conflicts]
  · simp only [beq_iff_eq, hid, ite_false]
    exact hno x hx

/-- `recordMined_ok`: in a state whose confirmed rows are on the chain, a
valid block transaction is recorded without error, and the result is the
plain write's. -/
theorem recordMined_ok
    (hconf : ∀ r ∈ s.rows, r.block.isSome = true → r.tx ∈ w.chain)
    {c : Tx} (ha : w.acceptsBlockTx c = true) (h : Nat) :
    s.recordMinedE c h = .ok (s.recordMined c h) := by
  have hnc := (acceptsBlockTx_iff w c).mp ha |>.1
  unfold recordMinedE recordMined validate
  cases hf : s.find c.id with
  | some r =>
    have ⟨hr, hrid⟩ := Store.find_spec hf
    cases hb : r.block with
    | some k =>
      have hrc := hconf r hr (by simp [hb])
      have : w.confirmed c.id = true := (confirmed_iff w c.id).mpr ⟨r.tx, hrc, hrid⟩
      rw [hnc] at this; cases this
    | none =>
      have := no_confirmed_conflict_confirmInPlace hconf ha h
      simp only [hb, Option.isSome_none, Bool.false_eq_true, ite_false, this]
      rfl
  | none =>
    simp [no_confirmed_conflict hconf ha, Except.map]

/-- The block step of an invariant state never takes an error branch: the
`Except` write the syncer runs succeeds whenever the step delivers. -/
theorem Inv0.recordMined_ok {owned : List Script} (hI : Inv0 owned w s)
    {c : Tx} (ha : w.acceptsBlockTx c = true) (h : Nat) :
    s.recordMinedE c h = .ok (s.recordMined c h) :=
  Formal.Wallet.recordMined_ok (fun r hr hb => (hI.conf r hr hb).1) ha h

end Formal.Wallet
