import Formal.Wallet.MempoolStep
/-!
# 10. Store weakening

The block step writes the store twice: it confirms or inserts the row of the
block transaction, then demotes that transaction's competitors. Neither
write may create a new eligible row on an owned branch, except the newly
confirmed one. This file captures that once, so `BlockStep` and
`BlockInv` (next) and the rebroadcast proof in `Rebroadcast` can transfer
watch sufficiency back to the earlier store instead of re-proving it.

A store write that only demotes statuses, confirms the rows of a given set
of ids (`newConf`), and possibly adds confirmed rows for those ids, can only
shrink eligibility, owned branches and ancestor walks, except through a newly
confirmed row. `Weakens` captures such a write; the lemmas transfer
eligibility and owned-branch membership back to the earlier store.
-/
namespace Formal.Wallet
open World Store

namespace Store

/-- Map every row. -/
def mapRows (s : Store) (f : Row → Row) : Store := ⟨s.rows.map f⟩

theorem find_mapRows (s : Store) (f : Row → Row) (hf : ∀ r, (f r).tx = r.tx) (id : Nat) :
    (s.mapRows f).find id = (s.find id).map f := by
  unfold find mapRows
  rw [List.find?_map]
  have : ((fun r : Row => r.tx.id == id) ∘ f) = (fun r => r.tx.id == id) := by
    funext r; simp [hf r]
  rw [this]

/-- A map that keeps transactions keeps row ids distinct. -/
theorem rowIds_mapRows {s : Store} {f : Row → Row} (hf : ∀ r, (f r).tx = r.tx)
    (h : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    (s.mapRows f).rows.Pairwise fun a b => a.tx.id ≠ b.tx.id := by
  unfold mapRows
  refine List.pairwise_map.mpr (h.imp ?_)
  intro a b hab
  rw [hf, hf]; exact hab

theorem setStatus_eq (s : Store) (ids : List Nat) (st : Status) :
    s.setStatus ids st =
      s.mapRows fun r => if ids.contains r.tx.id then { r with status := st } else r := rfl

end Store

/-! ## The weakening relation

`fwd` and `bwd` relate rows by id; `newConfirmed` and `newNotBad` say a
newly confirmed id was confirmed by the write and was not bad before it (a
bad row turning confirmed would make its descendants eligible again, and
the proof would have nothing to transfer back to); `owns` says ownership
does not appear from nowhere. -/

/-- `s'` is a weakening of `s`, where only ids satisfying `newConf` may become
confirmed or new. -/
structure Weakens (owned : List Script) (newConf : Nat → Prop) (s s' : Store) : Prop where
  fwd : ∀ id a, s.find id = some a → ∃ a', s'.find id = some a' ∧ a'.tx = a.tx ∧
    (a.status.isLive = false → a'.status.isLive = false) ∧
    (a.block.isSome = true → a'.block.isSome = true) ∧
    (a'.block.isSome = true → a.block = none → newConf id)
  bwd : ∀ id a', s'.find id = some a' → (∃ a, s.find id = some a) ∨ newConf id
  newConfirmed : ∀ id a', newConf id → s'.find id = some a' → a'.block.isSome = true
  newNotBad : ∀ id a, newConf id → s.find id = some a → a.block = none → s.bad a = false
  owns : ∀ id a a', s.find id = some a → s'.find id = some a' →
    s'.ownsSomething owned a' = true → s.ownsSomething owned a = true

/-! ## Transfer lemmas

Badness only grows (`bad_mono`), so an eligible unmined row of `s'` was an
eligible unmined row of `s` (`eligible_mono`), its unmined ancestors were
ancestors in `s` (`unminedAnc_mono`), and a row on an owned branch of `s'`
was on one in `s` (`onOwnedBranch_mono`). -/

section
variable {owned : List Script} {newConf : Nat → Prop} {s s' : Store}
  (hW : Weakens owned newConf s s') (ho : s.Ordered) (ho' : s'.Ordered)
  (hu : ∀ a ∈ s.rows, ∀ b ∈ s.rows, a.tx.id = b.tx.id → a = b)

include hW in
/-- The row of an unmined `s'` row in `s` is unmined, with a live status if
the `s'` row has one. -/
theorem Weakens.back (id : Nat) (a' : Row) (ha' : s'.find id = some a')
    (hb' : a'.block = none) : ∃ a, s.find id = some a ∧ a.tx = a'.tx ∧ a.block = none ∧
      (a'.status.isLive = true → a.status.isLive = true) := by
  rcases hW.bwd id a' ha' with ⟨a, ha⟩ | hn
  · obtain ⟨a'', ha'', htx, hst, hbk, _⟩ := hW.fwd id a ha
    rw [ha'] at ha''
    cases ha''
    refine ⟨a, ha, htx.symm, ?_, ?_⟩
    · cases hab : a.block with
      | none => rfl
      | some _ => have := hbk (by simp [hab]); rw [hb'] at this; cases this
    · intro hl
      cases has : a.status.isLive with
      | true => rfl
      | false => rw [hst has] at hl; cases hl
  · have := hW.newConfirmed id a' hn ha'
    rw [hb'] at this; cases this

include hW ho ho' hu in
/-- Badness only grows. -/
theorem Weakens.bad_mono :
    ∀ k, ∀ a ∈ s.rows, a.tx.id < k → s.bad a = true →
      ∀ a', s'.find a.tx.id = some a' → s'.bad a' = true := by
  intro k
  induction k with
  | zero => intro a _ hk; omega
  | succ k ih =>
    intro a ha hk hbad a' ha'
    have hfa := find_of_mem hu ha
    have hbad0 := hbad
    obtain ⟨a'', ha'', htx, hst, hbk, hnew⟩ := hW.fwd a.tx.id a hfa
    rw [ha'] at ha''
    cases ha''
    have ha'm := (Store.find_spec ha').1
    rw [bad_unfold s ho a (ho a ha)] at hbad
    rw [bad_unfold s' ho' a' (ho' a' ha'm)]
    simp only [Bool.or_eq_true, Bool.not_eq_true', Bool.and_eq_true, Option.isNone_iff_eq_none,
      List.any_eq_true] at hbad ⊢
    rcases hbad with hs | ⟨hb, hrest⟩
    · exact Or.inl (hst hs)
    · have hb' : a'.block = none := by
        cases hab : a'.block with
        | none => rfl
        | some _ =>
          have hn := hnew (by simp [hab]) hb
          have hnb := hW.newNotBad a.tx.id a hn hfa hb
          rw [hnb] at hbad0; cases hbad0
      right
      refine ⟨hb', ?_⟩
      rcases hrest with hcc | ⟨op, hop, hp⟩
      · left
        obtain ⟨o, hom, hob, hoc⟩ := (confirmedConflict_iff s a.tx).mp hcc
        obtain ⟨o', ho'f, hotx, _, hobk, _⟩ := hW.fwd o.tx.id o (find_of_mem hu hom)
        apply (confirmedConflict_iff s' a'.tx).mpr
        refine ⟨o', (Store.find_spec ho'f).1, hobk hob, ?_⟩
        rw [hotx, htx]; exact hoc
      · right
        refine ⟨op, by rw [htx]; exact hop, ?_⟩
        cases hfp : s.find op.txid with
        | none => rw [hfp] at hp; cases hp
        | some p =>
          rw [hfp] at hp
          simp only at hp
          have ⟨hpm, hpid⟩ := Store.find_spec hfp
          obtain ⟨p', hp'f, _, _, _, _⟩ := hW.fwd op.txid p hfp
          rw [hp'f]
          simp only
          have hlt := ho a ha op hop
          exact ih p hpm (by omega) hp p' (hpid ▸ hp'f)

include hW ho ho' hu in
/-- Eligibility of an unmined row only shrinks. -/
theorem Weakens.eligible_mono {a' : Row} (ha' : a' ∈ s'.rows)
    (hu' : ∀ a ∈ s'.rows, ∀ b ∈ s'.rows, a.tx.id = b.tx.id → a = b)
    (hb' : a'.block = none) (he' : s'.eligible a' = true) :
    ∃ a ∈ s.rows, a.tx = a'.tx ∧ a.block = none ∧ s.eligible a = true := by
  have hf' := find_of_mem hu' ha'
  obtain ⟨a, hfa, htx, hb, hlive⟩ := hW.back a'.tx.id a' hf' hb'
  have ham := (Store.find_spec hfa).1
  refine ⟨a, ham, htx, hb, ?_⟩
  simp only [eligible_eq, hb', Option.isSome_none, Bool.false_or, Bool.and_eq_true,
    Bool.not_eq_true'] at he'
  simp only [eligible_eq, hb, Option.isSome_none, Bool.false_or, Bool.and_eq_true,
    Bool.not_eq_true']
  refine ⟨hlive he'.1, ?_⟩
  cases hba : s.bad a with
  | false => rfl
  | true =>
    have := hW.bad_mono ho ho' hu (a.tx.id + 1) a ham (by omega) hba a'
      (by rw [htx]; exact hf')
    rw [he'.2] at this; cases this

include hW ho ho' hu in
/-- The unmined ancestor walk only shrinks, up to ids. -/
theorem Weakens.unminedAnc_mono :
    ∀ k, ∀ a ∈ s.rows, a.tx.id < k → ∀ a', s'.find a.tx.id = some a' →
      ∀ x' ∈ s'.unminedAnc a', ∃ x ∈ s.unminedAnc a, x.tx.id = x'.tx.id := by
  intro k
  induction k with
  | zero => intro a _ hk; omega
  | succ k ih =>
    intro a ha hk a' ha' x' hx'
    obtain ⟨a'', ha'', htx, _, _, _⟩ := hW.fwd a.tx.id a (find_of_mem hu ha)
    rw [ha'] at ha''
    cases ha''
    have ha'm := (Store.find_spec ha').1
    rcases (mem_unminedAnc s' ho' a' (ho' a' ha'm) x').mp hx' with hx | hx
    · subst hx
      exact ⟨a, (mem_unminedAnc s ho a (ho a ha) a).mpr (Or.inl rfl), by rw [htx]⟩
    · obtain ⟨op, hop, p', hp', hpb', hpl', hxp⟩ := hx
      obtain ⟨p, hfp, hptx, hpb, hpl⟩ := hW.back op.txid p' hp' hpb'
      have ⟨hpm, hpid⟩ := Store.find_spec hfp
      have hop0 : op ∈ a.tx.ins := by rw [← htx]; exact hop
      have hlt := ho a ha op hop0
      obtain ⟨x, hx, hxid⟩ := ih p hpm (by omega) p' (hpid ▸ hp') x' hxp
      refine ⟨x, ?_, hxid⟩
      exact (mem_unminedAnc s ho a (ho a ha) x).mpr
        (Or.inr ⟨op, hop0, p, hfp, hpb, hpl hpl', hx⟩)

include hW ho ho' hu in
/-- Owned-branch membership only shrinks. -/
theorem Weakens.onOwnedBranch_mono
    (hu' : ∀ a ∈ s'.rows, ∀ b ∈ s'.rows, a.tx.id = b.tx.id → a = b)
    {r' : Row} (hob : s'.onOwnedBranch owned r' = true) :
    ∀ r ∈ s.rows, r.tx.id = r'.tx.id → s.onOwnedBranch owned r = true := by
  intro r _ hrid
  obtain ⟨o', hoo', x', hx', hxid⟩ := (onOwnedBranch_iff s' owned r').mp hob
  obtain ⟨ho'm, ho'e, ho'b, ho'o⟩ := (mem_ownedUnmined s' owned o').mp hoo'
  obtain ⟨o, hom, hotx, hob0, hoe⟩ := hW.eligible_mono ho ho' hu ho'm hu' ho'b ho'e
  have hfo' := find_of_mem hu' ho'm
  have hfo := find_of_mem hu hom
  rw [hotx] at hfo
  have hoo := hW.owns o'.tx.id o o' hfo hfo' ho'o
  obtain ⟨x, hx, hxid'⟩ := hW.unminedAnc_mono ho ho' hu (o.tx.id + 1) o hom (by omega) o'
    (by rw [hotx]; exact hfo') x' hx'
  apply (onOwnedBranch_iff s owned r).mpr
  exact ⟨o, (mem_ownedUnmined s owned o).mpr ⟨hom, hoe, hob0, hoo⟩, x, hx,
    by rw [hxid', hxid, hrid]⟩

end

end Formal.Wallet
