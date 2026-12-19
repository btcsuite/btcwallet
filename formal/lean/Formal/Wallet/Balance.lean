import Formal.Wallet.Rebroadcast
/-!
# 15. Balances: each coin once, and the store's balance against the spec's

`Safety` showed every coin the store lists is a spec coin. A balance is a
sum, so it also needs every coin listed once: a coin counted twice is a
balance too high even when no coin is a phantom. This file proves that both
sides list each coin once, that the store and the spec value a coin alike,
and draws the two balance statements:

* `balance_eq_of_views`: when the store's spendable view and the spec's
  have the same members, the store's `Balance` (`queries/utxos.sql:158`)
  equals the spec's balance.
* `utxoValue_le`: under the invariant and `OwnedLive`, the total value of
  the store's coins is at most the total value of the spec's coins.

Both sides list each coin once for the same reason: each coin belongs to one
transaction (its txid), each transaction has one entry (one row per id in
the store, `Inv0.rowIds`; one entry per id in `World.txs`, `WInv.chainIds`
and `seenIds`), and a transaction lists each of its outputs once. Before
`World.txs` existed the spec walked `chain ++ seen`, which lists a
transaction that was seen and then confirmed twice; its coins then appeared
twice in `specUtxos`.
-/
namespace Formal.Wallet
open World Store

variable {owned : List Script} {w : World} {s : Store}

/-! ## Lists without duplicates

`Nodup` of a `flatMap` follows when each part is duplicate-free, every
element of a part carries the part's key, and the keys differ. -/

theorem nodup_flatMap_keyed {α} (k : α → Nat) (f : α → List OutPoint) :
    ∀ (l : List α), l.Pairwise (fun a b => k a ≠ k b) →
      (∀ a ∈ l, (f a).Nodup) → (∀ a ∈ l, ∀ op ∈ f a, op.txid = k a) →
      (l.flatMap f).Nodup := by
  intro l
  induction l with
  | nil => intros; simp
  | cons a l ih =>
    intro hp hn hk
    obtain ⟨ha, hl⟩ := List.pairwise_cons.mp hp
    simp only [List.flatMap_cons]
    refine List.pairwise_append.mpr ⟨hn a List.mem_cons_self,
      ih hl (fun b hb => hn b (List.mem_cons_of_mem _ hb))
        (fun b hb => hk b (List.mem_cons_of_mem _ hb)), ?_⟩
    intro x hx y hy hxy
    subst hxy
    obtain ⟨b, hb, hxb⟩ := List.mem_flatMap.mp hy
    have h1 := hk a List.mem_cons_self x hx
    have h2 := hk b (List.mem_cons_of_mem _ hb) x hxb
    exact ha b hb (h1.symm.trans h2)

/-- A transaction lists each owned outpoint once, all with its own txid. -/
theorem ownedOutPoints_nodup (owned : List Script) (t : Tx) :
    (t.ownedOutPoints owned).Nodup := by
  unfold Tx.ownedOutPoints
  refine List.pairwise_filterMap.mpr ?_
  refine (List.nodup_range).imp ?_
  intro i j hij b hb b' hb' heq
  split at hb <;> split at hb' <;> (try cases hb) <;> (try cases hb')
  split at hb <;> split at hb' <;> (try cases hb) <;> (try cases hb')
  cases heq
  exact hij rfl

theorem txid_of_owned {t : Tx} {op : OutPoint} (h : op ∈ t.ownedOutPoints owned) :
    op.txid = t.id := ((Tx.mem_ownedOutPoints owned t op).mp h).1

/-! ## The store lists each coin once -/

theorem Inv0.utxos_nodup (h : Inv0 owned w s) : (s.utxos owned).Nodup := by
  unfold utxos
  apply nodup_flatMap_keyed (fun r : Row => r.tx.id)
  · exact h.rowIds.filter _
  · intro r _; exact (ownedOutPoints_nodup owned r.tx).filter _
  · intro r _ op hop
    exact txid_of_owned (List.mem_filter.mp hop).1

theorem Inv0.spendable_nodup (h : Inv0 owned w s) : (s.spendable owned).Nodup := by
  unfold spendable
  apply nodup_flatMap_keyed (fun r : Row => r.tx.id)
  · exact h.rowIds.filter _
  · intro r _; exact (ownedOutPoints_nodup owned r.tx).filter _
  · intro r _ op hop
    exact txid_of_owned (List.mem_filter.mp hop).1

/-! ## The spec lists each coin once -/

theorem txs_ids (hw : WInv w) : w.txs.Pairwise fun a b => a.id ≠ b.id := by
  unfold World.txs
  refine List.pairwise_append.mpr ⟨hw.chainIds, hw.seenIds.filter _, ?_⟩
  intro a ha b hb heq
  simp only [unconf, List.mem_filter, Bool.not_eq_true'] at hb
  rw [(confirmed_iff w b.id).mpr ⟨a, ha, heq⟩] at hb
  cases hb.2

theorem specUtxos_nodup (hw : WInv w) : (w.specUtxos owned).Nodup := by
  unfold specUtxos
  apply nodup_flatMap_keyed (fun t : Tx => t.id)
  · exact (txs_ids hw).filter _
  · intro t _; exact (ownedOutPoints_nodup owned t).filter _
  · intro t _ op hop
    exact txid_of_owned (List.mem_filter.mp hop).1

theorem specSpendable_nodup (hw : WInv w) : (w.specSpendable owned).Nodup := by
  unfold specSpendable
  apply nodup_flatMap_keyed (fun t : Tx => t.id)
  · exact (txs_ids hw).filter _
  · intro t _; exact (ownedOutPoints_nodup owned t).filter _
  · intro t _ op hop
    exact txid_of_owned (List.mem_filter.mp hop).1

/-! ## Both sides value a coin alike

A store coin's value is read from its row's transaction, the spec's from
the world's transaction of that id; under the invariant they are the same
transaction. -/

theorem Inv0.valueOf_eq (h : Inv0 owned w s) {r : Row} (hr : r ∈ s.rows) {op : OutPoint}
    (hop : op.txid = r.tx.id) : s.valueOf op = w.valueOf op := by
  have hf : s.find op.txid = some r := hop ▸ find_of_mem h.uniq hr
  unfold Store.valueOf World.valueOf
  rw [hf, h.find_world hf]

theorem Inv0.valueOf_utxos (h : Inv0 owned w s) {op : OutPoint}
    (hop : op ∈ s.utxos owned) : s.valueOf op = w.valueOf op := by
  obtain ⟨r, hr, _, hro, _⟩ := (mem_utxos s owned op).mp hop
  exact h.valueOf_eq hr (txid_of_owned hro)

/-! ## The balance theorems -/

/-- When the spendable views have the same members, the balances agree. -/
theorem balance_eq_of_views (h : Inv0 owned w s)
    (hv : ∀ op, op ∈ s.spendable owned ↔ op ∈ w.specSpendable owned) :
    s.balance owned = w.specBalance owned := by
  have hp := (List.perm_ext_iff_of_nodup h.spendable_nodup
    (specSpendable_nodup h.world)).mpr hv
  unfold Store.balance World.specBalance
  rw [List.map_congr_left (fun op hop =>
    h.valueOf_utxos (mem_spendable_utxos s owned op hop))]
  exact (hp.map _).sum_nat

/-- `agrees` implies equal balances. -/
theorem balance_eq_of_agrees {x : Sys} (h : Inv0 owned x.world x.store)
    (ha : x.agrees owned = true) : x.store.balance owned = x.world.specBalance owned := by
  apply balance_eq_of_views h
  simp only [Sys.agrees, setEq, Bool.and_eq_true, List.all_eq_true,
    List.contains_iff_mem] at ha
  intro op
  exact ⟨ha.2.1 op, ha.2.2 op⟩

/-- A duplicate-free list inside a duplicate-free list sums to at most the
larger sum. -/
theorem sum_le_of_subset (f : OutPoint → Nat) :
    ∀ (l₁ l₂ : List OutPoint), l₁.Nodup → (∀ x ∈ l₁, x ∈ l₂) →
      (l₁.map f).sum ≤ (l₂.map f).sum := by
  intro l₁
  induction l₁ with
  | nil => intros; simp
  | cons a l ih =>
    intro l₂ hn hs
    obtain ⟨ha, hl⟩ := List.pairwise_cons.mp hn
    have hp := (List.perm_cons_erase (hs a List.mem_cons_self)).map f
    rw [hp.sum_nat]
    simp only [List.map_cons, List.sum_cons]
    have := ih (l₂.erase a) hl (fun x hx => (List.mem_erase_of_ne (fun he => ha x hx he.symm)).mpr
      (hs x (List.mem_cons_of_mem _ hx)))
    omega

/-- The total value of the store's coins is at most the total value of the
spec's coins, when the owned rows are live (as under `Closed`). -/
theorem utxoValue_le (h : Inv0 owned w s) (hl : OwnedLive owned w s) :
    ((s.utxos owned).map s.valueOf).sum ≤ ((w.specUtxos owned).map w.valueOf).sum := by
  rw [List.map_congr_left (fun op hop => h.valueOf_utxos hop)]
  exact sum_le_of_subset _ _ _ h.utxos_nodup (h.utxos_safe hl)

end Formal.Wallet
