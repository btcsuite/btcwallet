import Formal.Wallet.Exact
/-!
# 20. The wallet's own transactions

`Run` gave the wallet its own events: `author` records a transaction as a
Published row before `Wallet.Broadcast` sends it
(`wallet/tx_publisher.go:343-380`), `sendOk` and `sendFail` are the
backend's replies, and `remove` is `DeleteUnminedTx`. This file states the
lifecycle claims about them. Two are theorems here; three fail, and the
counterexamples are scenario theorems (`Scenarios`, section 9) emitted as
vectors:

* `no_self_double_spend` (proved): a transaction built from the store's
  coins spends nothing a counting row already claims. Recording before the
  send is what keeps a second selection from reusing the inputs.
* `rbf_bounds` (proved): a confirmation's conflict pass changes the status
  of unmined rows only, and only of direct conflicters and their unmined
  descendants. A fee bump that confirms reaches exactly the branch it
  replaces.
* `authored_change_not_coin` fails (`authored_change_not_coin_fails`): the
  change of a recorded but unsent transaction is listed before the network
  has it, and stays listed when the send is retained.
* `claim_release_sound` fails (`claim_release_sound_fails_on_user_remove`):
  the user's delete releases a claim of a transaction the backend accepted.
  The broadcast cleanup's delete is sound in the model, because it runs
  only after a malformed refusal.
* `EventuallyReleased` fails (`eventually_released_fails_unconfirmed_parent`):
  a retained child of an evicted, still-live parent is never released by
  the rebroadcast pass, because the #1631 guard skips a row with an
  unconfirmed recorded parent.

`confirmed_exact` (`Exact`) already covers every one of these events: none
of them can move a confirmed coin.
-/
namespace Formal.Wallet
open World Store

variable {s : Store}

/-! ## Selection claims nothing twice -/

/-- `no_self_double_spend`: every input of a transaction selected from the
store's coins is unclaimed by every counting row. -/
theorem no_self_double_spend {owned : List Script} {t : Tx}
    (hsel : ∀ op ∈ t.ins, op ∈ s.utxos owned) :
    ∀ r ∈ s.rows, s.claimCounts r = true → ∀ op ∈ t.ins, op ∉ r.tx.ins := by
  intro r hr hc op hop hin
  obtain ⟨_, _, _, _, hcl⟩ := (mem_utxos s owned op).mp (hsel op hop)
  have : s.claimed op = true := by
    simp only [claimed, List.any_eq_true, Bool.and_eq_true]
    exact ⟨r, hr, hc, (Tx.spends_iff r.tx op).mpr hin⟩
  rw [hcl] at this; cases this

/-! ## The reach of a replacement -/

/-- `rbf_bounds`: the conflict pass of a confirmed `c` keeps every row's
transaction and block, and changes a row's status only if the row is
unmined and is a direct live conflicter of `c` or an unmined descendant of
one. -/
theorem rbf_bounds (hids : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id) (c : Tx) :
    ∀ r' ∈ (s.handleConflicts c).rows, ∃ r ∈ s.rows, r'.tx = r.tx ∧ r'.block = r.block ∧
      (r'.status = r.status ∨
        (r.block = none ∧ (r.tx.id ∈ s.roots c ∨ r.tx.id ∈ descendantsF s.fuel s (s.roots c)))) := by
  intro r' hr'
  rw [handleConflicts_eq] at hr'
  obtain ⟨r, hr, rfl⟩ := (Store.mem_mapRows _ _ r').mp hr'
  refine ⟨r, hr, conflictMap_tx s c r, conflictMap_block s c r, ?_⟩
  by_cases hst : (s.conflictMap c r).status = r.status
  · exact Or.inl hst
  · right
    have hroots : ∀ x ∈ s.roots c, ∃ q ∈ s.rows, q.block = none ∧ q.tx.id = x := by
      intro x hx
      simp only [Store.roots, List.mem_map, List.mem_filter, Bool.and_eq_true,
        Option.isNone_iff_eq_none] at hx
      obtain ⟨q, ⟨hq, hqb⟩, rfl⟩ := hx
      exact ⟨q, hq, hqb.1.1, rfl⟩
    have hch := conflictMap_changed s c r hst
    refine ⟨?_, hch⟩
    cases hb : r.block with
    | none => rfl
    | some k =>
      exfalso
      rcases hch with hm | hm
      · exact not_mem_walk hids hroots (fun x hx => Or.inl hx) hr (by simp [hb]) hm
      · exact not_mem_walk hids hroots (descendantsF_unmined s _ _) hr (by simp [hb]) hm

/-- The roots of the conflict pass are exactly the unmined live-status rows
that conflict `c`. -/
theorem mem_roots_iff (c : Tx) (id : Nat) :
    id ∈ s.roots c ↔ ∃ r ∈ s.rows, r.block = none ∧ r.status.isLive = true ∧
      r.tx.conflicts c = true ∧ r.tx.id = id := by
  simp only [Store.roots, List.mem_map, List.mem_filter, Bool.and_eq_true,
    Option.isNone_iff_eq_none, and_assoc]

end Formal.Wallet
