import Formal.Wallet.Facts
/-!
# 7. World invariants

`Spec` guards each event with an acceptance check; this file shows that the
checks keep the world a valid history (`WInv`), and how liveness moves under
each step. `StoreInv` (next) builds the store invariant on top of `WInv`.

Every world reachable through valid events is topologically numbered, has
unique ids, references only existing transactions, and has a chain without
double spends whose inputs are all confirmed. Liveness only shrinks when a
block connects, and does not change for existing transactions when a mempool
transaction arrives. These two facts are what let the store invariant
survive a step: a row that was dead stays dead, and a row that is live
after a block was live before it.
-/
namespace Formal.Wallet
namespace World

/-! ## The validity invariant

Each field is needed by a later proof: `ord` for every unfolding, `uniq` to
identify a row's transaction with the world's transaction of that id,
`refs` to find the parent of an input, `noDouble` and `closed` to rule out a
chain that confirms a spend of an unconfirmed or spent output, and
`chainIds` and `seenIds` so that the spec's views list each coin once (the
balance lemma in `Balance`). -/

/-- The well-formedness of a reachable world. -/
structure WInv (w : World) : Prop where
  ord : w.Ordered
  uniq : ∀ a ∈ w.all, ∀ b ∈ w.all, a.id = b.id → a = b
  refs : ∀ x ∈ w.all, ∀ op ∈ x.ins, ∃ p ∈ w.all, p.id = op.txid ∧ op.idx < p.outs.length
  noDouble : ∀ c ∈ w.chain, ∀ d ∈ w.chain, c.conflicts d = false
  closed : ∀ c ∈ w.chain, ∀ op ∈ c.ins, w.confirmed op.txid = true
  chainIds : w.chain.Pairwise fun a b => a.id ≠ b.id
  seenIds : w.seen.Pairwise fun a b => a.id ≠ b.id

theorem confirmed_iff (w : World) (id : Nat) :
    w.confirmed id = true ↔ ∃ c ∈ w.chain, c.id = id := by
  simp [confirmed, List.any_eq_true]

theorem chainConflict_iff (w : World) (t : Tx) :
    w.chainConflict t = true ↔ ∃ c ∈ w.chain, c.conflicts t = true := by
  simp [chainConflict, List.any_eq_true]

theorem mem_all {w : World} {x : Tx} : x ∈ w.all ↔ x ∈ w.chain ∨ x ∈ w.seen := by
  simp [all]

theorem empty_winv : WInv empty := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [empty, all, Ordered]

variable {w : World}

/-- A transaction in the world whose id is confirmed is on the chain. -/
theorem mem_chain_of_confirmed (hw : WInv w) {x : Tx} (hx : x ∈ w.all)
    (hc : w.confirmed x.id = true) : x ∈ w.chain := by
  obtain ⟨c, hc, hid⟩ := (confirmed_iff w x.id).mp hc
  have : c = x := hw.uniq c (by simp [all, hc]) x hx hid
  exact this ▸ hc

theorem live_of_chain (x : Tx) (hx : x ∈ w.chain) : w.live x = true := by
  show liveF (x.id + 1) w x = true
  simp only [liveF]
  have : w.confirmed x.id = true := (confirmed_iff w x.id).mpr ⟨x, hx, rfl⟩
  simp [this]

theorem refs_id (hw : WInv w) {x : Tx} (hx : x ∈ w.all) :
    ∀ op ∈ x.ins, ∃ p ∈ w.all, p.id = op.txid := by
  intro op hop
  obtain ⟨p, hp, hid, _⟩ := hw.refs x hx op hop
  exact ⟨p, hp, hid⟩

theorem ins_lt (hw : WInv w) {x : Tx} (hx : x ∈ w.all) :
    ∀ op ∈ x.ins, op.txid < x.id := hw.ord x hx

/-- A live transaction of the world has no confirmed competitor. -/
theorem not_chainConflict_of_live (hw : WInv w) {x : Tx} (hx : x ∈ w.all)
    (hl : w.live x = true) : w.chainConflict x = false := by
  rw [live_unfold w hw.ord x (hw.ord x hx)] at hl
  cases hc : w.confirmed x.id with
  | true =>
    have hxc := mem_chain_of_confirmed hw hx hc
    cases h : w.chainConflict x with
    | false => rfl
    | true =>
      obtain ⟨c, hcm, hcc⟩ := (chainConflict_iff w x).mp h
      rw [hw.noDouble c hcm x hxc] at hcc
      cases hcc
  | false =>
    simp [hc] at hl
    simpa using hl.1

/-- A parent of a live transaction is live. -/
theorem live_parent (hw : WInv w) {x : Tx} (hx : x ∈ w.all)
    (hl : w.live x = true) {op : OutPoint} (hop : op ∈ x.ins) {p : Tx}
    (hp : p ∈ w.all) (hpid : p.id = op.txid) : w.live p = true := by
  rw [live_unfold w hw.ord x (hw.ord x hx)] at hl
  cases hc : w.confirmed x.id with
  | true =>
    have hxc := mem_chain_of_confirmed hw hx hc
    have := hw.closed x hxc op hop
    rw [← hpid] at this
    exact live_of_chain p (mem_chain_of_confirmed hw hp this)
  | false =>
    simp only [hc, Bool.false_or, Bool.and_eq_true, List.all_eq_true] at hl
    have h := hl.2 op hop
    have hf : w.find op.txid = some p := by
      rw [← hpid]; exact find_of_mem hw.uniq hp
    rw [hf] at h
    simp at h
    exact h.2

/-- The parent of a live unconfirmed transaction (in the world or not) is
live. -/
theorem live_parent_unconf (hw : WInv w) {x : Tx} (hord : ∀ op ∈ x.ins, op.txid < x.id)
    (hnc : w.confirmed x.id = false) (hl : w.live x = true) {op : OutPoint}
    (hop : op ∈ x.ins) {p : Tx} (hp : p ∈ w.all) (hpid : p.id = op.txid) :
    w.live p = true := by
  rw [live_unfold w hw.ord x hord] at hl
  simp only [hnc, Bool.false_or, Bool.and_eq_true, List.all_eq_true] at hl
  have h := hl.2 op hop
  have hf : w.find op.txid = some p := by
    rw [← hpid]; exact find_of_mem hw.uniq hp
  rw [hf] at h
  simp at h
  exact h.2

/-- A live unconfirmed transaction has no confirmed competitor. -/
theorem not_chainConflict_unconf (hw : WInv w) {x : Tx}
    (hord : ∀ op ∈ x.ins, op.txid < x.id) (hnc : w.confirmed x.id = false)
    (hl : w.live x = true) : w.chainConflict x = false := by
  rw [live_unfold w hw.ord x hord] at hl
  simp only [hnc, Bool.false_or, Bool.and_eq_true] at hl
  simpa using hl.1

/-! ## Accepting a mempool transaction

The world gains a seen transaction. Old transactions keep their liveness
(the newcomer is nobody's parent, and an unconfirmed transaction kills
nothing), and the newcomer is live by the acceptance check. -/

/-- The world after the backend accepts `t`. -/
def addSeen (w : World) (t : Tx) : World :=
  { w with seen := w.seen ++ [t], pool := w.poolAccept t }

theorem addSeen_all (w : World) (t : Tx) : (w.addSeen t).all = w.all ++ [t] := by
  simp [addSeen, all]

theorem find_addSeen (w : World) (t : Tx) (id : Nat) (h : ∃ p ∈ w.all, p.id = id) :
    (w.addSeen t).find id = w.find id := by
  unfold find
  rw [addSeen_all, List.find?_append]
  obtain ⟨p, hp, hid⟩ := h
  cases hf : List.find? (fun x => x.id == id) w.all with
  | none =>
    have := (List.find?_eq_none.mp hf) p hp
    simp [hid] at this
  | some q => rfl

theorem fresh_iff (w : World) (id : Nat) :
    w.fresh id = true ↔ ∀ x ∈ w.all, x.id ≠ id := by
  simp [fresh]

theorem refsOk_iff (w : World) (t : Tx) :
    w.refsOk t = true ↔ ∀ op ∈ t.ins, op.txid < t.id ∧
      ∃ p, w.find op.txid = some p ∧ op.idx < p.outs.length := by
  simp only [refsOk, List.all_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  apply forall_congr'; intro op; apply imp_congr_right; intro _
  apply and_congr_right; intro _
  cases w.find op.txid <;> simp

/-- Liveness of a transaction whose parents are in the world does not change
when a mempool transaction is added. -/
theorem liveF_addSeen (hw : WInv w) (t : Tx) :
    ∀ n (x : Tx), (∀ op ∈ x.ins, ∃ p ∈ w.all, p.id = op.txid) →
      liveF n (w.addSeen t) x = liveF n w x := by
  intro n
  induction n with
  | zero => intro x _; rfl
  | succ n ih =>
    intro x hx
    simp only [liveF]
    have hconf : (w.addSeen t).confirmed x.id = w.confirmed x.id := rfl
    have hcc : (w.addSeen t).chainConflict x = w.chainConflict x := rfl
    rw [hconf, hcc]
    congr 2
    apply all_congr'
    intro op hop
    rw [find_addSeen w t op.txid (hx op hop)]
    cases hf : w.find op.txid with
    | none => rfl
    | some p =>
      simp only
      rw [ih p (refs_id hw (find_spec hf).1)]

theorem live_addSeen (hw : WInv w) (t : Tx) (x : Tx)
    (hx : ∀ op ∈ x.ins, ∃ p ∈ w.all, p.id = op.txid) :
    (w.addSeen t).live x = w.live x :=
  liveF_addSeen hw t _ x hx

theorem live_addSeen_old (hw : WInv w) (t : Tx) {x : Tx} (hx : x ∈ w.all) :
    (w.addSeen t).live x = w.live x :=
  live_addSeen hw t x (refs_id hw hx)

theorem refs_of_refsOk {t : Tx} (h : w.refsOk t = true) :
    ∀ op ∈ t.ins, ∃ p ∈ w.all, p.id = op.txid ∧ op.idx < p.outs.length := by
  intro op hop
  obtain ⟨_, p, hf, hidx⟩ := (refsOk_iff w t).mp h op hop
  exact ⟨p, (find_spec hf).1, (find_spec hf).2, hidx⟩


theorem refs_id' {t : Tx} (h : w.refsOk t = true) :
    ∀ op ∈ t.ins, ∃ p ∈ w.all, p.id = op.txid := by
  intro op hop
  obtain ⟨p, hp, hid, _⟩ := refs_of_refsOk h op hop
  exact ⟨p, hp, hid⟩

theorem acceptsMempool_iff (w : World) (t : Tx) :
    w.acceptsMempool t = true ↔ t.ins.isEmpty = false ∧ w.fresh t.id = true ∧
      w.refsOk t = true ∧ w.live t = true := by
  simp [acceptsMempool, Bool.and_eq_true, and_assoc]

theorem addSeen_winv (hw : WInv w) {t : Tx} (ha : w.acceptsMempool t = true) :
    WInv (w.addSeen t) := by
  obtain ⟨_, hfresh, hrefs, _⟩ := (acceptsMempool_iff w t).mp ha
  have hfr := (fresh_iff w t.id).mp hfresh
  have hrk := (refsOk_iff w t).mp hrefs
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro x hx op hop
    rw [addSeen_all] at hx
    rcases List.mem_append.mp hx with hx | hx
    · exact hw.ord x hx op hop
    · simp at hx; subst hx; exact (hrk op hop).1
  · intro a ha b hb hid
    rw [addSeen_all] at ha hb
    rcases List.mem_append.mp ha with ha1 | ha1 <;>
      rcases List.mem_append.mp hb with hb1 | hb1
    · exact hw.uniq a ha1 b hb1 hid
    · simp at hb1; rw [hb1] at hid; exact absurd hid (hfr a ha1)
    · simp at ha1; rw [ha1] at hid; exact absurd hid.symm (hfr b hb1)
    · simp at ha1 hb1; rw [ha1, hb1]
  · intro x hx op hop
    rw [addSeen_all] at hx ⊢
    rcases List.mem_append.mp hx with hx | hx
    · obtain ⟨p, hp, hid, hidx⟩ := hw.refs x hx op hop
      exact ⟨p, List.mem_append_left _ hp, hid, hidx⟩
    · simp at hx; subst hx
      obtain ⟨p, hp, hid, hidx⟩ := refs_of_refsOk hrefs op hop
      exact ⟨p, List.mem_append_left _ hp, hid, hidx⟩
  · exact hw.noDouble
  · exact hw.closed
  · exact hw.chainIds
  · show (w.seen ++ [t]).Pairwise _
    refine List.pairwise_append.mpr ⟨hw.seenIds, by simp, ?_⟩
    intro a ha' b hb
    simp at hb; subst hb
    exact hfr a (mem_all.mpr (Or.inr ha'))

/-! ## Confirming a block transaction

The world gains a chain transaction. Its competitors die, and so does
everything built on them; nothing comes alive (`live_addChain`), which is
the direction the store proofs need. -/

/-- The world after `c` joins the chain. -/
def addChain (w : World) (c : Tx) : World :=
  { w with chain := w.chain ++ [c], pool := w.poolConfirm c }

theorem acceptsBlockTx_iff (w : World) (c : Tx) :
    w.acceptsBlockTx c = true ↔ w.confirmed c.id = false ∧
      (∀ x ∈ w.seen, x.id = c.id → x = c) ∧ w.refsOk c = true ∧
      ∀ op ∈ c.ins, w.confirmed op.txid = true ∧ ∀ d ∈ w.chain, op ∉ d.ins := by
  simp only [acceptsBlockTx, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true,
    List.any_eq_false, Tx.spends_iff]
  constructor
  · rintro ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
    refine ⟨h1, ?_, h3, h4⟩
    intro x hx hid
    have := h2 x hx
    simpa [hid] using this
  · rintro ⟨h1, h2, h3, h4⟩
    refine ⟨⟨⟨h1, ?_⟩, h3⟩, h4⟩
    intro x hx
    by_cases hid : x.id = c.id
    · simp [h2 x hx hid]
    · simp [hid]

theorem addChain_all_mem {c x : Tx} : x ∈ (w.addChain c).all ↔ x ∈ w.all ∨ x = c := by
  simp only [addChain, all, List.mem_append, List.mem_singleton]
  constructor <;> intro h <;> rcases h with (h | h) | h <;> simp [h]

theorem addChain_chain (c : Tx) : (w.addChain c).chain = w.chain ++ [c] := rfl

/-- A transaction accepted into a block is live just before. -/
theorem live_of_acceptsBlockTx (hw : WInv w) {c : Tx}
    (ha : w.acceptsBlockTx c = true) : w.live c = true := by
  obtain ⟨hnc, _, hrefs, hins⟩ := (acceptsBlockTx_iff w c).mp ha
  have hrk := (refsOk_iff w c).mp hrefs
  rw [live_unfold w hw.ord c (fun op hop => (hrk op hop).1)]
  simp only [hnc, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
  constructor
  · cases h : w.chainConflict c with
    | false => rfl
    | true =>
      obtain ⟨d, hd, hdc⟩ := (chainConflict_iff w c).mp h
      obtain ⟨_, op, hop1, hop2⟩ := (Tx.conflicts_iff d c).mp hdc
      exact absurd hop1 ((hins op hop2).2 d hd)
  · intro op hop
    obtain ⟨_, p, hf, hidx⟩ := hrk op hop
    rw [hf]
    have ⟨hpm, hpid⟩ := find_spec hf
    have hpc := mem_chain_of_confirmed hw hpm (hpid ▸ (hins op hop).1)
    simp [hidx, live_of_chain p hpc]

theorem addChain_winv (hw : WInv w) {c : Tx} (ha : w.acceptsBlockTx c = true) :
    WInv (w.addChain c) := by
  obtain ⟨hnc, hseen, hrefs, hins⟩ := (acceptsBlockTx_iff w c).mp ha
  have hrk := (refsOk_iff w c).mp hrefs
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro x hx op hop
    rcases addChain_all_mem.mp hx with hx | hx
    · exact hw.ord x hx op hop
    · subst hx; exact (hrk op hop).1
  · intro a ha b hb hid
    rcases addChain_all_mem.mp ha with ha1 | ha1 <;>
      rcases addChain_all_mem.mp hb with hb1 | hb1
    · exact hw.uniq a ha1 b hb1 hid
    · rw [hb1] at hid ⊢
      rcases mem_all.mp ha1 with ha2 | ha2
      · have := (confirmed_iff w c.id).mpr ⟨a, ha2, hid⟩
        rw [hnc] at this; cases this
      · exact hseen a ha2 hid
    · rw [ha1] at hid ⊢
      rcases mem_all.mp hb1 with hb2 | hb2
      · have := (confirmed_iff w c.id).mpr ⟨b, hb2, hid.symm⟩
        rw [hnc] at this; cases this
      · exact (hseen b hb2 hid.symm).symm
    · rw [ha1, hb1]
  · intro x hx op hop
    rcases addChain_all_mem.mp hx with hx | hx
    · obtain ⟨p, hp, hid, hidx⟩ := hw.refs x hx op hop
      exact ⟨p, addChain_all_mem.mpr (Or.inl hp), hid, hidx⟩
    · subst hx
      obtain ⟨p, hp, hid, hidx⟩ := refs_of_refsOk hrefs op hop
      exact ⟨p, addChain_all_mem.mpr (Or.inl hp), hid, hidx⟩
  · intro a ha b hb
    rw [addChain_chain] at ha hb
    rcases List.mem_append.mp ha with ha1 | ha1 <;>
      rcases List.mem_append.mp hb with hb1 | hb1
    · exact hw.noDouble a ha1 b hb1
    · simp at hb1; rw [hb1]
      cases h : a.conflicts c with
      | false => rfl
      | true =>
        obtain ⟨_, op, h1, h2⟩ := (Tx.conflicts_iff a c).mp h
        exact absurd h1 ((hins op h2).2 a ha1)
    · simp at ha1; rw [ha1]
      cases h : c.conflicts b with
      | false => rfl
      | true =>
        obtain ⟨_, op, h1, h2⟩ := (Tx.conflicts_iff c b).mp h
        exact absurd h2 ((hins op h1).2 b hb1)
    · simp at ha1 hb1; rw [ha1, hb1]
      simp [Tx.conflicts]
  · intro x hx op hop
    rw [addChain_chain] at hx
    have hmono : ∀ id, w.confirmed id = true → (w.addChain c).confirmed id = true := by
      intro id h
      obtain ⟨d, hd, hid⟩ := (confirmed_iff w id).mp h
      exact (confirmed_iff _ id).mpr ⟨d, by rw [addChain_chain]; simp [hd], hid⟩
    rcases List.mem_append.mp hx with hx1 | hx1
    · exact hmono _ (hw.closed x hx1 op hop)
    · simp at hx1; rw [hx1] at hop; exact hmono _ (hins op hop).1
  · rw [addChain_chain]
    refine List.pairwise_append.mpr ⟨hw.chainIds, by simp, ?_⟩
    intro a ha' b hb heq
    simp at hb; subst hb
    rw [(confirmed_iff w b.id).mpr ⟨a, ha', heq⟩] at hnc; cases hnc
  · exact hw.seenIds

/-- Liveness only shrinks when a block transaction connects. -/
theorem live_addChain (hw : WInv w) {c : Tx} (ha : w.acceptsBlockTx c = true) :
    ∀ k, ∀ x : Tx, x.id < k → x ∈ (w.addChain c).all →
      (w.addChain c).live x = true → w.live x = true := by
  have hw' := addChain_winv hw ha
  intro k
  induction k with
  | zero => intro x h; omega
  | succ k ih =>
    intro x hk hx hl
    by_cases hxc : x = c
    · subst hxc; exact live_of_acceptsBlockTx hw ha
    have hxw : x ∈ w.all := by
      rcases addChain_all_mem.mp hx with h | h
      · exact h
      · exact absurd h hxc
    rw [live_unfold _ hw'.ord x (hw'.ord x hx)] at hl
    rw [live_unfold w hw.ord x (hw.ord x hxw)]
    cases hcf : (w.addChain c).confirmed x.id with
    | true =>
      have hxch := mem_chain_of_confirmed hw' hx hcf
      rw [addChain_chain] at hxch
      rcases List.mem_append.mp hxch with h | h
      · simp [(confirmed_iff w x.id).mpr ⟨x, h, rfl⟩]
      · simp at h; exact absurd h hxc
    | false =>
      simp only [hcf, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true',
        List.all_eq_true] at hl
      have hcc : w.chainConflict x = false := by
        cases h : w.chainConflict x with
        | false => rfl
        | true =>
          obtain ⟨d, hd, hdc⟩ := (chainConflict_iff w x).mp h
          have : (w.addChain c).chainConflict x = true :=
            (chainConflict_iff _ x).mpr ⟨d, by rw [addChain_chain]; simp [hd], hdc⟩
          rw [hl.1] at this; cases this
      simp only [hcc, Bool.not_false, Bool.true_and, Bool.or_eq_true, List.all_eq_true]
      right
      intro op hop
      have h := hl.2 op hop
      cases hf : (w.addChain c).find op.txid with
      | none => rw [hf] at h; simp at h
      | some p =>
        rw [hf] at h
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h
        have ⟨hpm, hpid⟩ := find_spec hf
        have hplt : p.id < k := by have := hw'.ord x hx op hop; omega
        have hpl := ih p hplt hpm h.2
        -- The parent is also the parent in the old world.
        obtain ⟨q, hq, hqid, _⟩ := hw.refs x hxw op hop
        have hfq : w.find op.txid = some q := by rw [← hqid]; exact find_of_mem hw.uniq hq
        have hqp : q = p :=
          hw'.uniq q (addChain_all_mem.mpr (Or.inl hq)) p hpm (by rw [hqid, hpid])
        subst hqp
        rw [hfq]
        simp [h.1, hpl]

theorem live_addChain' (hw : WInv w) {c : Tx} (ha : w.acceptsBlockTx c = true)
    {x : Tx} (hx : x ∈ (w.addChain c).all) (hl : (w.addChain c).live x = true) :
    w.live x = true :=
  live_addChain hw ha (x.id + 1) x (by omega) hx hl

end World
end Formal.Wallet
