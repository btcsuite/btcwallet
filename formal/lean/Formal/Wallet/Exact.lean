import Formal.Wallet.Errors
/-!
# 19. Confirmed coins are exact

The safety theorems so far bound the store's coins by the spec's under
hypotheses about delivery, closure and the backend's mempool. This file
proves the one equality the wallet can promise with almost none of them:
the store's confirmed coins are exactly the owned chain outputs that no
chain transaction spends (`confirmed_exact`). It assumes only that block
delivery covers the credits (`CreditDelivery`, master's watch set). Mempool
delivery is arbitrary, the wallet may author, send, delete and rebroadcast,
and blocks may disconnect to any depth. No `Closed`, `PoolOk` or
`ParentsPooled` hypothesis appears.

Two modelling choices make the statement honest:

* Heights. A confirmed row records the height of its block, and a
  disconnect unmines by height. The invariant ties each confirmed row to a
  position in the chain inside its block's index range (`hgt`), computed
  from the block sizes the world keeps (`World.start`). The flattened chain
  with block sizes is the same data as a list of blocks
  (`World.blockList`), and keeps every earlier proof unchanged.
* Txids. In Bitcoin a txid is a hash, so two transactions with one id are
  the same transaction. The model's ids are numbers, and an authored
  transaction never enters `seen`, so the world's uniqueness check cannot
  stand in for the hash. A universe `U : TxId → Tx` does: every
  transaction an event carries is `U` of its id (`Event.inU`).

Along the way the invariant gives the error-free block path for every such
trace (`blockErr_none`): the syncer stall of `Errors` needs the one event
excluded here, a disconnect the store never applies.
-/
namespace Formal.Wallet
open World Store

/-! ## The two sides

`chainCoins` reads only the chain. `confirmedCoins` reads only confirmed
rows: an owned output of a confirmed row that no confirmed row spends.
Unconfirmed claims are deliberately left out of both; the question here
is whether the store tracks the chain. -/

/-- Owned chain outputs that no chain transaction spends. -/
def World.chainCoins (w : World) (owned : List Script) : List OutPoint :=
  w.chain.flatMap fun t =>
    (t.ownedOutPoints owned).filter fun op => !w.chain.any (·.spends op)

/-- Owned outputs of confirmed rows that no confirmed row spends. -/
def Store.confirmedCoins (s : Store) (owned : List Script) : List OutPoint :=
  (s.rows.filter (·.block.isSome)).flatMap fun r =>
    (r.tx.ownedOutPoints owned).filter fun op =>
      !s.rows.any fun c => c.block.isSome && c.tx.spends op

/-- The index in the flattened chain where block `h` starts. -/
def World.start (w : World) (h : Nat) : Nat := (w.blocks.take h).sum

/-- The chain as a list of blocks. -/
def World.blockList (w : World) : List (List Tx) :=
  (List.range w.blocks.length).map fun h =>
    (w.chain.drop (w.start h)).take (w.blocks.getD h 0)

/-- A chain transaction the wallet must hold confirmed: it pays an owned
script, or it spends an owned output of a chain transaction. -/
def World.chainRel (w : World) (owned : List Script) (c : Tx) : Prop :=
  c.paysOwned owned = true ∨ ∃ op ∈ c.ins, ∃ p ∈ w.chain, op ∈ p.ownedOutPoints owned

/-- Every chain transaction spends outputs of earlier chain transactions. -/
def PrefixClosed (l : List Tx) : Prop :=
  ∀ (i : Nat) (c : Tx), l[i]? = some c → ∀ op ∈ c.ins,
    ∃ j < i, ∃ p : Tx, l[j]? = some p ∧ p.id = op.txid

/-- Every transaction an event carries is the universe's transaction for
its id. -/
def Event.inU (U : TxId → Tx) : Event → Prop
  | .mempool t | .author t | .sendOk t | .sendFail t _ => U t.id = t
  | .block txs => ∀ c ∈ txs, U c.id = c
  | _ => True

/-- The events `confirmed_exact` covers: all but `missedDisconnect`. -/
def Event.applied : Event → Bool
  | .missedDisconnect => false
  | _ => true

/-! ## The invariant

`XInv` holds inside a block, while the chain runs ahead of the block sizes
(`sz` is an inequality); `XInv0` adds the equality that holds between
events, which a disconnect needs. -/

/-- The exactness invariant. -/
structure XInv (U : TxId → Tx) (owned : List Script) (w : World) (s : Store) : Prop where
  world : WInv w
  pc : PrefixClosed w.chain
  sz : w.blocks.sum ≤ w.chain.length
  univ : ∀ r ∈ s.rows, U r.tx.id = r.tx
  rowIds : s.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id
  pub : ∀ r ∈ s.rows, r.block.isSome = true → r.status = .published
  hgt : ∀ r ∈ s.rows, ∀ h, r.block = some h → h ≤ w.blocks.length ∧
    ∃ i, w.chain[i]? = some r.tx ∧ w.start h ≤ i ∧
      (h < w.blocks.length → i < w.start (h + 1))
  comp : ∀ c ∈ w.chain, w.chainRel owned c →
    ∃ r ∈ s.rows, r.tx = c ∧ r.block.isSome = true

/-- The invariant between events. -/
structure XInv0 (U : TxId → Tx) (owned : List Script) (w : World) (s : Store) : Prop
    extends XInv U owned w s where
  eq : w.blocks.sum = w.chain.length

variable {U : TxId → Tx} {owned : List Script} {w : World} {s : Store}

theorem xinv0_empty : XInv0 U owned World.empty ⟨[]⟩ := by
  refine ⟨⟨empty_winv, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩ <;>
    simp [World.empty, PrefixClosed]

/-! ## Exactness from the invariant -/

theorem XInv.conf (h : XInv U owned w s) {r : Row} (hr : r ∈ s.rows)
    (hb : r.block.isSome = true) : r.tx ∈ w.chain := by
  obtain ⟨k, hk⟩ := Option.isSome_iff_exists.mp hb
  obtain ⟨_, i, hi, _⟩ := h.hgt r hr k hk
  exact List.mem_of_getElem? hi

theorem paysOwned_of_owned {t : Tx} {op : OutPoint} (h : op ∈ t.ownedOutPoints owned) :
    t.paysOwned owned = true := by
  obtain ⟨_, o, ho, hs⟩ := (Tx.mem_ownedOutPoints owned t op).mp h
  simp only [Tx.paysOwned, List.any_eq_true]
  exact ⟨o, List.mem_of_getElem? ho, hs⟩

/-- `confirmed_exact` for one state: the invariant makes the store's
confirmed coins the chain's. -/
theorem XInv.exact (h : XInv U owned w s) (op : OutPoint) :
    op ∈ s.confirmedCoins owned ↔ op ∈ w.chainCoins owned := by
  simp only [Store.confirmedCoins, World.chainCoins, List.mem_flatMap, List.mem_filter,
    Bool.not_eq_true', List.any_eq_false, Bool.and_eq_true, not_and, Tx.spends_iff]
  constructor
  · rintro ⟨r, ⟨hr, hb⟩, hop, hns⟩
    refine ⟨r.tx, h.conf hr hb, hop, ?_⟩
    intro d hd hdop
    obtain ⟨q, hq, hqd, hqb⟩ := h.comp d hd (Or.inr ⟨op, hdop, r.tx, h.conf hr hb, hop⟩)
    have := hns q hq hqb
    rw [hqd] at this
    exact absurd hdop (by simpa using this)
  · rintro ⟨t, ht, hop, hns⟩
    obtain ⟨r, hr, hrt, hb⟩ := h.comp t ht (Or.inl (paysOwned_of_owned hop))
    refine ⟨r, ⟨hr, hb⟩, hrt ▸ hop, ?_⟩
    intro q hq hqb
    have := hns q.tx (h.conf hq hqb)
    simpa using this

/-! ## Writes that leave confirmed rows alone

Every write except a block's confirmation and a disconnect leaves the
confirmed rows exactly as they were: the mempool insert adds an unmined
row, and the conflict pass, the invalidation and the delete touch only
rows reached through unmined descendants. `XInv.stable` turns that into
preservation of the invariant. -/

theorem eq_of_rowIds {l : List Row} (h : l.Pairwise fun a b => a.tx.id ≠ b.tx.id) :
    ∀ a ∈ l, ∀ b ∈ l, a.tx.id = b.tx.id → a = b := by
  induction l with
  | nil => intro a ha; cases ha
  | cons x xs ih =>
    have ⟨hx, hxs⟩ := List.pairwise_cons.mp h
    intro a ha b hb hab
    rcases List.mem_cons.mp ha with ha1 | ha1 <;> rcases List.mem_cons.mp hb with hb1 | hb1
    · rw [ha1, hb1]
    · rw [ha1] at hab; exact absurd hab (hx b hb1)
    · rw [hb1] at hab; exact absurd hab.symm (hx a ha1)
    · exact ih hxs a ha1 b hb1 hab

theorem Row.ext' {a b : Row} (ht : a.tx = b.tx) (hs : a.status = b.status)
    (hb : a.block = b.block) : a = b := by
  cases a; cases b; simp_all

/-- The descendant walk of the conflict pass adds only unmined rows. -/
theorem descendantsF_unmined (s : Store) : ∀ (n : Nat) (ids : List Nat),
    ∀ x ∈ descendantsF n s ids, x ∈ ids ∨ ∃ r ∈ s.rows, r.block = none ∧ r.tx.id = x := by
  intro n
  induction n with
  | zero => intro ids x hx; exact Or.inl hx
  | succ n ih =>
    intro ids x hx
    simp only [descendantsF] at hx
    split at hx
    · exact Or.inl hx
    · rcases ih _ x hx with h | h
      · rcases List.mem_append.mp h with h | h
        · exact Or.inl h
        · simp only [List.mem_map, List.mem_filter, Bool.and_eq_true,
            Option.isNone_iff_eq_none] at h
          obtain ⟨r, ⟨hr, hrb⟩, rfl⟩ := h
          exact Or.inr ⟨r, hr, hrb.1.1.1, rfl⟩
      · exact Or.inr h

/-- The descendant walk of the delete adds only unmined rows. -/
theorem unminedDescF_unmined (s : Store) : ∀ (n : Nat) (ids : List Nat),
    ∀ x ∈ unminedDescF n s ids, x ∈ ids ∨ ∃ r ∈ s.rows, r.block = none ∧ r.tx.id = x := by
  intro n
  induction n with
  | zero => intro ids x hx; exact Or.inl hx
  | succ n ih =>
    intro ids x hx
    simp only [unminedDescF] at hx
    split at hx
    · exact Or.inl hx
    · rcases ih _ x hx with h | h
      · rcases List.mem_append.mp h with h | h
        · exact Or.inl h
        · simp only [List.mem_map, List.mem_filter, Bool.and_eq_true,
            Option.isNone_iff_eq_none] at h
          obtain ⟨r, ⟨hr, hrb⟩, rfl⟩ := h
          exact Or.inr ⟨r, hr, hrb.1.1, rfl⟩
      · exact Or.inr h

/-- A confirmed row's id is not reached by a walk from unmined rows. -/
theorem not_mem_walk {rs : List Row} (hids : rs.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    {ids : List Nat} (hroots : ∀ x ∈ ids, ∃ r ∈ rs, r.block = none ∧ r.tx.id = x)
    {l : List Nat} (hl : ∀ x ∈ l, x ∈ ids ∨ ∃ r ∈ rs, r.block = none ∧ r.tx.id = x)
    {q : Row} (hq : q ∈ rs) (hqb : q.block.isSome = true) : q.tx.id ∉ l := by
  intro hm
  have : ∃ r ∈ rs, r.block = none ∧ r.tx.id = q.tx.id := by
    rcases hl _ hm with h | h
    · exact hroots _ h
    · exact h
  obtain ⟨r, hr, hrb, hrid⟩ := this
  rw [eq_of_rowIds hids r hr q hq hrid] at hrb
  rw [hrb] at hqb; cases hqb

theorem XInv.stable (h : XInv U owned w s) {s' : Store}
    (hin : ∀ r ∈ s'.rows, r.block.isSome = true → r ∈ s.rows)
    (hkeep : ∀ r ∈ s.rows, r.block.isSome = true → r ∈ s'.rows)
    (hids : s'.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hu : ∀ r ∈ s'.rows, U r.tx.id = r.tx) : XInv U owned w s' := by
  refine ⟨h.world, h.pc, h.sz, hu, hids, ?_, ?_, ?_⟩
  · intro r hr hb; exact h.pub r (hin r hr hb) hb
  · intro r hr k hk; exact h.hgt r (hin r hr (by simp [hk])) k hk
  · intro c hc hrel
    obtain ⟨r, hr, hrc, hb⟩ := h.comp c hc hrel
    exact ⟨r, hkeep r hr hb, hrc, hb⟩

/-- A row map that fixes the confirmed rows and keeps txs and blocks. -/
theorem XInv.mapRows (h : XInv U owned w s) {f : Row → Row}
    (hft : ∀ r, (f r).tx = r.tx) (hfb : ∀ r, (f r).block = r.block)
    (hfix : ∀ r ∈ s.rows, r.block.isSome = true → f r = r) :
    XInv U owned w (s.mapRows f) := by
  refine h.stable ?_ ?_ (rowIds_mapRows hft h.rowIds) ?_
  · intro r hr hb
    obtain ⟨a, ha, rfl⟩ := (Store.mem_mapRows s f r).mp hr
    rw [hfb] at hb
    rw [hfix a ha hb]; exact ha
  · intro r hr hb
    exact (Store.mem_mapRows s f r).mpr ⟨r, hr, hfix r hr hb⟩
  · intro r hr
    obtain ⟨a, ha, rfl⟩ := (Store.mem_mapRows s f r).mp hr
    rw [hft]; exact h.univ a ha

/-- The conflict pass fixes the confirmed rows. -/
theorem XInv.handleConflicts (h : XInv U owned w s) (c : Tx) :
    XInv U owned w (s.handleConflicts c) := by
  rw [handleConflicts_eq]
  refine h.mapRows (conflictMap_tx s c) (conflictMap_block s c) ?_
  intro r hr hb
  have hroots : ∀ x ∈ s.roots c, ∃ q ∈ s.rows, q.block = none ∧ q.tx.id = x := by
    intro x hx
    simp only [Store.roots, List.mem_map, List.mem_filter, Bool.and_eq_true,
      Option.isNone_iff_eq_none] at hx
    obtain ⟨q, ⟨hq, hqb⟩, rfl⟩ := hx
    exact ⟨q, hq, hqb.1.1, rfl⟩
  have hst : (s.conflictMap c r).status = r.status := by
    by_cases hne : (s.conflictMap c r).status = r.status
    · exact hne
    exfalso
    rcases conflictMap_changed s c r hne with hm | hm
    · exact not_mem_walk h.rowIds hroots (fun x hx => Or.inl hx) hr hb hm
    · exact not_mem_walk h.rowIds hroots (descendantsF_unmined s _ _) hr hb hm
  exact Row.ext' (conflictMap_tx s c r) hst (conflictMap_block s c r)

/-- The #1631 invalidation fixes the confirmed rows. -/
theorem XInv.invalidate (h : XInv U owned w s) (id : TxId) :
    XInv U owned w (s.invalidate id) := by
  unfold Store.invalidate
  cases hf : s.find id with
  | none => exact h
  | some r =>
    simp only
    split
    · rename_i hc
      have ⟨hr, hrid⟩ := Store.find_spec hf
      have hroots : ∀ x ∈ [id], ∃ q ∈ s.rows, q.block = none ∧ q.tx.id = x := by
        intro x hx
        simp only [List.mem_singleton] at hx; subst hx
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hc
        exact ⟨r, hr, hc.1, hrid⟩
      rw [setStatus_eq]
      refine h.mapRows (fun _ => by split <;> rfl) (fun _ => by split <;> rfl) ?_
      intro q hq hqb
      have := not_mem_walk (l := descendantsF s.fuel s [id]) h.rowIds hroots
        (descendantsF_unmined s _ _) hq hqb
      simp [this]
    · exact h

theorem XInv.rebroadcast (h : XInv U owned w s) (m : Tx → Bool) (id : TxId) :
    XInv U owned w (s.rebroadcast m id) := by
  unfold Store.rebroadcast
  cases s.find id with
  | none => exact h
  | some r => simp only; split; exact h.invalidate id; exact h

/-- The hard delete fixes the confirmed rows. -/
theorem XInv.remove (h : XInv U owned w s) (id : TxId) : XInv U owned w (s.remove id) := by
  unfold Store.remove Store.removeE
  cases hf : s.find id with
  | none => exact h
  | some r =>
    simp only
    split
    · exact h
    · split
      · exact h
      · rename_i hb _
        have ⟨hr, hrid⟩ := Store.find_spec hf
        have hroots : ∀ x ∈ [id], ∃ q ∈ s.rows, q.block = none ∧ q.tx.id = x := by
          intro x hx
          simp only [List.mem_singleton] at hx; subst hx
          simp only [Bool.not_eq_true, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at hb
          exact ⟨r, hr, hb, hrid⟩
        simp only [swallow]
        refine h.stable ?_ ?_ (h.rowIds.sublist List.filter_sublist) ?_
        · intro q hq _; exact (List.mem_filter.mp hq).1
        · intro q hq hqb
          have := not_mem_walk (l := unminedDescF s.fuel s [id]) h.rowIds hroots
            (unminedDescF_unmined s _ _) hq hqb
          exact List.mem_filter.mpr ⟨hq, by simp [this]⟩
        · intro q hq; exact h.univ q (List.mem_filter.mp hq).1

/-- The mempool insert adds at most an unmined row. -/
theorem XInv.recordUnmined (h : XInv U owned w s) {t : Tx} (ht : U t.id = t) :
    XInv U owned w (s.recordUnmined t) := by
  rcases recordUnmined_cases s t with he | ⟨hf, _, _, he⟩
  · rw [he]; exact h
  · rw [he]
    refine h.stable ?_ ?_ (rowIds_push s t h.rowIds hf .published none) ?_
    · intro q hq hqb
      rcases List.mem_append.mp hq with hq | hq
      · exact hq
      · simp at hq; subst hq; cases hqb
    · intro q hq _; exact List.mem_append_left _ hq
    · intro q hq
      rcases List.mem_append.mp hq with hq | hq
      · exact h.univ q hq
      · simp at hq; subst hq; exact ht

/-! ## A block transaction

A valid block transaction extends the chain by one. If it is relevant to
the chain (`chainRel`), it pays the wallet or spends a credit of a
confirmed row, which is in the credit arm, so a delivery that covers the
credits delivers it (`rel_delivered`). Recording it confirms its row in
place or inserts it, at the open height; the conflict pass then fixes the
confirmed rows. -/

theorem getElem?_append_some {l m : List Tx} {i : Nat} {x : Tx} (h : l[i]? = some x) :
    (l ++ m)[i]? = some x := by
  rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp h).1]; exact h

theorem sum_take_le (l : List Nat) (n : Nat) : (l.take n).sum ≤ l.sum := by
  have := congrArg List.sum (List.take_append_drop n l)
  rw [List.sum_append] at this
  omega

theorem start_mono (w : World) {a b : Nat} (hab : a ≤ b) : w.start a ≤ w.start b := by
  unfold World.start
  have : (w.blocks.take b).take a = w.blocks.take a := by
    rw [List.take_take, Nat.min_eq_left hab]
  rw [← this]; exact sum_take_le _ _

theorem PrefixClosed.append (hp : PrefixClosed l) {c : Tx}
    (hc : ∀ op ∈ c.ins, ∃ p ∈ l, p.id = op.txid) : PrefixClosed (l ++ [c]) := by
  intro i d hd op hop
  by_cases hi : i < l.length
  · rw [List.getElem?_append_left hi] at hd
    obtain ⟨j, hj, p, hp, hpid⟩ := hp i d hd op hop
    exact ⟨j, hj, p, getElem?_append_some hp, hpid⟩
  · have hle : l.length ≤ i := Nat.le_of_not_lt hi
    rw [List.getElem?_append_right hle] at hd
    have hi0 : i - l.length = 0 := by
      cases h0 : i - l.length with
      | zero => rfl
      | succ k => rw [h0] at hd; simp at hd
    rw [hi0] at hd
    simp at hd; subst hd
    obtain ⟨p, hp, hpid⟩ := hc op hop
    obtain ⟨j, hjp⟩ := List.mem_iff_getElem?.mp hp
    exact ⟨j, by have := (List.getElem?_eq_some_iff.mp hjp).1; omega, p,
      getElem?_append_some hjp, hpid⟩

variable {x : Sys}

/-- A chain-relevant transaction of the old chain was already relevant: the
new transaction is not confirmed yet, so no old chain transaction spends
its outputs. -/
theorem rel_old (hw : WInv w) {c d : Tx} (ha : w.acceptsBlockTx c = true)
    (hd : d ∈ w.chain) (hrel : (w.addChain c).chainRel owned d) : w.chainRel owned d := by
  rcases hrel with h | ⟨op, hop, p, hp, hown⟩
  · exact Or.inl h
  · rw [addChain_chain] at hp
    rcases List.mem_append.mp hp with hp | hp
    · exact Or.inr ⟨op, hop, p, hp, hown⟩
    · simp at hp; subst hp
      have hid := ((Tx.mem_ownedOutPoints owned _ op).mp hown).1
      have := hw.closed d hd op hop
      rw [hid, ((acceptsBlockTx_iff w _).mp ha).1] at this
      cases this

/-- A chain-relevant block transaction is delivered by any delivery that
covers the credits. -/
theorem rel_delivered {bd : Delivery} (hb : CreditDelivery owned bd)
    (h : XInv U owned x.world x.store) {c : Tx} (ha : x.world.acceptsBlockTx c = true)
    (hrel : (x.world.addChain c).chainRel owned c) : bd x c = true := by
  obtain ⟨hnc, _, _, hins⟩ := (acceptsBlockTx_iff _ c).mp ha
  apply hb
  simp only [relevant, Bool.or_eq_true, List.any_eq_true, List.contains_iff_mem]
  rcases hrel with hp | ⟨op, hop, p, hp, hown⟩
  · exact Or.inl hp
  · right
    rw [addChain_chain] at hp
    rcases List.mem_append.mp hp with hp | hp
    · refine ⟨op, hop, ?_⟩
      obtain ⟨r, hr, hrp, hrb⟩ := h.comp p hp (Or.inl (paysOwned_of_owned hown))
      refine (mem_creditArm _ owned op).mpr ⟨r, hr, ?_, hrp ▸ hown, ?_⟩
      · rw [eligible_eq, h.pub r hr hrb]; simp [Status.isLive, hrb]
      · intro q hq hqb; exact (hins op hop).2 q.tx (h.conf hq hqb)
    · simp at hp; subst hp
      have hid := ((Tx.mem_ownedOutPoints owned _ op).mp hown).1
      have := (hins op hop).1
      rw [hid, hnc] at this; cases this

/-- The shape every block write has before its conflict pass: the confirmed
rows are the old ones plus rows of `c` at the open height. -/
theorem XInv.confirmStep (h : XInv U owned w s) {c : Tx} (ha : w.acceptsBlockTx c = true)
    {s1 : Store}
    (hin : ∀ r ∈ s1.rows, r.block.isSome = true →
      r ∈ s.rows ∨ (r.tx = c ∧ r.block = some w.blocks.length ∧ r.status = .published))
    (hkeep : ∀ r ∈ s.rows, r.block.isSome = true → r ∈ s1.rows)
    (hc1 : (w.addChain c).chainRel owned c → ∃ r ∈ s1.rows, r.tx = c ∧ r.block.isSome = true)
    (hids : s1.rows.Pairwise fun a b => a.tx.id ≠ b.tx.id)
    (hu : ∀ r ∈ s1.rows, U r.tx.id = r.tx) : XInv U owned (w.addChain c) s1 := by
  obtain ⟨_, _, _, hins⟩ := (acceptsBlockTx_iff w c).mp ha
  refine ⟨addChain_winv h.world ha, ?_, ?_, hu, hids, ?_, ?_, ?_⟩
  · rw [addChain_chain]
    refine h.pc.append fun op hop => ?_
    exact (confirmed_iff w _).mp (hins op hop).1
  · show w.blocks.sum ≤ (w.chain ++ [c]).length
    have := h.sz; simp; omega
  · intro r hr hb
    rcases hin r hr hb with h1 | h1
    · exact h.pub r h1 hb
    · exact h1.2.2
  · intro r hr k hk
    rcases hin r hr (by simp [hk]) with h1 | ⟨hrc, hrk, _⟩
    · obtain ⟨hle, i, hi, hs, hlt⟩ := h.hgt r h1 k hk
      exact ⟨hle, i, by rw [addChain_chain]; exact getElem?_append_some hi, hs, hlt⟩
    · rw [hk] at hrk; cases hrk
      refine ⟨Nat.le_refl _, w.chain.length, ?_, ?_, fun h => absurd h (Nat.lt_irrefl _)⟩
      · rw [addChain_chain, hrc]; simp
      · show (w.blocks.take w.blocks.length).sum ≤ w.chain.length
        rw [List.take_length]; exact h.sz
  · intro d hd hrel
    rw [addChain_chain] at hd
    rcases List.mem_append.mp hd with hd | hd
    · obtain ⟨r, hr, hrd, hrb⟩ := h.comp d hd (rel_old h.world ha hd hrel)
      exact ⟨r, hkeep r hr hrb, hrd, hrb⟩
    · simp at hd; subst hd; exact hc1 hrel

/-- One block transaction preserves the invariant, at the open height. -/
theorem XInv.blockTx {bd : Delivery} (hb : CreditDelivery owned bd)
    (h : XInv U owned x.world x.store) {H : Nat} (hH : H = x.world.blocks.length)
    {c : Tx} (hcU : U c.id = c) :
    XInv U owned (x.blockTxStepD bd H c).world (x.blockTxStepD bd H c).store := by
  unfold Sys.blockTxStepD
  cases ha : x.world.acceptsBlockTx c with
  | false => simpa using h
  | true =>
    simp only [ite_true]
    show XInv U owned (x.world.addChain c) _
    obtain ⟨hnc, _, _, _⟩ := (acceptsBlockTx_iff _ c).mp ha
    cases hd : bd x c with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      refine h.confirmStep ha (fun r hr _ => Or.inl hr) (fun r hr _ => hr) ?_ h.rowIds h.univ
      intro hrel; rw [rel_delivered hb h ha hrel] at hd; cases hd
    | true =>
      simp only [ite_true]
      cases hf : x.store.find c.id with
      | some e =>
        have ⟨hem, heid⟩ := Store.find_spec hf
        cases heb : e.block with
        | some k =>
          exfalso
          have := h.conf hem (by simp [heb])
          rw [(confirmed_iff _ c.id).mpr ⟨e.tx, this, heid⟩] at hnc; cases hnc
        | none =>
          rw [recordMined_existing hf heb]
          refine XInv.handleConflicts ?_ c
          have hct : ∀ a ∈ x.store.rows, a.tx.id = c.id → a.tx = c := by
            intro a ha' hid; rw [← h.univ a ha', hid, hcU]
          refine h.confirmStep ha ?_ ?_ ?_ (rowIds_mapRows (fun r => ?_) h.rowIds) ?_
          · intro r hr hrb
            obtain ⟨a, ha', rfl⟩ := (Store.mem_mapRows _ _ r).mp hr
            unfold confirmRow at hrb ⊢
            by_cases hid : a.tx.id = c.id
            · simp only [hid, beq_self_eq_true, ite_true]
              right; refine ⟨hct a ha' hid, ?_⟩; simp [hH]
            · simp only [beq_iff_eq, hid, ite_false] at hrb ⊢; exact Or.inl ha'
          · intro r hr hrb
            have hid : r.tx.id ≠ c.id := by
              intro hid
              have := h.conf hr hrb
              rw [(confirmed_iff _ c.id).mpr ⟨r.tx, this, hid⟩] at hnc; cases hnc
            refine (Store.mem_mapRows _ _ r).mpr ⟨r, hr, ?_⟩
            unfold confirmRow; simp [hid]
          · intro _
            refine ⟨confirmRow c.id H e, (Store.mem_mapRows _ _ _).mpr ⟨e, hem, rfl⟩, ?_, ?_⟩
            · unfold confirmRow; simp [hct e hem heid]
            · unfold confirmRow; simp [heid]
          · unfold confirmRow; split <;> rfl
          · intro r hr
            obtain ⟨a, ha', rfl⟩ := (Store.mem_mapRows _ _ r).mp hr
            have : (confirmRow c.id H a).tx = a.tx := by unfold confirmRow; split <;> rfl
            rw [this]; exact h.univ a ha'
      | none =>
        have hcc := no_confirmed_conflict (fun r hr hb => h.conf hr hb) ha
        rw [recordMined_new hf hcc]
        refine XInv.handleConflicts ?_ c
        refine h.confirmStep ha ?_ ?_ ?_ (rowIds_push _ c h.rowIds hf .published (some H)) ?_
        · intro r hr _
          rcases List.mem_append.mp hr with hr | hr
          · exact Or.inl hr
          · simp at hr; subst hr; exact Or.inr ⟨rfl, by rw [hH], rfl⟩
        · intro r hr _; exact List.mem_append_left _ hr
        · intro _
          exact ⟨⟨c, .published, some H⟩, List.mem_append_right _ (List.mem_singleton_self _),
            rfl, rfl⟩
        · intro r hr
          rcases List.mem_append.mp hr with hr | hr
          · exact h.univ r hr
          · simp at hr; subst hr; exact hcU

/-- `WInv` reads only the chain and `seen`. -/
theorem WInv.congr {w w' : World} (hc : w'.chain = w.chain) (hs : w'.seen = w.seen)
    (h : WInv w) : WInv w' := by
  have hall : w'.all = w.all := by simp [World.all, hc, hs]
  have hconf : w'.confirmed = w.confirmed := by funext id; simp [World.confirmed, hc]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold World.Ordered; rw [hall]; exact h.ord
  · rw [hall]; exact h.uniq
  · rw [hall]; exact h.refs
  · rw [hc]; exact h.noDouble
  · rw [hc, hconf]; exact h.closed
  · rw [hc]; exact h.chainIds
  · rw [hs]; exact h.seenIds

/-! ## A whole block, and the block size

Inside a block the world's block sizes do not change, so every
transaction is recorded at the same open height. `addBlockSize` then closes
the block: its size is the number of transactions that confirmed, which
restores `sum = length`. -/

theorem blockTxStepD_blocks (bd : Delivery) (H : Nat) (x : Sys) (c : Tx) :
    (x.blockTxStepD bd H c).world.blocks = x.world.blocks := by
  unfold Sys.blockTxStepD; split <;> rfl

theorem blockTxStepD_len (bd : Delivery) (H : Nat) (x : Sys) (c : Tx) :
    x.world.chain.length ≤ (x.blockTxStepD bd H c).world.chain.length := by
  unfold Sys.blockTxStepD; split
  · show x.world.chain.length ≤ (x.world.chain ++ [c]).length
    simp
  · exact Nat.le_refl _

theorem XInv.blockFold {bd : Delivery} (hb : CreditDelivery owned bd) (H : Nat) :
    ∀ (txs : List Tx) (x : Sys), XInv U owned x.world x.store →
      H = x.world.blocks.length → (∀ c ∈ txs, U c.id = c) →
      XInv U owned (txs.foldl (Sys.blockTxStepD bd H) x).world
          (txs.foldl (Sys.blockTxStepD bd H) x).store ∧
        (txs.foldl (Sys.blockTxStepD bd H) x).world.blocks = x.world.blocks ∧
        x.world.chain.length ≤ (txs.foldl (Sys.blockTxStepD bd H) x).world.chain.length := by
  intro txs
  induction txs with
  | nil => intro x h _ _; exact ⟨h, rfl, Nat.le_refl _⟩
  | cons c txs ih =>
    intro x h hH hU
    have h1 := h.blockTx hb hH (hU c List.mem_cons_self)
    have hb1 := blockTxStepD_blocks bd H x c
    obtain ⟨h2, hb2, hl2⟩ := ih _ h1 (by rw [hb1]; exact hH)
      (fun c' hc' => hU c' (List.mem_cons_of_mem _ hc'))
    exact ⟨h2, hb2.trans hb1, Nat.le_trans (blockTxStepD_len bd H x c) hl2⟩

/-- Closing a block restores `sum = length`. -/
theorem XInv.closeBlock {x : Sys} (h : XInv U owned x.world x.store) {before : Nat}
    (hsum : x.world.blocks.sum = before) (hle : before ≤ x.world.chain.length) :
    XInv0 U owned (Sys.addBlockSize before x).world (Sys.addBlockSize before x).store := by
  have hst : ∀ k, k ≤ x.world.blocks.length →
      (x.world.blocks ++ [x.world.chain.length - before]).take k = x.world.blocks.take k :=
    fun k hk => List.take_append_of_le_length hk
  refine ⟨⟨WInv.congr (w := x.world) rfl rfl h.world, h.pc, ?_, h.univ, h.rowIds, h.pub, ?_, h.comp⟩, ?_⟩
  · show (x.world.blocks ++ [_]).sum ≤ x.world.chain.length
    simp [List.sum_append]; omega
  · intro r hr k hk
    obtain ⟨hkle, i, hi, hs, hlt⟩ := h.hgt r hr k hk
    refine ⟨?_, i, hi, ?_, ?_⟩
    · show k ≤ (x.world.blocks ++ [_]).length
      simp; omega
    · show ((x.world.blocks ++ [_]).take k).sum ≤ i
      rw [hst k hkle]; exact hs
    · intro hk'
      show i < ((x.world.blocks ++ [_]).take (k + 1)).sum
      by_cases hkb : k < x.world.blocks.length
      · rw [hst (k + 1) hkb]; exact hlt hkb
      · have hkk : k = x.world.blocks.length := by omega
        have hlen : (x.world.blocks ++ [x.world.chain.length - before]).length = k + 1 := by
          simp [hkk]
        rw [← hlen, List.take_length, List.sum_append]
        have := (List.getElem?_eq_some_iff.mp hi).1
        simp; omega
  · show (x.world.blocks ++ [_]).sum = x.world.chain.length
    simp [List.sum_append]; omega

/-! ## A disconnect

The world drops its last block (`k` transactions) and the store unmines
every row at the tip height or above. A confirmed row below the tip sits at
a chain index below the dropped block (`hgt`), so it stays where it was; a
row at the tip held a transaction of the dropped block, which by unique
chain ids is no longer on the chain. -/

theorem ite_t {α : Type} {c : Prop} [Decidable c] {a b : α} (h : c) :
    (if c then a else b) = a := by simp [h]

theorem ite_f {α : Type} {c : Prop} [Decidable c] {a b : α} (h : ¬c) :
    (if c then a else b) = b := by simp [h]

theorem idx_unique {l : List Tx} (h : l.Pairwise fun a b => a.id ≠ b.id) {i j : Nat}
    {x : Tx} (hi : l[i]? = some x) (hj : l[j]? = some x) : i = j := by
  obtain ⟨hi1, hi2⟩ := List.getElem?_eq_some_iff.mp hi
  obtain ⟨hj1, hj2⟩ := List.getElem?_eq_some_iff.mp hj
  have hp := List.pairwise_iff_getElem.mp h
  rcases Nat.lt_trichotomy i j with hlt | heq | hgt'
  · exact absurd (by rw [hi2, hj2]) (hp i j hi1 hj1 hlt)
  · exact heq
  · exact absurd (by rw [hi2, hj2]) (hp j i hj1 hi1 hgt')

theorem XInv0.disconnect {x : Sys} (h : XInv0 U owned x.world x.store) :
    XInv0 U owned x.disconnectStep.world x.disconnectStep.store := by
  unfold Sys.disconnectStep
  cases hl : x.world.blocks.getLast? with
  | none => exact h
  | some k =>
    simp only
    obtain ⟨D, hD⟩ := List.getLast?_eq_some_iff.mp hl
    have hw := h.world
    have heq := h.eq
    rw [hD, List.sum_append] at heq
    simp only [List.sum_cons, List.sum_nil, Nat.add_zero] at heq
    -- Names for the pieces.
    have hdrop : x.world.blocks.dropLast = D := by rw [hD]; simp
    have hlenH : x.world.blocks.length - 1 = D.length := by rw [hD]; simp
    have hn : x.world.chain.length - k = D.sum := by omega
    have hstartD : ∀ j, j ≤ D.length → x.world.start j = (D.take j).sum := by
      intro j hj; unfold World.start; rw [hD, List.take_append_of_le_length hj]
    have hstartH : x.world.start D.length = D.sum := by
      rw [hstartD _ (Nat.le_refl _), List.take_length]
    -- Chain membership after the drop.
    have hmemc : ∀ y, y ∈ x.world.chain.take (x.world.chain.length - k) → y ∈ x.world.chain :=
      fun y hy => List.mem_of_mem_take hy
    let gone := x.world.chain.drop (x.world.chain.length - k)
    have hseen' : ∀ y, y ∈ x.world.seen ++ gone.filter (fun t => !x.world.seen.any (·.id == t.id)) →
        y ∈ x.world.seen ∨ y ∈ x.world.chain := by
      intro y hy
      rcases List.mem_append.mp hy with hy | hy
      · exact Or.inl hy
      · exact Or.inr (List.mem_of_mem_drop (List.mem_filter.mp hy).1)
    have hback : ∀ y ∈ x.world.all, y ∈ (x.world.chain.take (x.world.chain.length - k)) ++
        (x.world.seen ++ gone.filter (fun t => !x.world.seen.any (·.id == t.id))) := by
      intro y hy
      rcases World.mem_all.mp hy with hy | hy
      · rw [← List.take_append_drop (x.world.chain.length - k) x.world.chain] at hy
        rcases List.mem_append.mp hy with hy | hy
        · exact List.mem_append_left _ hy
        · apply List.mem_append_right
          by_cases hs : x.world.seen.any (·.id == y.id) = true
          · obtain ⟨z, hz, hzid⟩ := List.any_eq_true.mp hs
            have : z = y := hw.uniq z (by simp [World.all, hz]) y
              (by simp [World.all, List.mem_of_mem_drop hy]) (by simpa using hzid)
            exact List.mem_append_left _ (this ▸ hz)
          · exact List.mem_append_right _ (List.mem_filter.mpr ⟨hy, by simpa using hs⟩)
      · exact List.mem_append_right _ (List.mem_append_left _ hy)
    have hfwd : ∀ y, y ∈ (x.world.chain.take (x.world.chain.length - k)) ++
        (x.world.seen ++ gone.filter (fun t => !x.world.seen.any (·.id == t.id))) →
        y ∈ x.world.all := by
      intro y hy
      rcases List.mem_append.mp hy with hy | hy
      · exact World.mem_all.mpr (Or.inl (hmemc y hy))
      · rcases hseen' y hy with hy | hy
        · exact World.mem_all.mpr (Or.inr hy)
        · exact World.mem_all.mpr (Or.inl hy)
    have hpc' : PrefixClosed (x.world.chain.take (x.world.chain.length - k)) := by
      intro i c hc op hop
      rw [List.getElem?_take] at hc
      split at hc
      · rename_i hi
        obtain ⟨j, hj, p, hp, hpid⟩ := h.pc i c hc op hop
        refine ⟨j, hj, p, ?_, hpid⟩
        rw [List.getElem?_take, ite_t (show j < _ by omega)]; exact hp
      · cases hc
    refine ⟨⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
    -- WInv of the new world.
    · intro y hy op hop; exact hw.ord y (hfwd y hy) op hop
    · intro a ha b hb hab; exact hw.uniq a (hfwd a ha) b (hfwd b hb) hab
    · intro y hy op hop
      obtain ⟨p, hp, hpid, hpi⟩ := hw.refs y (hfwd y hy) op hop
      exact ⟨p, hback p hp, hpid, hpi⟩
    · intro c hc d hd; exact hw.noDouble c (hmemc c hc) d (hmemc d hd)
    · intro c hc op hop
      obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hc
      obtain ⟨j, _, p, hp, hpid⟩ := hpc' i c hi op hop
      exact (confirmed_iff _ _).mpr ⟨p, List.mem_of_getElem? hp, hpid⟩
    · exact hw.chainIds.sublist (List.take_sublist _ _)
    · show (x.world.seen ++ _).Pairwise _
      refine List.pairwise_append.mpr ⟨hw.seenIds,
        (hw.chainIds.sublist (List.drop_sublist _ _)).filter _, ?_⟩
      intro a ha b hb hab
      have := (List.mem_filter.mp hb).2
      simp only [Bool.not_eq_true', List.any_eq_false, beq_iff_eq] at this
      exact this a ha hab
    -- The rest of the invariant.
    · exact hpc'
    · show x.world.blocks.dropLast.sum ≤ (x.world.chain.take _).length
      rw [hdrop]; simp; omega
    · intro r hr
      obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hr
      have : (if a.block.any (x.world.blocks.length - 1 ≤ ·) = true then
          { a with block := none } else a).tx = a.tx := by split <;> rfl
      rw [this]; exact h.univ a ha
    · exact rowIds_mapRows (s := x.store)
        (f := fun r => if r.block.any (x.world.blocks.length - 1 ≤ ·) then
          { r with block := none } else r) (fun r => by
          cases hc : r.block.any (x.world.blocks.length - 1 ≤ ·) <;> simp)
        h.rowIds
    · intro r hr hb
      obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hr
      split at hb
      · cases hb
      · split <;> simp_all [h.pub a ha hb]
    · intro r hr k' hk'
      obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hr
      by_cases hcut : a.block.any (x.world.blocks.length - 1 ≤ ·) = true
      · rw [ite_t hcut] at hk'; cases hk'
      · rw [ite_f hcut] at hk' ⊢
        have hnot : k' < D.length := by
          rw [hk'] at hcut; simp at hcut; omega
        obtain ⟨_, i, hi, hs, hlt⟩ := h.hgt a ha k' hk'
        have hbl : k' < x.world.blocks.length := by rw [hD]; simp; omega
        have hi' : i < D.sum := by
          have := start_mono x.world (show k' + 1 ≤ D.length by omega)
          rw [hstartH] at this; have := hlt hbl; omega
        refine ⟨?_, i, ?_, ?_, ?_⟩
        · show k' ≤ x.world.blocks.dropLast.length
          rw [hdrop]; omega
        · show (x.world.chain.take _)[i]? = some a.tx
          rw [List.getElem?_take, ite_t (show i < x.world.chain.length - k by omega)]
          exact hi
        · show (x.world.blocks.dropLast.take k').sum ≤ i
          rw [hdrop, ← hstartD k' (by omega)]; exact hs
        · intro hk2
          show i < (x.world.blocks.dropLast.take (k' + 1)).sum
          rw [hdrop] at hk2 ⊢
          rw [← hstartD (k' + 1) (by omega)]; exact hlt hbl
    · intro d hd hrel
      have hrel' : x.world.chainRel owned d := by
        rcases hrel with h1 | ⟨op, hop, p, hp, hown⟩
        · exact Or.inl h1
        · exact Or.inr ⟨op, hop, p, hmemc p hp, hown⟩
      obtain ⟨r, hr, hrd, hrb⟩ := h.comp d (hmemc d hd) hrel'
      obtain ⟨k', hk'⟩ := Option.isSome_iff_exists.mp hrb
      have hlow : k' < D.length := by
        by_cases hc : k' < D.length
        · exact hc
        exfalso
        obtain ⟨_, i, hi, hs, _⟩ := h.hgt r hr k' hk'
        have := start_mono x.world (show D.length ≤ k' by omega)
        rw [hstartH] at this
        obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hd
        rw [List.getElem?_take] at hj
        split at hj
        · rename_i hjn
          rw [← hrd] at hj
          have := idx_unique hw.chainIds hi hj
          omega
        · cases hj
      refine ⟨r, List.mem_map.mpr ⟨r, hr, ?_⟩, hrd, hrb⟩
      rw [ite_f (by rw [hk']; simp; omega)]
    · show x.world.blocks.dropLast.sum = (x.world.chain.take _).length
      rw [hdrop]; simp; omega

/-! ## Every event, every trace

The world-only events and the wallet's own writes reduce to the lemmas
above. `XInv.world_congr` moves the invariant across a world change that
keeps the chain and the block sizes, which covers mempool arrivals (with a
new `seen`) and drops. -/

theorem XInv0.world_congr {w' : World} (h : XInv0 U owned w s) (hW : WInv w')
    (hc : w'.chain = w.chain) (hb : w'.blocks = w.blocks) : XInv0 U owned w' s := by
  have hst : w'.start = w.start := by funext k; simp [World.start, hb]
  have hrel : w'.chainRel owned = w.chainRel owned := by
    funext d; simp [World.chainRel, hc]
  refine ⟨⟨hW, ?_, ?_, h.univ, h.rowIds, h.pub, ?_, ?_⟩, ?_⟩
  · rw [hc]; exact h.pc
  · rw [hc, hb]; exact h.sz
  · rw [hc, hb, hst]; exact h.hgt
  · rw [hc, hrel]; exact h.comp
  · rw [hc, hb]; exact h.eq

theorem XInv0.store {s' : Store} (h : XInv0 U owned w s) (h' : XInv U owned w s') :
    XInv0 U owned w s' := ⟨h', h.eq⟩

theorem XInv0.mempool {md : Delivery} {x : Sys} (h : XInv0 U owned x.world x.store)
    {t : Tx} (ht : U t.id = t) :
    XInv0 U owned (x.mempoolStepD md t).world (x.mempoolStepD md t).store := by
  unfold Sys.mempoolStepD
  cases ha : x.world.acceptsMempool t with
  | false => simpa using h
  | true =>
    simp only [ite_true]
    have h1 : XInv0 U owned (x.world.addSeen t) x.store :=
      h.world_congr (addSeen_winv h.world ha) rfl rfl
    split
    · exact h1.store (h1.toXInv.recordUnmined ht)
    · exact h1

/-- One applied event preserves the invariant. -/
theorem XInv0.step {md bd : Delivery} (hb : CreditDelivery owned bd) {x : Sys}
    (h : XInv0 U owned x.world x.store) (ev : Event) (hU : ev.inU U)
    (hap : ev.applied = true) :
    XInv0 U owned (x.stepMB md bd ev).world (x.stepMB md bd ev).store := by
  cases ev with
  | mempool t => exact h.mempool hU
  | sendOk t => exact h.mempool hU
  | block txs =>
    obtain ⟨h1, hb1, hl1⟩ := h.toXInv.blockFold hb x.world.blocks.length txs x rfl hU
    exact XInv.closeBlock h1 (by rw [hb1]; exact h.eq) hl1
  | disconnect => exact h.disconnect
  | drop id =>
    exact h.world_congr (WInv.congr (w := x.world) rfl rfl h.world) rfl rfl
  | rebroadcast id => exact h.store (h.toXInv.rebroadcast _ id)
  | applyVerdict id m => exact h.store (h.toXInv.rebroadcast _ id)
  | remove id => exact h.store (h.toXInv.remove id)
  | sendFail t why =>
    cases why with
    | invalid => exact h.store (h.toXInv.remove t.id)
    | retained => exact h
  | author t =>
    show XInv0 U owned (if x.knows t then x else _).world (if x.knows t then x else _).store
    split
    · exact h
    · show XInv0 U owned x.world (x.store.swallow (x.store.recordUnminedE t))
      rw [← recordUnmined_swallow]
      exact h.store (h.toXInv.recordUnmined hU)
  | missedDisconnect => cases hap

/-- Every trace of applied events preserves the invariant. -/
theorem XInv0.run {md bd : Delivery} (hb : CreditDelivery owned bd) :
    ∀ (evs : List Event) (x : Sys), (∀ ev ∈ evs, ev.inU U ∧ ev.applied = true) →
      XInv0 U owned x.world x.store →
      XInv0 U owned (evs.foldl (Sys.stepMB md bd) x).world
        (evs.foldl (Sys.stepMB md bd) x).store := by
  intro evs
  induction evs with
  | nil => intro x _ h; exact h
  | cons ev evs ih =>
    intro x hev h
    have ⟨hU, hap⟩ := hev ev List.mem_cons_self
    exact ih _ (fun e he => hev e (List.mem_cons_of_mem _ he)) (h.step hb ev hU hap)

/-! ## The theorems

`confirmed_exact`: from the empty system, under any mempool delivery and any
block delivery that covers the credits, after any trace of applied events
the store's confirmed coins are the chain's. `blockErr_none`: in every
such state, the Go block path records any block without error, so the
syncer never stalls on one. -/

theorem confirmed_exact {md bd : Delivery} (hb : CreditDelivery owned bd)
    (U : TxId → Tx) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true)
    (op : OutPoint) :
    op ∈ (evs.foldl (Sys.stepMB md bd) Sys.empty).store.confirmedCoins owned ↔
      op ∈ (evs.foldl (Sys.stepMB md bd) Sys.empty).world.chainCoins owned :=
  (XInv0.run (U := U) hb evs Sys.empty hev xinv0_empty).exact op

/-- Inside a block every delivered, valid transaction records without
error. -/
theorem XInv.blockErr_none {bd : Delivery} (hb : CreditDelivery owned bd) (H : Nat) :
    ∀ (txs : List Tx) (x : Sys), XInv U owned x.world x.store →
      H = x.world.blocks.length → (∀ c ∈ txs, U c.id = c) → x.blockErr bd H txs = none := by
  intro txs
  induction txs with
  | nil => intro x _ _ _; rfl
  | cons c txs ih =>
    intro x h hH hU
    have hrest := ih _ (h.blockTx hb hH (hU c List.mem_cons_self))
      (by rw [blockTxStepD_blocks]; exact hH) (fun c' hc' => hU c' (List.mem_cons_of_mem _ hc'))
    unfold Sys.blockErr
    split
    · rename_i hacc
      simp only [Bool.and_eq_true] at hacc
      rw [recordMined_ok (fun r hr hb => h.conf hr hb) hacc.1 H]
      exact hrest
    · exact hrest

/-- After any trace of applied events, the next block records without
error: the block-path stall needs a disconnect the store never applied. -/
theorem blockErr_none {md bd : Delivery} (hb : CreditDelivery owned bd)
    (U : TxId → Tx) (evs : List Event) (hev : ∀ ev ∈ evs, ev.inU U ∧ ev.applied = true)
    (txs : List Tx) (hU : ∀ c ∈ txs, U c.id = c) :
    let x := evs.foldl (Sys.stepMB md bd) Sys.empty
    x.blockErr bd x.world.blocks.length txs = none :=
  (XInv0.run (U := U) hb evs Sys.empty hev xinv0_empty).toXInv.blockErr_none hb _ txs _ rfl hU

end Formal.Wallet
