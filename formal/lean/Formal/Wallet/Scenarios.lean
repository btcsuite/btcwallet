import Formal.Wallet.Run
/-!
# 5. Scenarios: concrete traces, checked by evaluation

`Run` defined how a trace moves the world and the store; this file runs
concrete traces and states what each watch rule's store lists at the end,
next to what the spec lists. Every theorem is closed by kernel evaluation
of the step functions (`decide`, or `decide +kernel` where the elaborator's
`Decidable` instance search would be too slow), so each trace is also a
conformance vector (`Vectors`). The general theorems start in `Facts` (next).

The traces answer five questions, in this order:

1. Does master list a phantom after a replacement confirms (#1620)? Yes,
   and watching the inputs of recorded rows removes it.
2. Does #1632's rule (watch the inputs of every unmined row) grow without
   bound? Yes, under an RBF cascade of foreign transactions; the
   owned-branch rule does not, and pay chains grow every rule alike.
3. What does each rule still get wrong? A transaction that dies through an
   input the wallet does not watch: a direct conflicter that dies
   (understatement), and a payment whose unrecorded parent dies
   (overstatement, every rule). The #1631 verdict heals the latter, and is
   itself wrong when the backend merely dropped a live parent.
4. What does a reorg do? It revives transactions the store marked Replaced,
   which the store never revisits: a revived payment is hidden, its child
   refused, and a wallet coin it spends listed as a phantom.
5. What does a late mempool notice do? SQL refuses the loser of a double
   spend when the winner is a recorded confirmed row; kvdb only when the
   contested input is a wallet credit. Neither refuses when the winner was
   never delivered.

## Cast

Scripts: `1` is the wallet's, `2` the payer's, `3` a third party's. The
funding transaction `fund n` has id `1`, is confirmed first in every trace,
and has the payer's coins `A = 1:0` and `B i = 1:i`. Transaction ids are
chosen per scenario and increase along each trace, as the model requires.
-/
namespace Formal.Wallet.Scenarios
open Formal.Wallet

/-- The wallet owns script 1. -/
def owned : List Script := [1]

/-- Coin `i` of the confirmed funding transaction. -/
def B (i : Nat) : OutPoint := ⟨1, i⟩

/-- The coin the payer first pays the wallet from. -/
def A : OutPoint := B 0

/-- Confirmed funding: `n + 1` coins of the payer. -/
def fund (n : Nat) : Tx :=
  ⟨1, [], (List.range (n + 1)).map fun _ => ⟨2, 1000⟩⟩

/-- tx1: the payer pays the wallet from `A`. -/
def tx1 : Tx := ⟨2, [A], [⟨1, 900⟩]⟩

/-! ## 1. A replaced payment confirms elsewhere (#1620)

The trace:

1. `fund 0` confirms.
2. tx1 (id 2) spends `A` and pays the wallet; it is delivered (it pays an
   owned script) and recorded.
3. tx2 (id 3) spends `A` and pays the payer back: an RBF replacement that
   pays the wallet nothing.
4. tx2 confirms.

On master the watch set holds only credits, so tx2 is never delivered,
tx1 stays Published and eligible, and its output `2:0` stays listed. In the
spec tx1 is dead (tx2 confirmed a spend of `A`), so there is no coin. -/

/-- tx2: the replacement that pays the payer back. -/
def tx2 : Tx := ⟨3, [A], [⟨2, 950⟩]⟩

/-- The #1620 trace. -/
def replacedPayment : List Event :=
  [.block [fund 0], .mempool tx1, .mempool tx2, .block [tx2]]

/-- After step 4, master lists `2:0` while the spec lists nothing. -/
theorem replaced_payment_confirms_master_phantom :
    (Sys.run .creditsOnly owned replacedPayment).store.spendable owned = [⟨2, 0⟩] ∧
    (Sys.run .creditsOnly owned replacedPayment).world.specSpendable owned = [] := by
  decide

/-- Every input-watching rule watches `A` (an input of the unmined tx1), so
tx2 is delivered at step 3 and recorded, and at step 4 its confirmation
marks tx1 Replaced: the store agrees with the spec. -/
theorem replaced_payment_confirms_input_watch_exact :
    (Sys.run .allUnmined owned replacedPayment).agrees owned ∧
    (Sys.run .ownedBranch owned replacedPayment).agrees owned ∧
    (Sys.run .ownedOnly owned replacedPayment).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned replacedPayment).agrees owned := by
  decide

/-- Stopping after step 3: master has no phantom yet (tx1 can still
confirm), but it overstates the spendable view. tx2 contests tx1 in the
spec, master never sees tx2, so it would select `2:0` at minconf 0. -/
theorem replacement_in_mempool_master_overselects :
    (Sys.run .creditsOnly owned (replacedPayment.take 3)).phantomFree owned = true ∧
    subset ((Sys.run .creditsOnly owned (replacedPayment.take 3)).store.spendable owned)
      ((Sys.run .creditsOnly owned (replacedPayment.take 3)).world.specSpendable owned)
      = false ∧
    (Sys.run .ownedOnly owned (replacedPayment.take 3)).agrees owned = true := by
  decide

/-! ### The replacement arrives first

1. `fund 0` confirms.
2. tx2 spends `A` and pays the payer. Nothing watches `A` yet, so no rule
   records it.
3. tx1 spends `A` and pays the wallet; recorded.

Both are live and conflict, so the spec calls `2:0` contested. No store
holds tx2, so every rule lists `2:0` as spendable. No rule lists a phantom:
`2:0` is still a coin. This is why `Safety` targets the coins, not the
spendable view. -/

/-- Every rule oversells `2:0` and none lists a phantom. -/
theorem replacement_first_every_rule_overselects :
    (Sys.run .allUnmined owned [.block [fund 0], .mempool tx2, .mempool tx1]).store.spendable
      owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedBranch owned [.block [fund 0], .mempool tx2, .mempool tx1]).store.spendable
      owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedBranch owned [.block [fund 0], .mempool tx2, .mempool tx1]).world.specSpendable
      owned = [] ∧
    (Sys.run .allUnmined owned [.block [fund 0], .mempool tx2, .mempool tx1]).phantomFree
      owned = true ∧
    (Sys.run .ownedBranch owned [.block [fund 0], .mempool tx2, .mempool tx1]).phantomFree
      owned = true := by
  decide

/-! ## 2. Growth: an RBF cascade of foreign transactions

The trace `rbfCascade n`:

1. `fund n` confirms.
2. tx1 pays the wallet from `A`.
3. For `i = 1 .. n`, `c i` (id `10 + i`) spends `B (i-1)` and `B i` and pays
   the payer. `c 1` conflicts tx1 on `A`, and each `c (i+1)` conflicts
   `c i` on `B i`, so each hop is an RBF replacement of the last.

Under #1632 every hop spends a watched input of the previous recorded hop,
so every hop is delivered, recorded, and adds its own inputs to the watch
set. Nothing in the cascade touches the wallet after `c 1`. -/

/-- The i-th hop of the cascade. -/
def c (i : Nat) : Tx := ⟨10 + i, [B (i - 1), B i], [⟨2, 900⟩]⟩

/-- A cascade of `n` hops after the wallet is paid. -/
def rbfCascade (n : Nat) : List Event :=
  [.block [fund n], .mempool tx1] ++
    (List.range n).map fun i => .mempool (c (i + 1))

/-- The number of rows the store records. -/
def rowCount (rule : WatchRule) (evs : List Event) : Nat :=
  (Sys.run rule owned evs).store.rows.length

/-- The number of watched outpoints. -/
def watchCount (rule : WatchRule) (evs : List Event) : Nat :=
  let x := Sys.run rule owned evs
  (x.store.watchSet owned rule).eraseDups.length

/-- At 8 hops #1632 holds 9 rows and watches 10 outpoints. Depth 1 and owned
branches record only tx1 and `c 1` (the direct conflicter), owned branches
plus conflicters one more, and master only tx1. -/
theorem rbf_cascade_grows_only_1632 :
    rowCount .allUnmined (rbfCascade 8) = 9 ∧
    watchCount .allUnmined (rbfCascade 8) = 10 ∧
    rowCount .ownedOnly (rbfCascade 8) = 2 ∧
    rowCount .ownedBranch (rbfCascade 8) = 2 ∧
    watchCount .ownedOnly (rbfCascade 8) = 2 ∧
    rowCount .ownedBranchConflicts (rbfCascade 8) = 3 ∧
    watchCount .ownedBranchConflicts (rbfCascade 8) = 3 ∧
    rowCount .creditsOnly (rbfCascade 8) = 1 := by
  decide

/-- The growth is linear in the number of hops: at 20 hops #1632 holds 21
rows and watches 22 outpoints, while the other rules stay at 2 and 3. -/
theorem rbf_cascade_20_hops :
    rowCount .allUnmined (rbfCascade 20) = 21 ∧
    watchCount .allUnmined (rbfCascade 20) = 22 ∧
    rowCount .ownedOnly (rbfCascade 20) = 2 ∧
    rowCount .ownedBranch (rbfCascade 20) = 2 ∧
    rowCount .ownedBranchConflicts (rbfCascade 20) = 3 := by
  decide +kernel

/-- Nothing confirms in the cascade, so every hop is live and tx1 stays
contested by `c 1`: every input-watching rule agrees with the spec. The
extra rows of #1632 cost storage and watch-set size, not correctness. -/
theorem rbf_cascade_all_exact :
    (Sys.run .allUnmined owned (rbfCascade 8)).agrees owned ∧
    (Sys.run .ownedBranch owned (rbfCascade 8)).agrees owned ∧
    (Sys.run .ownedOnly owned (rbfCascade 8)).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned (rbfCascade 8)).agrees owned := by
  decide

/-! ### What the extra rows do after the last hop confirms

Extend the cascade with a block carrying `c 8`. Only `c 7` conflicts it and
is Replaced. Under #1632, tx1 and `c 1 .. c 6` stay eligible and Published,
so they stay watched and are rebroadcast for as long as their inputs stay
unspent. Owned branches never recorded them. Both rules agree with the
spec: the rows are harmless to balances but are permanent foreign history.
This, not row count, is what separates the rules. -/

/-- The ids of the eligible unmined rows. -/
def eligibleUnminedIds (rule : WatchRule) (evs : List Event) : List Nat :=
  let x := Sys.run rule owned evs
  (x.store.rows.filter fun r => r.block.isNone && x.store.eligible r).map (·.tx.id)

/-- After `c 8` confirms, #1632 keeps ids 2 and 11 to 16 eligible; owned
branches keep 2 and 11. -/
theorem rbf_cascade_confirms_1632_keeps_foreign_rows :
    eligibleUnminedIds .allUnmined (rbfCascade 8 ++ [.block [c 8]]) =
      [2, 11, 12, 13, 14, 15, 16] ∧
    eligibleUnminedIds .ownedBranch (rbfCascade 8 ++ [.block [c 8]]) = [2, 11] ∧
    (Sys.run .allUnmined owned (rbfCascade 8 ++ [.block [c 8]])).agrees owned = true ∧
    (Sys.run .ownedBranch owned (rbfCascade 8 ++ [.block [c 8]])).agrees owned = true := by
  decide +kernel

/-! ### A payer that replaces its own payment

The trace `payerRbfChain n`:

1. `fund n` confirms.
2. For `i = 0 .. n-1`, the payer pays the wallet with `300 + i`, spending
   `A` and `B (i+1)`; each replaces the previous one on `A`.

Every replacement pays the wallet, so every rule records it and watches its
inputs. Growth alone therefore does not distinguish the rules. -/

/-- The payer replaces its payment `n` times, each time adding a coin. -/
def payerRbfChain (n : Nat) : List Event :=
  [.block [fund n]] ++
    (List.range n).map fun i => .mempool ⟨300 + i, [A, B (i + 1)], [⟨1, 900 - i⟩]⟩

/-- At 20 replacements, depth 1, owned branches and #1632 all hold 20 rows
and 41 watched outpoints. -/
theorem payer_rbf_chain_grows_all_rules_equally :
    rowCount .ownedOnly (payerRbfChain 20) = 20 ∧
    rowCount .ownedBranch (payerRbfChain 20) = 20 ∧
    rowCount .allUnmined (payerRbfChain 20) = 20 ∧
    watchCount .ownedOnly (payerRbfChain 20) = 41 ∧
    watchCount .ownedBranch (payerRbfChain 20) = 41 ∧
    watchCount .allUnmined (payerRbfChain 20) = 41 := by
  decide +kernel

/-! ## 3. Deaths through unwatched inputs

Every remaining error has one shape: a transaction dies because something
spends an input nobody watches, so its row keeps its old status. When the
row is a competitor of a wallet payment, the payment stays contested and
the store understates. When the row is the payment itself (or its
ancestor), the store overstates.

### A direct conflicter dies through its other input

1. `fund 1` confirms.
2. tx1 pays the wallet from `A`.
3. `c 1` spends `A` and `B 1`: it contests tx1.
4. `x5` spends only `B 1`, pays a third party, and confirms.

In the spec `c 1` is dead, so tx1 is uncontested and `2:0` is spendable. -/

/-- The confirmed spender of `B 1`. -/
def x5 : Tx := ⟨50, [B 1], [⟨3, 900⟩]⟩

/-- The trace. -/
def conflicterDies : List Event :=
  [.block [fund 1], .mempool tx1, .mempool (c 1), .block [x5]]

/-- #1632 and owned branches plus conflicters watch `B 1` (an input of the
recorded `c 1`), see `x5` and replace `c 1`: exact. Depth 1 and owned
branches do not watch `B 1` (`c 1` owns nothing), keep `c 1` eligible and
mark tx1's coin conflicted: they understate but never overstate. -/
theorem conflicter_dies_by_other_input_depth1_understates :
    (Sys.run .allUnmined owned conflicterDies).agrees owned = true ∧
    (Sys.run .ownedBranchConflicts owned conflicterDies).agrees owned = true ∧
    (Sys.run .ownedOnly owned conflicterDies).store.spendable owned = [] ∧
    (Sys.run .ownedOnly owned conflicterDies).world.specSpendable owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedOnly owned conflicterDies).conservative owned = true ∧
    (Sys.run .ownedOnly owned conflicterDies).store.utxos owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedBranch owned conflicterDies).store.spendable owned = [] ∧
    (Sys.run .ownedBranch owned conflicterDies).conservative owned = true := by
  decide

/-- A rebroadcast of `c 1` is refused for missing inputs (`B 1` is spent on
chain) and `c 1` has no recorded unconfirmed parent, so #1631 fails it and
depth 1 becomes exact. -/
theorem conflicter_dies_by_other_input_verdict_heals :
    (Sys.run .ownedOnly owned (conflicterDies ++ [.rebroadcast (c 1).id])).agrees owned
      = true := by
  decide

/-! ### A two-hop residue that stays live

1. `fund 3` confirms.
2. tx1 pays the wallet from `A`.
3. `c 1 = {A, B1}` contests tx1.
4. `c 2 = {B1, B2}` replaces `c 1` on `B1`.
5. `y = {B2, B3}` confirms.

`c 2` dies; `c 1` stays live (`A` and `B 1` are unspent on chain), so tx1
stays contested in the spec too. -/

/-- The confirmed third hop. -/
def y : Tx := ⟨60, [B 2, B 3], [⟨2, 900⟩]⟩

/-- The trace. -/
def twoHopResidue : List Event :=
  [.block [fund 3], .mempool tx1, .mempool (c 1), .mempool (c 2), .block [y]]

/-- Every input-watching rule agrees with the spec. -/
theorem two_hop_residue_all_exact :
    (Sys.run .allUnmined owned twoHopResidue).agrees owned ∧
    (Sys.run .ownedBranch owned twoHopResidue).agrees owned ∧
    (Sys.run .ownedOnly owned twoHopResidue).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned twoHopResidue).agrees owned := by
  decide

/-! ### A direct conflicter dies through a foreign unconfirmed parent

1. `fund 1` confirms.
2. tx1 pays the wallet from `A`.
3. `q` spends `B 1`, unconfirmed.
4. `c6` spends `A` and `q:0`: it contests tx1.
5. `q'` spends `B 1`, replacing `q`.
6. `q'` confirms.

`c6` is dead (its parent `q` is), but no rule records `q`, and the watched
prevout `q:0` is never spent on chain. Every rule understates. -/

/-- The foreign unconfirmed parent. -/
def q : Tx := ⟨70, [B 1], [⟨2, 900⟩]⟩
/-- Its confirmed replacement. -/
def q' : Tx := ⟨71, [B 1], [⟨2, 800⟩]⟩
/-- The direct conflicter of tx1 built on `q`. -/
def c6 : Tx := ⟨72, [A, ⟨70, 0⟩], [⟨2, 1800⟩]⟩

/-- The trace. -/
def conflicterParentDies : List Event :=
  [.block [fund 1], .mempool tx1, .mempool q, .mempool c6, .mempool q', .block [q']]

/-- Every input-watching rule hides `2:0`, which the spec can spend. -/
theorem conflicter_parent_dies_all_understate :
    (Sys.run .allUnmined owned conflicterParentDies).store.spendable owned = [] ∧
    (Sys.run .ownedOnly owned conflicterParentDies).store.spendable owned = [] ∧
    (Sys.run .ownedBranchConflicts owned conflicterParentDies).store.spendable owned
      = [] ∧
    (Sys.run .allUnmined owned conflicterParentDies).world.specSpendable owned
      = [⟨2, 0⟩] := by
  decide

/-! ### The payment dies through a foreign unconfirmed parent

1. `fund 0` confirms.
2. `p` spends `A` unconfirmed and pays the payer. It is not delivered.
3. tx1' spends `p:0` and pays the wallet: recorded, and `p:0` is watched.
4. `p'` spends `A`, replacing `p`. It spends nothing watched.
5. `p'` confirms.

tx1' is dead in the spec, but `p:0` is never spent on chain, and `A` was
never watched because `p` was never recorded. Every rule keeps `82:0`. -/

/-- The foreign unconfirmed parent. -/
def p : Tx := ⟨80, [A], [⟨2, 950⟩]⟩
/-- Its confirmed replacement. -/
def p' : Tx := ⟨81, [A], [⟨2, 900⟩]⟩
/-- The payment to the wallet built on `p`. -/
def tx1' : Tx := ⟨82, [⟨80, 0⟩], [⟨1, 900⟩]⟩

/-- The trace. -/
def paymentParentDies : List Event :=
  [.block [fund 0], .mempool p, .mempool tx1', .mempool p', .block [p']]

/-- Every rule overstates; a rebroadcast of tx1' is refused for missing
inputs (`p` is gone from the mempool and `p:0` is not confirmed), and #1631
fails it. -/
theorem payment_parent_dies_all_overstate :
    (Sys.run .allUnmined owned paymentParentDies).unsound owned = true ∧
    (Sys.run .ownedOnly owned paymentParentDies).unsound owned = true ∧
    (Sys.run .ownedBranchConflicts owned paymentParentDies).unsound owned = true ∧
    (Sys.run .allUnmined owned paymentParentDies).store.spendable owned = [⟨82, 0⟩] ∧
    (Sys.run .allUnmined owned paymentParentDies).world.specSpendable owned = [] ∧
    (Sys.run .ownedOnly owned (paymentParentDies ++ [.rebroadcast tx1'.id])).agrees owned
      = true := by
  decide

/-! ### Depth 1 misses a recorded parent of an owned row

1. `fund 2` confirms.
2. `t0 = {A, B2}` pays the wallet.
3. `d1 = {A, B1}` replaces `t0` and pays the payer; recorded, because it
   spends the watched `A`.
4. `t3 = {d1:0}` pays the wallet from `d1`'s change.
5. `y3 = {B2}` confirms and kills `t0`.
6. `x3 = {B1}` confirms and kills `d1` and so `t3`.

Depth 1 watches the inputs of owned rows only; `d1` owns nothing, so `B 1`
is not watched, `x3` is not delivered, and `t3` stays a phantom. Owned
branches include `d1` (an unmined ancestor of the owned `t3`) and see `x3`. -/

/-- The first payment. -/
def t0 : Tx := ⟨90, [A, B 2], [⟨1, 1500⟩]⟩
/-- Its mempool replacement, paying the payer. -/
def d1 : Tx := ⟨91, [A, B 1], [⟨2, 1900⟩]⟩
/-- The second payment, from the replacement's change. -/
def t3 : Tx := ⟨92, [⟨91, 0⟩], [⟨1, 1800⟩]⟩
/-- The confirmed spender of `B 2`. -/
def y3 : Tx := ⟨93, [B 2], [⟨2, 900⟩]⟩
/-- The confirmed spender of `B 1`. -/
def x3 : Tx := ⟨94, [B 1], [⟨2, 900⟩]⟩

/-- The trace. -/
def ownedParentDies : List Event :=
  [.block [fund 2], .mempool t0, .mempool d1, .mempool t3, .block [y3],
   .block [x3]]

/-- Depth 1 overstates; owned branches, owned branches plus conflicters,
and #1632 are exact. -/
theorem owned_parent_dies_depth1_overstates :
    (Sys.run .ownedOnly owned ownedParentDies).store.spendable owned = [⟨92, 0⟩] ∧
    (Sys.run .ownedOnly owned ownedParentDies).world.specSpendable owned = [] ∧
    (Sys.run .ownedBranch owned ownedParentDies).agrees owned = true ∧
    (Sys.run .ownedBranchConflicts owned ownedParentDies).agrees owned = true ∧
    (Sys.run .allUnmined owned ownedParentDies).agrees owned = true := by
  decide +kernel

/-- #1631 heals depth 1, but only through `d1`'s own verdict: `t3` has a
recorded unconfirmed parent (`d1`), so the guard skips `t3`, while `d1` is
failed and its descendant `t3` fails with it. -/
theorem owned_parent_dies_verdict_on_parent_heals :
    (Sys.run .ownedOnly owned (ownedParentDies ++ [.rebroadcast d1.id])).agrees owned
      = true := by
  decide +kernel

/-! ### Owned branches miss a parent that #1632 records by luck

1. `fund 2` confirms.
2. tx1 pays the wallet from `A`.
3. `c4 = {A, B1}` replaces tx1; recorded under both rules (it spends `A`).
4. `p4 = {B1, B2}` replaces `c4`. #1632 records it, because `B 1` is an
   input of the unmined `c4`; owned branches do not, because `c4` owns
   nothing and has no owned descendant.
5. `t4 = {p4:0}` pays the wallet.
6. `x4 = {B2}` confirms and kills `p4` and so `t4`.

#1632 watches `B 2` (an input of its recorded `p4`) and is exact. Owned
branches watch only `p4:0` and keep `t4` as a phantom. This is the shape of
the payment-parent case above, which #1632 escapes only because `p4`
happened to conflict a recorded row. -/

/-- The replacement of tx1. -/
def c4 : Tx := ⟨100, [A, B 1], [⟨2, 1900⟩]⟩
/-- The replacement of `c4`. -/
def p4 : Tx := ⟨101, [B 1, B 2], [⟨2, 1950⟩]⟩
/-- The payment built on `p4`. -/
def t4 : Tx := ⟨102, [⟨101, 0⟩], [⟨1, 1900⟩]⟩
/-- The confirmed spender of `B 2`. -/
def x4 : Tx := ⟨103, [B 2], [⟨3, 900⟩]⟩

/-- The trace. -/
def unrecordedParentDies : List Event :=
  [.block [fund 2], .mempool tx1, .mempool c4, .mempool p4, .mempool t4,
   .block [x4]]

/-- #1632 is exact, owned branches overstate, and #1631 heals them. -/
theorem unrecorded_parent_dies_owned_branch_overstates :
    (Sys.run .allUnmined owned unrecordedParentDies).agrees owned = true ∧
    (Sys.run .ownedBranch owned unrecordedParentDies).store.spendable owned
      = [⟨102, 0⟩] ∧
    (Sys.run .ownedBranch owned unrecordedParentDies).world.specSpendable owned = [] ∧
    (Sys.run .ownedBranch owned
      (unrecordedParentDies ++ [.rebroadcast t4.id])).agrees owned = true := by
  decide +kernel

/-! ## 4. The #1631 verdict on an orphan

The verdict reads the backend's current mempool. When the backend loses a
live parent (an eviction or a restart), the child reads as missing inputs
although both can still confirm.

### The verdict fails a live payment; confirmation heals it

1. `fund 0` confirms.
2. `p5 = {A}` pays the payer, unconfirmed.
3. `t5 = {p5:0}` pays the wallet; recorded.
4. The backend drops `p5`.
5. The rebroadcast of `t5` is refused for missing inputs; `t5` has no
   recorded parent, so #1631 fails it.
6. (Extension) `p5` and `t5` confirm. `t5` pays the wallet, so it is
   delivered, and its Failed row is reused and confirmed. -/

/-- The foreign unconfirmed parent. -/
def p5 : Tx := ⟨110, [A], [⟨2, 950⟩]⟩
/-- The wallet payment built on it. -/
def t5 : Tx := ⟨111, [⟨110, 0⟩], [⟨1, 900⟩]⟩

/-- The trace, up to the verdict. -/
def parentDropped : List Event :=
  [.block [fund 0], .mempool p5, .mempool t5, .drop p5.id, .rebroadcast t5.id]

/-- After step 5 the store hides the live `111:0`; after step 6 it agrees. -/
theorem parent_dropped_verdict_fails_payment_then_confirm_heals :
    (Sys.run .ownedBranch owned parentDropped).world.specSpendable owned
      = [⟨111, 0⟩] ∧
    (Sys.run .ownedBranch owned parentDropped).store.spendable owned = [] ∧
    (Sys.run .ownedBranch owned (parentDropped ++ [.block [p5, t5]])).agrees owned
      = true := by
  decide +kernel

/-! ### The verdict frees a coin the orphan spends

1. `fund 0` and `w7` (a wallet coin `120:0`) confirm.
2. `p7 = {A}` pays the payer, unconfirmed.
3. `t7 = {120:0, p7:0}` pays a third party: a joint spend of a wallet coin
   and a foreign output. Recorded, since it spends a credit.
4. The backend drops `p7`.
5. The verdict fails `t7`.
6. (Extension) `p7` and `t7` confirm.

After step 5 the Failed `t7` no longer claims `120:0`, so the store lists
it, while the live `t7` still spends it in the spec: a phantom, under every
rule, because the verdict does not depend on the watch rule. -/

/-- A confirmed wallet coin `120:0`. -/
def w7 : Tx := ⟨120, [], [⟨1, 1000⟩]⟩
/-- A foreign unconfirmed parent. -/
def p7 : Tx := ⟨121, [A], [⟨2, 950⟩]⟩
/-- A joint transaction: the wallet coin and the foreign output, paying a
third party. -/
def t7 : Tx := ⟨122, [⟨120, 0⟩, ⟨121, 0⟩], [⟨3, 1800⟩]⟩

/-- The trace, up to the verdict. -/
def parentDroppedSpend : List Event :=
  [.block [fund 0, w7], .mempool p7, .mempool t7, .drop p7.id, .rebroadcast t7.id]

/-- After step 5 `120:0` is a phantom under owned branches and #1632; step 6
heals it. -/
theorem parent_dropped_verdict_frees_spent_coin :
    (Sys.run .ownedBranch owned parentDroppedSpend).store.utxos owned = [⟨120, 0⟩] ∧
    (Sys.run .ownedBranch owned parentDroppedSpend).world.specUtxos owned = [] ∧
    (Sys.run .allUnmined owned parentDroppedSpend).store.utxos owned = [⟨120, 0⟩] ∧
    (Sys.run .ownedBranch owned (parentDroppedSpend ++ [.block [p7, t7]])).agrees owned
      = true := by
  decide +kernel

/-! ### A wallet child of the orphan stays Failed

1. `fund 0` confirms.
2. `p5` pays the payer, unconfirmed.
3. `t5 = {p5:0}` pays the wallet.
4. `t6 = {t5:0}` is a wallet self-spend of `t5`'s output.
5. The backend drops `p5`.
6. The verdict fails `t5` and its descendant `t6`.
7. (Extension) `p5` and `t5` confirm; `t5`'s row is reused.
8. (Extension) `t6` confirms.

After step 7 `t6` is still Failed, so `111:0` is a phantom (the live `t6`
spends it) and `112:0` is missing. The reuse heals only the row that
confirms; each descendant heals on its own confirmation. -/

/-- A wallet child of the orphan payment `t5`. -/
def t6 : Tx := ⟨112, [⟨111, 0⟩], [⟨1, 800⟩]⟩

/-- The trace, up to the verdict. -/
def parentDroppedChild : List Event :=
  [.block [fund 0], .mempool p5, .mempool t5, .mempool t6, .drop p5.id,
    .rebroadcast t5.id]

/-- After step 7 the store lists `111:0` against the spec's `112:0`; after
step 8 they agree. -/
theorem parent_dropped_child_stays_failed_after_heal :
    (Sys.run .ownedBranch owned (parentDroppedChild ++ [.block [p5, t5]])).store.utxos
      owned = [⟨111, 0⟩] ∧
    (Sys.run .ownedBranch owned (parentDroppedChild ++ [.block [p5, t5]])).world.specUtxos
      owned = [⟨112, 0⟩] ∧
    (Sys.run .ownedBranch owned
      (parentDroppedChild ++ [.block [p5, t5], .block [t6]])).agrees owned = true := by
  decide +kernel

/-! ### The guard keeps a phantom while a recorded parent is unconfirmed

1. `fund 0` and `w8` (a wallet coin `130:0`) confirm.
2. `q8 = {130:0}` is a wallet self-payment, unconfirmed; recorded.
3. `p8 = {A}` pays the payer, unconfirmed; not recorded.
4. `r8 = {q8:0, p8:0}` pays the wallet: a joint transaction on a recorded
   and an unrecorded unconfirmed parent. Recorded.
5. `p8' = {A}` replaces `p8`; it spends nothing watched.
6. `p8'` confirms, killing `p8` and so `r8`.
7. A rebroadcast of `r8` reads as missing inputs (`p8:0` is gone), but the
   guard skips it: its recorded parent `q8` is unconfirmed.
8. A rebroadcast of `q8` is accepted: `q8` is live.
9. (Extension) `q8` confirms, and `r8` is rebroadcast again.

After step 8 the store lists `133:0` (a phantom) and misses `131:0`, which
the dead `r8` no longer spends, under every rule, and no verdict can fix it
until `q8` confirms. The guard exists so that a wallet-built chain is
judged by its parent (an evicted parent would otherwise fail its children),
but here the parent is live and the child dead. -/

/-- A confirmed wallet coin `130:0`. -/
def w8 : Tx := ⟨130, [], [⟨1, 1000⟩]⟩
/-- A wallet self-payment. -/
def q8 : Tx := ⟨131, [⟨130, 0⟩], [⟨1, 990⟩]⟩
/-- A foreign unconfirmed parent. -/
def p8 : Tx := ⟨132, [A], [⟨2, 950⟩]⟩
/-- The joint payment on `q8` and `p8`. -/
def r8 : Tx := ⟨133, [⟨131, 0⟩, ⟨132, 0⟩], [⟨1, 1900⟩]⟩
/-- The replacement of `p8`. -/
def p8' : Tx := ⟨134, [A], [⟨2, 900⟩]⟩

/-- The trace, through both verdicts. -/
def recordedParentGuard : List Event :=
  [.block [fund 0, w8], .mempool q8, .mempool p8, .mempool r8, .mempool p8',
    .block [p8'], .rebroadcast r8.id, .rebroadcast q8.id]

/-- After step 8 both rules list the phantom `133:0`; after step 9 the store
agrees with the spec. -/
theorem recorded_parent_guard_keeps_phantom :
    (Sys.run .ownedBranch owned recordedParentGuard).store.utxos owned = [⟨133, 0⟩] ∧
    (Sys.run .allUnmined owned recordedParentGuard).store.utxos owned = [⟨133, 0⟩] ∧
    (Sys.run .ownedBranch owned recordedParentGuard).phantomFree owned = false ∧
    (Sys.run .ownedBranch owned
      (recordedParentGuard ++ [.block [q8], .rebroadcast r8.id])).agrees owned = true := by
  decide +kernel

/-! ## 5. Reorgs

A disconnect unmines the tip block's rows and keeps their statuses
(`trg_disconnect_transactions_before_block_delete`). A row the block's
transactions had Replaced or Failed stays so, although its transaction is
live again in the spec. The store invariant's `dead` field fails here, and
both failure directions follow.

### A replaced payment is not revived, and its child is refused

1. `fund 0` confirms.
2. tx1 pays the wallet from `A`; recorded.
3. tx2 replaces tx1; recorded (it spends the watched `A`).
4. tx2 confirms; tx1 becomes Replaced.
5. The block disconnects. tx2 returns to the mempool; tx1 is live again.
6. `k1 = {tx1:0}` spends the wallet's revived coin. `has_invalid_parent`
   refuses it: its recorded parent tx1 is Replaced.
7. (Extension) tx1 and `k1` confirm in the new chain.

After step 5 the store hides `2:0`, a live coin (understated, which is
safe). After step 6 it also misses `k1`. Step 7 heals both: tx1's Replaced
row is reused, and `k1`, which pays the wallet, is delivered and recorded
as confirmed. If instead tx2 confirms again, the store is exact at once. -/

/-- A wallet spend of tx1's output. -/
def k1 : Tx := ⟨4, [⟨2, 0⟩], [⟨1, 800⟩]⟩

/-- The trace through the disconnect. -/
def replacementDisconnected : List Event :=
  [.block [fund 0], .mempool tx1, .mempool tx2, .block [tx2], .disconnect]

theorem replacement_disconnected_payment_stays_replaced :
    (Sys.run .ownedBranch owned replacementDisconnected).store.utxos owned = [] ∧
    (Sys.run .ownedBranch owned replacementDisconnected).world.specUtxos owned
      = [⟨2, 0⟩] ∧
    (Sys.run .ownedBranch owned (replacementDisconnected ++ [.mempool k1])).store.rows.length
      = 2 ∧
    (Sys.run .ownedBranch owned (replacementDisconnected ++ [.mempool k1])).world.specUtxos
      owned = [⟨4, 0⟩] ∧
    (Sys.run .ownedBranch owned
      (replacementDisconnected ++ [.mempool k1, .block [tx1, k1]])).agrees owned = true ∧
    (Sys.run .ownedBranch owned (replacementDisconnected ++ [.block [tx2]])).agrees owned
      = true := by
  decide +kernel

/-! ### A revived spend of a wallet coin is a phantom

1. `fund 0` and `wr` (a wallet coin `140:0`) confirm.
2. `j1 = {140:0, A}` pays a third party; recorded (it spends a credit).
3. `j2 = {A}` replaces `j1`; recorded (it spends the watched `A`).
4. `j2` confirms; `j1` becomes Replaced and stops claiming `140:0`.
5. The block disconnects; `j1` is live again and still spends `140:0`.

After step 4 the store is exact: `140:0` is a coin again. After step 5 it
still lists `140:0`, while the live `j1` spends it: a phantom, under every
rule, until `j1` or `j2` confirms. -/

/-- A confirmed wallet coin `140:0`. -/
def wr : Tx := ⟨140, [], [⟨1, 1000⟩]⟩
/-- A joint spend of the wallet coin and the payer's `A`. -/
def j1 : Tx := ⟨141, [⟨140, 0⟩, A], [⟨3, 1900⟩]⟩
/-- The payer's replacement on `A`. -/
def j2 : Tx := ⟨142, [A], [⟨2, 950⟩]⟩

/-- The trace through the disconnect. -/
def revivedSpend : List Event :=
  [.block [fund 0, wr], .mempool j1, .mempool j2, .block [j2], .disconnect]

theorem replacement_disconnected_revived_spend_phantom :
    (Sys.run .ownedBranch owned (revivedSpend.take 4)).agrees owned = true ∧
    (Sys.run .ownedBranch owned revivedSpend).store.utxos owned = [⟨140, 0⟩] ∧
    (Sys.run .ownedBranch owned revivedSpend).world.specUtxos owned = [] ∧
    (Sys.run .allUnmined owned revivedSpend).phantomFree owned = false ∧
    (Sys.run .ownedBranch owned (revivedSpend ++ [.block [j2]])).agrees owned = true := by
  decide +kernel

/-! ## 6. Late mempool notices

Block events and mempool notices reach the syncer on separate channels, so
the notice for the losing side of a double spend can arrive after the block
that confirmed the winner. The model delays a notice by running the trace
with a delivery that withholds one transaction (`delayed`), then applies the
store's unmined insert to it on its own (`lateNotice`, `lateNoticeKvdb`).
The world is unchanged by the late notice: the transaction was seen before
the block, and is dead now.

The SQL insert refuses a transaction that conflicts any recorded confirmed
row. The kvdb insert refuses one only when a contested input is a confirmed
wallet credit (`Store.creditSpentConfirmed`). kvdb's coins are read with
`Store.utxosKvdb`, which has no eligibility walk. -/

/-- A delivery that withholds transaction `id` and otherwise follows `rule`. -/
def delayed (rule : WatchRule) (id : Nat) : Delivery :=
  fun x t => t.id != id && ruleDelivery rule owned x t

/-- Run a trace under a delivery. -/
def runD (d : Delivery) (evs : List Event) : Sys := evs.foldl (Sys.stepD d) Sys.empty

/-- The SQL store after a late notice for `t`. -/
def lateNotice (x : Sys) (t : Tx) : Sys := { x with store := x.store.recordUnmined t }

/-- The kvdb store after a late notice for `t`. -/
def lateNoticeKvdb (x : Sys) (t : Tx) : Sys :=
  { x with store := x.store.recordUnminedKvdb owned t }

/-! ### The wallet's own spend is bumped

1. `fund 0` and `wc` (a wallet coin `150:0`) confirm.
2. `s1 = {150:0}` pays a third party; its notice is delayed.
3. `s2 = {150:0}` replaces it with a higher fee; recorded.
4. `s2` confirms.
5. The notice for `s1` arrives.

The contested input is a wallet credit, so both stores refuse `s1`. -/

/-- A confirmed wallet coin `150:0`. -/
def wc : Tx := ⟨150, [], [⟨1, 1000⟩]⟩
/-- The wallet's first spend. -/
def s1 : Tx := ⟨151, [⟨150, 0⟩], [⟨3, 900⟩]⟩
/-- Its fee bump. -/
def s2 : Tx := ⟨152, [⟨150, 0⟩], [⟨3, 850⟩]⟩

/-- The trace up to the late notice. -/
def ownSpendBumped : List Event := [.block [fund 0, wc], .mempool s1, .mempool s2, .block [s2]]

theorem late_notice_own_spend_both_refuse :
    (lateNotice (runD (delayed .ownedBranch s1.id) ownSpendBumped) s1).store =
      (runD (delayed .ownedBranch s1.id) ownSpendBumped).store ∧
    (lateNoticeKvdb (runD (delayed .ownedBranch s1.id) ownSpendBumped) s1).store =
      (runD (delayed .ownedBranch s1.id) ownSpendBumped).store := by
  decide +kernel

/-! ### An incoming payment is bumped

1. `fund 0` confirms.
2. tx1 = `{A}` pays the wallet; its notice is delayed.
3. `tx1b = {A}` pays the wallet more; recorded.
4. `tx1b` confirms.
5. The notice for tx1 arrives.

The contested input `A` is the payer's, not a wallet credit. SQL refuses
tx1 (it conflicts the confirmed `tx1b` row); kvdb records it and lists the
dead `2:0`. A rebroadcast verdict on tx1 (missing inputs, no recorded
parent) removes it. -/

/-- The payer's fee bump of tx1. -/
def tx1b : Tx := ⟨5, [A], [⟨1, 950⟩]⟩

/-- The trace up to the late notice. -/
def paymentBumped : List Event := [.block [fund 0], .mempool tx1, .mempool tx1b, .block [tx1b]]

theorem late_notice_bumped_payment_kvdb_phantom :
    (lateNotice (runD (delayed .ownedBranch tx1.id) paymentBumped) tx1).store.utxos owned
      = [⟨5, 0⟩] ∧
    (lateNoticeKvdb (runD (delayed .ownedBranch tx1.id) paymentBumped) tx1).store.utxosKvdb
      owned = [⟨5, 0⟩, ⟨2, 0⟩] ∧
    (runD (delayed .ownedBranch tx1.id) paymentBumped).world.specUtxos owned = [⟨5, 0⟩] ∧
    ((lateNoticeKvdb (runD (delayed .ownedBranch tx1.id) paymentBumped) tx1).stepD
      (ruleDelivery .ownedBranch owned) (.rebroadcast tx1.id)).store.utxosKvdb owned
      = [⟨5, 0⟩] := by
  decide +kernel

/-! ### The killer was never delivered

1. `fund 1` confirms.
2. `tl = {A, B1}` pays the wallet; its notice is delayed.
3. `kl = {B1}` pays the payer. Nothing watches `B 1`: `tl` is not recorded.
4. `kl` confirms, killing `tl`. It is not delivered either.
5. The notice for `tl` arrives.

No recorded confirmed row conflicts `tl`, so both stores record it and list
the dead `160:0`, under every rule. A rebroadcast verdict heals it. -/

/-- The delayed payment. -/
def tl : Tx := ⟨160, [A, B 1], [⟨1, 1900⟩]⟩
/-- Its unseen killer. -/
def kl : Tx := ⟨161, [B 1], [⟨2, 900⟩]⟩

/-- The trace up to the late notice. -/
def unseenKiller : List Event := [.block [fund 1], .mempool tl, .mempool kl, .block [kl]]

theorem late_notice_unseen_killer_both_phantom :
    (lateNotice (runD (delayed .ownedBranch tl.id) unseenKiller) tl).store.utxos owned
      = [⟨160, 0⟩] ∧
    (lateNotice (runD (delayed .allUnmined tl.id) unseenKiller) tl).store.utxos owned
      = [⟨160, 0⟩] ∧
    (lateNoticeKvdb (runD (delayed .ownedBranch tl.id) unseenKiller) tl).store.utxosKvdb
      owned = [⟨160, 0⟩] ∧
    (runD (delayed .ownedBranch tl.id) unseenKiller).world.specUtxos owned = [] ∧
    ((lateNotice (runD (delayed .ownedBranch tl.id) unseenKiller) tl).stepD
      (ruleDelivery .ownedBranch owned) (.rebroadcast tl.id)).store.utxos owned = [] := by
  decide +kernel

/-! ## 7. Ingest validity

1. `fund 0` confirms.
2. tx1 pays the wallet from `A`.
3. tx2 confirms, spending `A`.
4. A block carries tx1, which now spends a spent coin.

The block keeps nothing: tx1 is rejected at ingest. The Go syncer would
abort the whole batch on the confirmed conflict; the model drops the
invalid transaction, which is what a valid chain looks like. -/

theorem double_spend_block_tx_rejected :
    ((Sys.run .ownedBranch owned
      [.block [fund 0], .mempool tx1, .block [tx2], .block [tx1]]).world.chain.map
        (·.id)) = [1, 3] := by
  decide +kernel

/-! ## 8. A disconnect the store never applied

`DisconnectBlockWithOps` (`wallet/internal/db/txstore_common.go:1987`)
returns nil without a write when the notified block is not the stored one
or is still canonical. Both guards are right for a delayed event, and the
height-range removal that follows catches every orphaned height above the
proven fork. The model's `missedDisconnect` is the case the guards exist to
rule out: the world loses its tip and the store keeps the rows confirmed in
it. Those rows are confirmed but off the chain, which breaks `Inv0.conf`,
the one fact `Errors.recordMined_ok` needs. The block path then fails, and
in Go a failing block is retried forever.

1. `fund 0` confirms.
2. tx1 pays the wallet from `A`; recorded.
3. tx1 confirms at height 1.
4. The tip disconnects, and the store is not told. tx1 is back in the
   mempool; its row still says height 1.
5. The new height 1 carries `tx3 = {A}`, which also pays the wallet. It is
   delivered, and the store refuses it: the stale confirmed tx1 already
   spends `A` (`ErrTxInputConflict`).

5'. Alternatively the new chain re-mines tx1 one block later, at height 2.
   The store holds it confirmed at height 1, a different block
   (`ErrTxAlreadyExists`). In Go the block hashes differ even at the same
   height, and the block write itself fails with `ErrBlockMismatch`.

5''. If a disconnect does reach the store before that, at any height at or
   below the orphan, the range removal unmines tx1 and the store agrees
   with the spec again. -/

/-- The payer's replacement of tx1 that still pays the wallet. -/
def tx3 : Tx := ⟨3, [A], [⟨1, 950⟩]⟩

/-- Steps 1 to 4. -/
def missedTip : List Event :=
  [.block [fund 0], .mempool tx1, .block [tx1], .missedDisconnect]

theorem missed_disconnect_stalls_block_path :
    (Sys.run .ownedBranch owned missedTip).store.rows =
      [⟨tx1, .published, some 1⟩] ∧
    (Sys.run .ownedBranch owned missedTip).world.chain = [fund 0] ∧
    (Sys.run .ownedBranch owned missedTip).blockErr
      (ruleDelivery .ownedBranch owned) 1 [tx3] = some .inputConflict ∧
    (Sys.run .ownedBranch owned (missedTip ++ [.block []])).blockErr
      (ruleDelivery .ownedBranch owned) 2 [tx1] = some .alreadyExists ∧
    (Sys.run .ownedBranch owned (missedTip ++ [.disconnect])).agrees owned = true ∧
    (Sys.run .ownedBranch owned (missedTip ++ [.disconnect, .block [fund 0], .block [tx3]])).agrees owned = true := by
  decide +kernel

/-! ## 9. The wallet's own transactions

`Wallet.Broadcast` (`wallet/tx_publisher.go:343`) records the wallet's
transaction as a Published row before it sends it (`author`), so the
inputs are claimed before any network reply. The send then lands
(`sendOk`), is refused as malformed and cleaned up (`sendFail .invalid`,
`shouldRemoveTx`, `:1062`), or is refused for any other reason and kept
(`sendFail .retained`, `ErrTxRetained`). The user can delete an unmined row
at any time (`remove`, `handleDeleteUnconfirmedTx`,
`wallet/tx_writer.go:177`).

The cast: the wallet's confirmed coins `wa = 200:0` and `wb = 201:0`; `a1`
spends `wa`, pays a third party and returns change `202:1`; `u1` spends
`wb`; `c1` spends `a1`'s change; `a2` is the wallet's fee bump of `a1`. -/

/-- A confirmed wallet coin. -/
def wa : Tx := ⟨200, [], [⟨1, 1000⟩]⟩
/-- A second confirmed wallet coin. -/
def wb : Tx := ⟨201, [], [⟨1, 500⟩]⟩
/-- The wallet pays a third party from `wa`, with change `202:1`. -/
def a1 : Tx := ⟨202, [⟨200, 0⟩], [⟨3, 600⟩, ⟨1, 390⟩]⟩
/-- An unrelated wallet spend of `wb`. -/
def u1 : Tx := ⟨203, [⟨201, 0⟩], [⟨3, 490⟩]⟩
/-- A wallet child of `a1`'s change. -/
def c1 : Tx := ⟨204, [⟨202, 1⟩], [⟨1, 380⟩]⟩
/-- The wallet's fee bump of `a1`: the same input, less change. -/
def a2 : Tx := ⟨205, [⟨200, 0⟩], [⟨3, 600⟩, ⟨1, 370⟩]⟩

/-! ### Authored change is listed before the network has it

1. `wa` confirms.
2. The wallet authors `a1`: a Published row claims `wa` and creates the
   change `202:1`.
3. The send fails for a policy reason; the row is retained.

The claim `authored_change_not_coin` (an authored transaction's change is
not a coin until the backend accepts it) fails: after step 2, and still
after step 3, the store lists `202:1` and the spec, which knows nothing of
`a1`, lists `200:0`. The claim on `200:0` is the point of recording first;
the change is the cost. A malformed refusal deletes the row and the store
agrees again; a successful send makes the spec catch up. -/

theorem authored_change_not_coin_fails :
    (Sys.run .ownedBranch owned [.block [wa], .author a1]).store.utxos owned = [⟨202, 1⟩] ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1]).world.specUtxos owned =
      [⟨200, 0⟩] ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendFail a1 .retained]).store.utxos
      owned = [⟨202, 1⟩] ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendFail a1 .invalid]).agrees
      owned = true ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendOk a1]).agrees owned = true := by
  decide +kernel

/-! ### Releasing a claim

The broadcast cleanup deletes only after a malformed or script refusal, so
the deleted transaction never reached a mempool, and the coin it released
is a spec coin (the `.invalid` case above). The user's delete has no such
guard: `DeleteUnminedTxWithOps` checks the row, not the backend.

1. `wa` confirms.
2. The wallet authors `a1` and the backend accepts it.
3. The user deletes `a1`.

`claim_release_sound` (a released coin is unspent in the spec) fails: the
store lists `200:0`, which the live `a1` spends, and misses the change
`202:1`. Bitcoin Core's `abandontransaction` refuses a transaction that is
still in its mempool for this reason. -/

theorem claim_release_sound_fails_on_user_remove :
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendOk a1, .remove a1.id]).store.utxos
      owned = [⟨200, 0⟩] ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendOk a1, .remove a1.id]).world.specUtxos
      owned = [⟨202, 1⟩] ∧
    (Sys.run .ownedBranch owned [.block [wa], .author a1, .sendOk a1, .remove a1.id]).phantomFree
      owned = false := by
  decide +kernel

/-! ### The wallet's own fee bump

1. `wa` and `wb` confirm.
2. The wallet sends `a1`, the unrelated `u1`, and `c1` on `a1`'s change.
3. The wallet bumps `a1` with `a2`, which spends the same `wa`.
4. `a2` confirms.

At step 4 the conflict pass marks `a1` Replaced and its child `c1` Failed,
and leaves `u1` Published: the bump's reach is exactly the conflicting
branch (`rbf_bounds` in `Lifecycle` is the general statement). The store
agrees with the spec throughout. -/

/-- The bump trace. -/
def ownBump : List Event :=
  [.block [wa, wb], .author a1, .sendOk a1, .author u1, .sendOk u1, .author c1, .sendOk c1,
   .author a2, .sendOk a2, .block [a2]]

theorem own_bump_replaces_only_its_branch :
    (Sys.run .ownedBranch owned ownBump).store.rows.map (fun r => (r.tx.id, r.status)) =
      [(200, .published), (201, .published), (202, .replaced), (203, .published),
       (204, .failed), (205, .published)] ∧
    (Sys.run .ownedBranch owned (ownBump.take 9)).agrees owned = true ∧
    (Sys.run .ownedBranch owned ownBump).agrees owned = true := by
  decide +kernel

/-! ### A retained child of an evicted parent is never released

1. `fund 0` confirms.
2. `pp` pays the wallet `210:0` from `A`; recorded.
3. The backend drops `pp` (eviction). It is still live: it can confirm.
4. The wallet authors `k2`, spending `210:0`. The send fails (the backend
   has no `pp`), and the row is retained.
5. The rebroadcast pass judges `k2`, then `pp`.

`EventuallyReleased` (a claim by a transaction the network does not have is
eventually released) fails. `k2` reads as missing inputs, but its recorded
parent `pp` is unconfirmed, so the #1631 guard skips it; `pp` itself is not
missing anything. Step 5 changes nothing, so no rebroadcast pass ever
releases `210:0`, which the spec lists as a coin. Only `pp` confirming or
dying, or a user delete, ends the claim. -/

/-- The evicted parent. -/
def pp : Tx := ⟨210, [A], [⟨1, 900⟩]⟩
/-- The wallet's spend of it. -/
def k2 : Tx := ⟨211, [⟨210, 0⟩], [⟨3, 800⟩]⟩

/-- Steps 1 to 4. -/
def retainedChild : List Event :=
  [.block [fund 0], .mempool pp, .drop pp.id, .author k2, .sendFail k2 .retained]

theorem eventually_released_fails_unconfirmed_parent :
    (Sys.run .ownedBranch owned retainedChild).store.utxos owned = [] ∧
    (Sys.run .ownedBranch owned retainedChild).world.specUtxos owned = [⟨210, 0⟩] ∧
    (Sys.run .ownedBranch owned retainedChild).world.missingInputs k2 = true ∧
    (Sys.run .ownedBranch owned (retainedChild ++ [.rebroadcast k2.id, .rebroadcast pp.id])).store =
      (Sys.run .ownedBranch owned retainedChild).store := by
  decide +kernel

/-! ## 10. A stale verdict across a disconnect

The #1631 pass reads the backend's verdict, then invalidates in a later
store write (`invalidateDeadUnminedTx`, `wallet/tx_publisher.go:524` on
`origin/pr/1631`). `applyVerdict id m` applies a verdict `m` read earlier.
Under master's rule:

1. `fund 0` confirms.
2. `tv` pays the wallet from `A`; recorded.
3. `kv` spends `A` and pays the payer; not delivered (nothing watches `A`).
4. `kv` confirms. `tv` is dead, still Published: the #1620 phantom.
5. The rebroadcast pass reads `tv`'s verdict: missing inputs, rightly.
6. `kv`'s block disconnects before the pass writes. `tv` is live again, in
   a race with `kv`, and its input `A` is available again.
7. The pass applies the verdict it read at step 5 and fails `tv`.

After step 7 a Failed row holds a live transaction, which breaks
`Inv0.dead`, and the store hides `tv`'s coin `220:0` while the spec lists
it. A fresh verdict at step 7 finds `A` available and leaves `tv` alone.
`stale_verdict_inv` (`Interleave`) shows the window needs the disconnect:
across mempool, block and drop events a stale verdict is as safe as a fresh
one. -/

/-- A payment to the wallet from `A`. -/
def tv : Tx := ⟨220, [A], [⟨1, 900⟩]⟩
/-- The payer's undelivered double spend of `A`. -/
def kv : Tx := ⟨221, [A], [⟨2, 950⟩]⟩

/-- Steps 1 to 4. -/
def staleVerdictPre : List Event := [.block [fund 0], .mempool tv, .mempool kv, .block [kv]]

/-- A verdict read before a disconnect and applied after it fails a live
payment and hides its coin; a fresh verdict leaves the payment Published
with its coin listed. The disconnect returns `kv` to the pool, so `tv` is
live only in the spec's sense (an unconfirmed race is undecided), and the
hidden coin matters only if `tv` goes on to confirm, where reuse heals the
row but not a wallet child the verdict also failed. -/
theorem stale_verdict_after_disconnect_fails_live_payment :
    (Sys.run .creditsOnly owned staleVerdictPre).world.missingInputs tv = true ∧
    (Sys.run .creditsOnly owned staleVerdictPre).world.live tv = false ∧
    (Sys.run .creditsOnly owned (staleVerdictPre ++ [.disconnect])).world.live tv = true ∧
    (Sys.run .creditsOnly owned (staleVerdictPre ++ [.disconnect])).world.missingInputs tv
      = false ∧
    (Sys.run .creditsOnly owned
      (staleVerdictPre ++ [.disconnect, .applyVerdict tv.id true])).store.rows =
      [⟨tv, .failed, none⟩] ∧
    (Sys.run .creditsOnly owned
      (staleVerdictPre ++ [.disconnect, .applyVerdict tv.id true])).store.utxos owned = [] ∧
    (Sys.run .creditsOnly owned
      (staleVerdictPre ++ [.disconnect, .applyVerdict tv.id true])).world.specUtxos owned =
      [⟨220, 0⟩] ∧
    (Sys.run .creditsOnly owned (staleVerdictPre ++ [.disconnect, .rebroadcast tv.id])).store.rows
      = [⟨tv, .published, none⟩] ∧
    (Sys.run .creditsOnly owned (staleVerdictPre ++ [.disconnect, .rebroadcast tv.id])).store.utxos
      owned = [⟨220, 0⟩] := by
  decide +kernel

/-! ## 11. Foreign rows whose anchor ended (D1)

#1632 records a foreign competitor: a transaction that spends a watched
foreign input of an unmined payment but creates and spends no credit. The
competitor is watched only through the payment's input. Each trace below
ends the payment's claim on that input by a different write, then confirms
the competitor. Nothing in the watch set covers it any more, so the block
is not delivered, and the store keeps the competitor as an eligible
unmined row of a transaction the chain has confirmed (`staleUnmined`). The
wallet rebroadcasts it at every entry into live mode. The syncer DST found
the rewind form on every store and scan mode.

1. `d1Rewind`: the competitor tx2 confirms and replaces tx1; a reorg
   unmines tx2 and leaves tx1 Replaced; tx2 confirms again.
2. `d1Verdict`: tx2 arrives in the mempool, the #1631 verdict fails tx1,
   tx2 confirms.
3. `d1Replace`: tx1 spends `A` and `B 1`; tx2 competes on `A`; a third
   transaction confirms a spend of `B 1`, which replaces tx1 but not tx2.
4. `d1Remove`: the user deletes tx1 while tx2 is recorded.

Each store is not anchored (`Store.allAnchored`) at the step that ends the
anchor. `Anchor` runs the same traces through the anchored step. -/

/-- Unmined rows with a live status whose transaction the chain confirmed:
listed as unconfirmed, rebroadcast, and never confirmed in the store. -/
def staleUnmined (x : Sys) : List TxId :=
  (x.store.rows.filter fun r =>
    r.block.isNone && r.status.isLive && x.world.confirmed r.tx.id).map (·.tx.id)

/-- A rewind strands the confirmed competitor. -/
def d1Rewind : List Event := [.block [fund 0], .mempool tx1, .block [tx2], .disconnect]

/-- A verdict strands the mempool competitor. -/
def d1Verdict : List Event :=
  [.block [fund 0], .mempool tx1, .mempool tx2, .applyVerdict tx1.id true]

/-- A payment from `A` and `B 1`. -/
def d1p : Tx := ⟨2, [A, B 1], [⟨1, 900⟩]⟩
/-- A competitor of d1p on `A` that pays the payer. -/
def d1c : Tx := ⟨3, [A], [⟨2, 950⟩]⟩
/-- A third party's spend of `B 1`. -/
def d1x : Tx := ⟨4, [B 1], [⟨3, 990⟩]⟩

/-- A confirmed spend of the payment's other input strands the competitor. -/
def d1Replace : List Event := [.block [fund 1], .mempool d1p, .mempool d1c, .block [d1x]]

/-- A delete strands the competitor. -/
def d1Remove : List Event := [.block [fund 0], .mempool tx1, .mempool tx2, .remove tx1.id]

/-- Under the owned-branch rule each write that ends the anchor leaves the
competitor stray, and when it confirms the store lists it as unmined. -/
theorem d1_raw_strands_competitor :
    (Sys.run .ownedBranch owned (d1Rewind.take 3)).store.allAnchored owned = true ∧
    (Sys.run .ownedBranch owned d1Rewind).store.allAnchored owned = false ∧
    staleUnmined (Sys.run .ownedBranch owned (d1Rewind ++ [.block [tx2]])) = [tx2.id] ∧
    (Sys.run .ownedBranch owned (d1Verdict.take 3)).store.allAnchored owned = true ∧
    (Sys.run .ownedBranch owned d1Verdict).store.allAnchored owned = false ∧
    staleUnmined (Sys.run .ownedBranch owned (d1Verdict ++ [.block [tx2]])) = [tx2.id] ∧
    (Sys.run .ownedBranch owned (d1Replace.take 3)).store.allAnchored owned = true ∧
    (Sys.run .ownedBranch owned d1Replace).store.allAnchored owned = false ∧
    staleUnmined (Sys.run .ownedBranch owned (d1Replace ++ [.block [d1c]])) = [d1c.id] ∧
    (Sys.run .ownedBranch owned (d1Remove.take 3)).store.allAnchored owned = true ∧
    (Sys.run .ownedBranch owned d1Remove).store.allAnchored owned = false ∧
    staleUnmined (Sys.run .ownedBranch owned (d1Remove ++ [.block [tx2]])) = [tx2.id] := by
  decide +kernel

/-- A late mempool notice: the competitor's notice is withheld until a
confirmed spend of the payment's other input replaced the payment. The
insert records it stray, and when it confirms the store lists it as
unmined. -/
theorem d1_raw_late_notice_strands_competitor :
    (lateNotice (runD (delayed .ownedBranch d1c.id) d1Replace) d1c).store.allAnchored owned
      = false ∧
    staleUnmined ((lateNotice (runD (delayed .ownedBranch d1c.id) d1Replace) d1c).stepD
      (ruleDelivery .ownedBranch owned) (.block [d1c])) = [d1c.id] := by
  decide +kernel

end Formal.Wallet.Scenarios
