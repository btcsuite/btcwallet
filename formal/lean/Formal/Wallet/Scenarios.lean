import Formal.Wallet.Run
/-!
# Concrete scenarios: the #1620 counterexample and the #1632 watch-depth
question

Every theorem here is closed by `decide` (kernel evaluation of the step
functions), so the traces double as test vectors.

Scripts: `1` is the wallet's, `2` the payer's, `3` a third party's. Funding
transaction `100` is confirmed and has outputs `A = 100:0` and `B i = 100:i`.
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

/-! ## U1: the #1620 shape on master

The payer replaces tx1 with tx2, which spends `A` and pays only the payer;
tx2 confirms. With `creditsOnly`, tx2 is never delivered. -/

/-- tx2: the replacement that pays the payer back. -/
def tx2 : Tx := ⟨3, [A], [⟨2, 950⟩]⟩

/-- The U1 trace. -/
def u1 : List Event := [.block [fund 0], .mempool tx1, .mempool tx2, .block [tx2]]

/-- On master the wallet keeps tx1's output spendable after tx2 confirms,
while the spec has no coin: the phantom of #1620. -/
theorem u1_master_phantom :
    (Sys.run .creditsOnly owned u1).store.spendable owned = [⟨2, 0⟩] ∧
    (Sys.run .creditsOnly owned u1).world.specSpendable owned = [] := by
  decide

/-- Under every input-watching rule, tx2 is delivered and tx1 is Replaced,
so the store agrees with the spec. -/
theorem u1_fixed_by_input_watch :
    (Sys.run .allUnmined owned u1).agrees owned ∧
    (Sys.run .ownedBranch owned u1).agrees owned ∧
    (Sys.run .ownedOnly owned u1).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned u1).agrees owned := by
  decide

/-- Before tx2 confirms, master has no phantom (tx1 can still confirm) but
overstates spendability: tx2 contests tx1 in the spec, and master never
sees tx2, so it selects tx1's output at minconf 0. -/
theorem u1_master_overselects_before_confirm :
    (Sys.run .creditsOnly owned (u1.take 3)).phantomFree owned = true ∧
    subset ((Sys.run .creditsOnly owned (u1.take 3)).store.spendable owned)
      ((Sys.run .creditsOnly owned (u1.take 3)).world.specSpendable owned) = false ∧
    (Sys.run .ownedOnly owned (u1.take 3)).agrees owned = true := by
  decide

/-! ## The #1632 cascade

`c 1` spends `A` and `B 1`; `c (i+1)` spends `B i` and `B (i+1)`. Each `c i`
conflicts `c (i-1)` on one coin, so each is an RBF replacement of the last in
the backend's mempool. -/

/-- The i-th hop of the cascade. -/
def c (i : Nat) : Tx := ⟨10 + i, [B (i - 1), B i], [⟨2, 900⟩]⟩

/-- A cascade of `n` hops after the wallet is paid. -/
def cascade (n : Nat) : List Event :=
  [.block [fund n], .mempool tx1] ++
    (List.range n).map fun i => .mempool (c (i + 1))

/-- The number of rows the store records. -/
def rowCount (rule : WatchRule) (evs : List Event) : Nat :=
  (Sys.run rule owned evs).store.rows.length

/-- The number of watched outpoints. -/
def watchCount (rule : WatchRule) (evs : List Event) : Nat :=
  let x := Sys.run rule owned evs
  (x.store.watchSet owned rule).eraseDups.length

/-- #1632 records every hop and watches every hop's inputs, depth 1 records
only the direct conflicter, depth 2 stops one hop later. -/
theorem cascade_growth :
    rowCount .allUnmined (cascade 8) = 9 ∧
    watchCount .allUnmined (cascade 8) = 10 ∧
    rowCount .ownedOnly (cascade 8) = 2 ∧
    rowCount .ownedBranch (cascade 8) = 2 ∧
    watchCount .ownedOnly (cascade 8) = 2 ∧
    rowCount .ownedBranchConflicts (cascade 8) = 3 ∧
    watchCount .ownedBranchConflicts (cascade 8) = 3 ∧
    rowCount .creditsOnly (cascade 8) = 1 := by
  decide

/-- In the cascade nothing confirms, so every hop is live and tx1 stays
contested by `c 1`: all input-watching rules agree with the spec. -/
theorem cascade_agrees :
    (Sys.run .allUnmined owned (cascade 8)).agrees owned ∧
    (Sys.run .ownedBranch owned (cascade 8)).agrees owned ∧
    (Sys.run .ownedOnly owned (cascade 8)).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned (cascade 8)).agrees owned := by
  decide

/-! ## Case 5: the direct conflicter dies through its other input

`c 1` spends `A` and `B 1`; then `x`, which spends only `B 1` and pays a
third party, confirms. In the spec `c 1` is dead, so tx1 is uncontested and
its coin is spendable. -/

/-- The confirmed spender of `B 1`. -/
def x5 : Tx := ⟨50, [B 1], [⟨3, 900⟩]⟩

/-- The case 5 trace. -/
def case5 : List Event := [.block [fund 1], .mempool tx1, .mempool (c 1), .block [x5]]

/-- #1632 and depth 2 see `x` and replace `c 1`: exact. Depth 1 does not
watch `B 1`, keeps `c 1` eligible and marks tx1's coin conflicted:
conservative (it understates, never overstates). -/
theorem case5_depth1_conservative :
    (Sys.run .allUnmined owned case5).agrees owned = true ∧
    (Sys.run .ownedBranchConflicts owned case5).agrees owned = true ∧
    (Sys.run .ownedOnly owned case5).store.spendable owned = [] ∧
    (Sys.run .ownedOnly owned case5).world.specSpendable owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedOnly owned case5).conservative owned = true ∧
    (Sys.run .ownedOnly owned case5).store.utxos owned = [⟨2, 0⟩] ∧
    (Sys.run .ownedBranch owned case5).store.spendable owned = [] ∧
    (Sys.run .ownedBranch owned case5).conservative owned = true := by
  decide

/-- #1631's verdict on `c 1` (missing inputs, no wallet-known unconfirmed
parent) heals depth 1. -/
theorem case5_depth1_healed_by_1631 :
    (Sys.run .ownedOnly owned (case5 ++ [.rebroadcast (c 1).id])).agrees owned
      = true := by
  decide

/-! ## The coordinator's residue: tx2{O,P}, tx3{P,R}, tx4{R,S}, tx4 confirmed

Here `c 1 = {A, B1}`, `c 2 = {B1, B2}`, `y = {B2, B3}` confirmed. `c 2` dies,
`c 1` stays live (A and B1 are unspent on chain), so tx1 stays contested. -/

/-- The confirmed third hop. -/
def y : Tx := ⟨60, [B 2, B 3], [⟨2, 900⟩]⟩

/-- The residue trace. -/
def residue : List Event :=
  [.block [fund 3], .mempool tx1, .mempool (c 1), .mempool (c 2), .block [y]]

/-- Every input-watching rule agrees with the spec here. -/
theorem residue_agrees :
    (Sys.run .allUnmined owned residue).agrees owned ∧
    (Sys.run .ownedBranch owned residue).agrees owned ∧
    (Sys.run .ownedOnly owned residue).agrees owned ∧
    (Sys.run .ownedBranchConflicts owned residue).agrees owned := by
  decide

/-! ## Case 6: the direct conflicter dies through a foreign unconfirmed parent

`q` spends `B 1` unconfirmed; `c6` spends `A` and `q:0`; then `q'` spends
`B 1` and confirms. `c6` is dead in the spec, but its watched prevout `q:0`
is never spent on chain. Every rule is conservative. -/

/-- The foreign unconfirmed parent. -/
def q : Tx := ⟨70, [B 1], [⟨2, 900⟩]⟩
/-- Its confirmed replacement. -/
def q' : Tx := ⟨71, [B 1], [⟨2, 800⟩]⟩
/-- The direct conflicter of tx1 built on `q`. -/
def c6 : Tx := ⟨72, [A, ⟨70, 0⟩], [⟨2, 1800⟩]⟩

/-- The case 6 trace. -/
def case6 : List Event :=
  [.block [fund 1], .mempool tx1, .mempool q, .mempool c6, .mempool q', .block [q']]

/-- Every input-watching rule understates here. -/
theorem case6_all_conservative :
    (Sys.run .allUnmined owned case6).store.spendable owned = [] ∧
    (Sys.run .ownedOnly owned case6).store.spendable owned = [] ∧
    (Sys.run .ownedBranchConflicts owned case6).store.spendable owned = [] ∧
    (Sys.run .allUnmined owned case6).world.specSpendable owned = [⟨2, 0⟩] := by
  decide

/-! ## U2: the paying transaction dies through a foreign unconfirmed parent

`p` spends `A` unconfirmed and pays the payer; tx1' spends `p:0` and pays the
wallet; `p'` spends `A` and confirms. tx1' is dead in the spec, but its
watched prevout `p:0` is never spent on chain: every rule keeps the phantom.
Only #1631's verdict removes it. -/

/-- The foreign unconfirmed parent. -/
def p : Tx := ⟨80, [A], [⟨2, 950⟩]⟩
/-- Its confirmed replacement. -/
def p' : Tx := ⟨81, [A], [⟨2, 900⟩]⟩
/-- The payment to the wallet built on `p`. -/
def tx1' : Tx := ⟨82, [⟨80, 0⟩], [⟨1, 900⟩]⟩

/-- The U2 trace. -/
def u2 : List Event := [.block [fund 0], .mempool p, .mempool tx1', .mempool p', .block [p']]

/-- Every rule is unsound in U2, and #1631 heals it. -/
theorem u2_all_unsound :
    (Sys.run .allUnmined owned u2).unsound owned = true ∧
    (Sys.run .ownedOnly owned u2).unsound owned = true ∧
    (Sys.run .ownedBranchConflicts owned u2).unsound owned = true ∧
    (Sys.run .allUnmined owned u2).store.spendable owned = [⟨82, 0⟩] ∧
    (Sys.run .allUnmined owned u2).world.specSpendable owned = [] ∧
    (Sys.run .ownedOnly owned (u2 ++ [.rebroadcast tx1'.id])).agrees owned
      = true := by
  decide

/-- The growth is linear in the number of hops: at 20 hops #1632 holds 21
rows and watches 22 outpoints, while depth 1 and depth 2 stay at 2 and 3. -/
theorem cascade_growth_20 :
    rowCount .allUnmined (cascade 20) = 21 ∧
    watchCount .allUnmined (cascade 20) = 22 ∧
    rowCount .ownedOnly (cascade 20) = 2 ∧
    rowCount .ownedBranch (cascade 20) = 2 ∧
    rowCount .ownedBranchConflicts (cascade 20) = 3 := by
  decide +kernel

/-! ## U3: depth 1 misses a dead recorded parent of an owned row

`t0 = {A, B2}` pays the wallet. The payer replaces it in the mempool with
`d1 = {A, B1}`, which is recorded because it spends the watched `A`, and then
pays the wallet again from `d1`'s change with `t3 = {d1:0}`. A confirmed `y`
spends `B2` and replaces `t0`. Then a confirmed `x` spends `B1`, so `d1` and
`t3` are dead. Depth 1 does not watch `B1` (`d1` owns nothing), so `t3` stays
a spendable phantom. Watching owned branches (`t3`'s unmined ancestors) or
every unmined row sees `x`. -/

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

/-- The U3 trace. -/
def u3 : List Event :=
  [.block [fund 2], .mempool t0, .mempool d1, .mempool t3, .block [y3],
   .block [x3]]

/-- Depth 1 is unsound in U3; owned branches, owned branches plus
conflicters, and #1632 are exact. -/
theorem u3_depth1_unsound :
    (Sys.run .ownedOnly owned u3).store.spendable owned = [⟨92, 0⟩] ∧
    (Sys.run .ownedOnly owned u3).world.specSpendable owned = [] ∧
    (Sys.run .ownedBranch owned u3).agrees owned = true ∧
    (Sys.run .ownedBranchConflicts owned u3).agrees owned = true ∧
    (Sys.run .allUnmined owned u3).agrees owned = true := by
  decide +kernel

/-- #1631 heals U3 under depth 1, but only through `d1`'s own verdict: `t3`
has a wallet-known unconfirmed parent (`d1`), so the guard skips `t3`, while
`d1` (Published, no wallet-known unconfirmed parent) is invalidated and its
descendant `t3` fails with it. -/
theorem u3_depth1_healed_by_1631 :
    (Sys.run .ownedOnly owned (u3 ++ [.rebroadcast d1.id])).agrees owned
      = true := by
  decide +kernel

/-! ## U4: owned branches miss a parent that #1632 records by luck

`c1 = {A, B1}` replaces the payment `tx1 = {A}` and is recorded under both
rules. `p4 = {B1, B2}` replaces `c1` in the mempool; #1632 records it because
`B1` is watched (an input of the unmined `c1`), owned branches do not (`c1`
owns nothing and has no owned descendant). The payer then pays the wallet with
`t4 = {p4:0}`. A confirmed `x4 = {B2}` kills `p4` and so `t4`. #1632 watches
`B2` (an input of the recorded `p4`) and is exact; owned branches only watch
`p4:0` and keep `t4` as a phantom. This is the U2 shape (an unrecorded
unconfirmed parent), which #1632 escapes only because `p4` happened to
conflict a recorded row. #1631 heals it under owned branches. -/

/-- The replacement of tx1. -/
def c4 : Tx := ⟨100, [A, B 1], [⟨2, 1900⟩]⟩
/-- The replacement of `c4`. -/
def p4 : Tx := ⟨101, [B 1, B 2], [⟨2, 1950⟩]⟩
/-- The payment built on `p4`. -/
def t4 : Tx := ⟨102, [⟨101, 0⟩], [⟨1, 1900⟩]⟩
/-- The confirmed spender of `B 2`. -/
def x4 : Tx := ⟨103, [B 2], [⟨3, 900⟩]⟩

/-- The U4 trace. -/
def u4 : List Event :=
  [.block [fund 2], .mempool tx1, .mempool c4, .mempool p4, .mempool t4,
   .block [x4]]

/-- #1632 is exact in U4, owned branches overstate, and #1631 heals them. -/
theorem u4_owned_branch_misses_unrecorded_parent :
    (Sys.run .allUnmined owned u4).agrees owned = true ∧
    (Sys.run .ownedBranch owned u4).store.spendable owned = [⟨102, 0⟩] ∧
    (Sys.run .ownedBranch owned u4).world.specSpendable owned = [] ∧
    (Sys.run .ownedBranch owned (u4 ++ [.rebroadcast t4.id])).agrees owned
      = true := by
  decide +kernel

/-! ## Orphan verdict (#1631): unsound, and healed on confirmation

The payer's unconfirmed `p5 = {A}` funds the wallet payment `t5 = {p5:0}`.
The backend drops `p5` (a btcd restart), so the rebroadcast of `t5` is refused
for missing inputs even though both can still confirm. #1631 fails `t5`; the
store then understates. When `p5` and `t5` confirm, `t5` is delivered (it
pays the wallet), its Failed row is reused, and the store agrees again. -/

/-- The foreign unconfirmed parent. -/
def p5 : Tx := ⟨110, [A], [⟨2, 950⟩]⟩
/-- The wallet payment built on it. -/
def t5 : Tx := ⟨111, [⟨110, 0⟩], [⟨1, 900⟩]⟩

/-- The orphan trace, up to the verdict. -/
def orphan : List Event :=
  [.block [fund 0], .mempool p5, .mempool t5, .drop p5.id, .rebroadcast t5.id]

/-- The orphan verdict fails a live transaction; confirmation heals it. -/
theorem orphan_verdict_unsound_then_heals :
    (Sys.run .ownedBranch owned orphan).world.specSpendable owned = [⟨111, 0⟩] ∧
    (Sys.run .ownedBranch owned orphan).store.spendable owned = [] ∧
    (Sys.run .ownedBranch owned (orphan ++ [.block [p5, t5]])).agrees owned
      = true := by
  decide +kernel

/-! ## Pay chains grow every input-watching rule alike

When the payer RBFs the payment itself, every replacement pays the wallet,
so every rule records it and watches its inputs. Growth in the number of
rows is therefore not what separates the rules. -/

/-- The payer replaces its payment `n` times, each time adding a coin. -/
def payChain (n : Nat) : List Event :=
  [.block [fund n]] ++
    (List.range n).map fun i => .mempool ⟨300 + i, [A, B (i + 1)], [⟨1, 900 - i⟩]⟩

/-- At 20 replacements, depth 1, owned branches and #1632 all hold 20 rows
and 41 watched outpoints. -/
theorem payChain_growth_equal :
    rowCount .ownedOnly (payChain 20) = 20 ∧
    rowCount .ownedBranch (payChain 20) = 20 ∧
    rowCount .allUnmined (payChain 20) = 20 ∧
    watchCount .ownedOnly (payChain 20) = 41 ∧
    watchCount .ownedBranch (payChain 20) = 41 ∧
    watchCount .allUnmined (payChain 20) = 41 := by
  decide +kernel

/-! ## What does separate #1632: rows with no wallet-adjacent input

Under #1632 the cascade records `c 2 .. c n`, none of which spends a wallet
coin or an input of a wallet transaction. When `c n` confirms, only
`c (n-1)` conflicts it and is Replaced; `c 1 .. c (n-2)` stay eligible and
Published, so they stay watched and are rebroadcast for as long as their
inputs stay unspent. Owned branches never record them. Both rules agree with
the spec here: the extra rows are harmless to balances but are permanent
foreign history. -/

/-- The ids of the eligible unmined rows. -/
def eligibleUnminedIds (rule : WatchRule) (evs : List Event) : List Nat :=
  let x := Sys.run rule owned evs
  (x.store.rows.filter fun r => r.block.isNone && x.store.eligible r).map (·.tx.id)

/-- After `c 8` confirms, #1632 keeps tx1 and `c 1 .. c 6` eligible (ids 11
to 16) and Replaces only `c 7`; owned branches hold only tx1 and `c 1`. -/
theorem cascade_confirm_leaves_foreign_rows :
    eligibleUnminedIds .allUnmined (cascade 8 ++ [.block [c 8]]) =
      [2, 11, 12, 13, 14, 15, 16] ∧
    eligibleUnminedIds .ownedBranch (cascade 8 ++ [.block [c 8]]) = [2, 11] ∧
    (Sys.run .allUnmined owned (cascade 8 ++ [.block [c 8]])).agrees owned = true ∧
    (Sys.run .ownedBranch owned (cascade 8 ++ [.block [c 8]])).agrees owned = true := by
  decide +kernel

/-! ## Ingest validity: a conflicting block transaction is dropped

After tx2 confirms, tx1 spends a spent coin, so the block that carries it
keeps nothing. (The Go syncer would abort the whole batch on the confirmed
conflict; the model drops the invalid transaction, which is what a valid
chain looks like.) -/

theorem conflicting_block_tx_dropped :
    ((Sys.run .ownedBranch owned
      [.block [fund 0], .mempool tx1, .block [tx2], .block [tx1]]).world.chain.map
        (·.id)) = [1, 3] := by
  decide +kernel

/-! ## Orphan verdicts that overstate

A wrong verdict on a row that spends a wallet coin frees that coin in the
store while the live transaction still spends it in the spec: a phantom,
under every rule (the verdict does not depend on the watch rule). The same
happens to the input of a wallet child of the orphan, and that phantom
outlives the orphan's own confirmation: the reuse of the Failed row heals
only the confirmed row, and the child stays Failed until it confirms. -/

/-- A confirmed wallet coin `120:0`. -/
def w7 : Tx := ⟨120, [], [⟨1, 1000⟩]⟩
/-- A foreign unconfirmed parent. -/
def p7 : Tx := ⟨121, [A], [⟨2, 950⟩]⟩
/-- A joint transaction: the wallet coin and the foreign output, paying a
third party. -/
def t7 : Tx := ⟨122, [⟨120, 0⟩, ⟨121, 0⟩], [⟨3, 1800⟩]⟩

/-- The backend drops `p7`, and the verdict fails `t7`. -/
def orphanSpend : List Event :=
  [.block [fund 0, w7], .mempool p7, .mempool t7, .drop p7.id, .rebroadcast t7.id]

/-- After the verdict the wallet coin `120:0` is listed again while the live
`t7` spends it; confirmation of `p7` and `t7` heals it. -/
theorem orphan_spend_phantom :
    (Sys.run .ownedBranch owned orphanSpend).store.utxos owned = [⟨120, 0⟩] ∧
    (Sys.run .ownedBranch owned orphanSpend).world.specUtxos owned = [] ∧
    (Sys.run .allUnmined owned orphanSpend).store.utxos owned = [⟨120, 0⟩] ∧
    (Sys.run .ownedBranch owned (orphanSpend ++ [.block [p7, t7]])).agrees owned
      = true := by
  decide +kernel

/-- A wallet child of the orphan payment `t5`. -/
def t6 : Tx := ⟨112, [⟨111, 0⟩], [⟨1, 800⟩]⟩

/-- The orphan trace with a wallet child recorded before the verdict. -/
def orphanChild : List Event :=
  [.block [fund 0], .mempool p5, .mempool t5, .mempool t6, .drop p5.id,
    .rebroadcast t5.id]

/-- The verdict fails `t5` and `t6`. When `t5` confirms its row is reused,
but `t6` stays Failed, so `111:0` is a phantom (the live `t6` spends it) and
`112:0` is missing. Only `t6`'s own confirmation restores agreement. -/
theorem orphan_child_phantom_after_heal :
    (Sys.run .ownedBranch owned (orphanChild ++ [.block [p5, t5]])).store.utxos owned
      = [⟨111, 0⟩] ∧
    (Sys.run .ownedBranch owned (orphanChild ++ [.block [p5, t5]])).world.specUtxos owned
      = [⟨112, 0⟩] ∧
    (Sys.run .ownedBranch owned
      (orphanChild ++ [.block [p5, t5], .block [t6]])).agrees owned = true := by
  decide +kernel

end Formal.Wallet.Scenarios
