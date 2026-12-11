import Formal.Fee
/-!
# Claim 3: the change dust rule

When the leftover value after fees is small, btcwallet drops the change
output and adds the value to the fee. The threshold is btcd's dust rule. v0.19
reimplemented it inside `txauthor` so the decision can be made before a change
script exists. This file shows the reimplementation decides exactly as the
old path did.

OLD decides "keep change" as

```
changeAmount != 0 && !txrules.IsDustOutput(change, DefaultRelayFeePerKb)
```

(`.worktrees/old-v0181/wallet/txauthor/author.go:154-155`). `IsDustOutput`
(old `txrules/rules.go:24-31`) returns false for NullData and otherwise calls
btcd `mempool.IsDust` (`btcd@v0.26.0` `mempool/policy.go:314-332`). That
returns true for unspendable scripts and otherwise compares against
`GetDustThreshold` (`policy.go:235-307`).

NEW decides it as

```
s.changeAmount != 0 && !isDustChange(s.changeAmount, s.changeInfo, 1000)
```

(`wallet/txauthor/author.go:416-419`, `isDustChange` at `:482-506`). The info
comes from the change account's address type (`changeScriptInfoOf`,
`wallet/tx_creator.go:583-601`; `waddrmgr/addr_type.go:291-329`).
`Complete` (`author.go:433`) rejects a kept change script whose size and
witness flag differ from that info.

Wallet-derived change scripts (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR, and P2WSH
for completeness) are never NullData and never unspendable, so the special
cases of `IsDustOutput` and `IsDust` do not apply. That is an assumption
about script templates, not about arithmetic, and the README records it.
-/
namespace Formal

/-! ## The two rules

Both sides compute `value * 1000 / (3 * spendSize) < relayFee` in int64 with
truncating division. They differ only in how they arrive at the spend size:
btcd from the real output, NEW from the declared script size and witness
flag. -/

/-- btcd `mempool.GetDustThreshold`, policy.go:235-307 (the comment block
elided): `3 * (SerializeSize + 41 + (witness ? 107/4 : 107))`. -/
def getDustThreshold (scriptLen : Nat) (isWitness : Bool) : Int :=
  let totalSize : Nat := txOutSize scriptLen + 41
  let totalSize := if isWitness then totalSize + 107 / 4 else totalSize + 107
  3 * (totalSize : Int)

/-- OLD: `IsDustOutput` → `IsDust` for a spendable, non-data script,
policy.go:331: `txOut.Value*1000/GetDustThreshold(txOut) < minRelayTxFee`,
int64 with truncating division. -/
def isDustOld (value : Int) (scriptLen : Nat) (isWitness : Bool) (relay : Int) : Bool :=
  decide ((wrapInt64 (value * 1000)).tdiv (getDustThreshold scriptLen isWitness) < relay)

/-- NEW `isDustChange`, txauthor/author.go:482-506. -/
def isDustChangeNew (amount : Int) (scriptSize : Nat) (isWitnessProgram : Bool)
    (relayFeePerKb : Int) : Bool :=
  let typicalInputSize := 41
  let typicalSigScriptSize := 107
  let dustSpendMultiple := 3
  let outputSize := txOutSize scriptSize                         -- :495-496
  let spendSize :=
    if isWitnessProgram then
      outputSize + typicalInputSize + typicalSigScriptSize / 4   -- :500-501
    else outputSize + typicalInputSize + typicalSigScriptSize    -- :498
  decide ((wrapInt64 (amount * 1000)).tdiv (dustSpendMultiple * (spendSize : Int))
    < relayFeePerKb)                                             -- :504-505

/-! ## Equivalence and range

`dust_new_eq_old` holds for every input, including amounts whose product
wraps, because the wrap is modeled identically on both sides.
`dust_no_wrap` shows the wrap never happens for a real amount. -/

/-- **Dust rule NEW == OLD**, for every amount, script size, witness flag
and relay fee (the int64 wrap is modeled identically on both sides, so this
holds even outside the MaxSatoshi range). -/
theorem dust_new_eq_old (amount : Int) (scriptSize : Nat) (w : Bool) (relay : Int) :
    isDustChangeNew amount scriptSize w relay = isDustOld amount scriptSize w relay := by
  cases w <;> simp [isDustChangeNew, isDustOld, getDustThreshold]

/-- No int64 wrap in `amount * 1000` for any valid amount. -/
theorem dust_no_wrap (amount : Int) (h0 : 0 ≤ amount) (h1 : amount ≤ MaxSatoshi) :
    wrapInt64 (amount * 1000) = amount * 1000 := by
  unfold wrapInt64 MaxSatoshi two63 two64 at *
  simp only
  split <;> omega

/-! ## Concrete limits

The familiar dust limits (546 sat for P2PKH, 294 for P2WPKH, 330 for P2TR)
fall out of the rule at the default relay fee. `dust_limits` checks each one
on both sides of the boundary, which pins the transcription to numbers a
reader can compare with btcd's tests. -/

/-- `waddrmgr.AddressType` change types and their
(`ScriptPubKeySize`, `PaysToWitnessProgram`), addr_type.go:291-329;
OLD used the same sizes (old createtx.go:468-476) and judged
`IsWitnessProgram` on the real script, which agrees for these templates. -/
inductive ChangeType | p2pkh | np2wpkh | p2wpkh | p2wsh | p2tr
  deriving DecidableEq, Repr

def ChangeType.info : ChangeType → Nat × Bool
  | .p2pkh => (25, false)
  | .np2wpkh => (23, false)
  | .p2wpkh => (22, true)
  | .p2wsh => (34, true)
  | .p2tr => (34, true)

/-- Smallest non-dust change at the default 1000 sat/kvB relay fee, per type:
546, 540, 294, 330, 330. Checked on both sides of the boundary for NEW (and
OLD by `dust_new_eq_old`). -/
def dustLimit : ChangeType → Int
  | .p2pkh => 546 | .np2wpkh => 540 | .p2wpkh => 294 | .p2wsh => 330 | .p2tr => 330

theorem dust_limits (ct : ChangeType) :
    isDustChangeNew (dustLimit ct - 1) ct.info.1 ct.info.2 1000 = true ∧
    isDustChangeNew (dustLimit ct) ct.info.1 ct.info.2 1000 = false := by
  cases ct <;> decide

end Formal
