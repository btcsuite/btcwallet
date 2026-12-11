import Formal.Dust
/-!
# Counterexamples

Each theorem in `UpperBound`, `Fee` and `Dust` that carries a side condition
has a matching counterexample here, showing the condition is needed. Each is
one concrete transaction, and every number is checked by the kernel
(`decide`), so the file doubles as a set of test vectors:

* CE1 and CE2 show the two hypotheses of `upper_bound_old` are necessary.
  CE1 is the real OLD bug; NEW fixes it.
* CE3 shows `fee_covers_actual` cannot be strengthened from floor rounding to
  the exact rational bound.
* CE4 shows the int64 wrap in the sat/kvB conversion that `val_exact`
  excludes.
* CE5 shows `ChangeFits` is necessary for `upper_bound_new`.
-/
namespace Formal
open ActualTx

/-! ## CE1: OLD underestimates when change is the 253rd output

1 P2TR key-path input, 252 caller outputs paying P2WPKH (22-byte scripts),
P2TR change (34 bytes) kept. OLD's output compact int is computed from
`len(txOuts) = 252` (1 byte) while the transaction has 253 outputs (3 bytes).
NEW counts the change (size.go:227, :241). -/
def ce1 (sig : Nat) : ActualTx :=
  { p2pkhSigs := [], p2trSigs := [sig], p2wpkhSigs := [], nestedSigs := [],
    txOuts := List.replicate 252 22, change := some 34 }

theorem ce1_old_underestimates :
    (ce1 64).vsize = 7925 ∧ (ce1 65).vsize = 7926 ∧
    estimateOld 0 1 0 0 (List.replicate 252 22) 34 = 7924 ∧
    estimateNew 0 1 0 0 (List.replicate 252 22) 34 = 7926 := by decide +kernel

/-- At 1 sat/vB min relay (1000 sat/kvB) OLD's fee then pays for 7924 vB
on a 7925-7926 vB transaction: the tx is below the requested rate. -/
theorem ce1_old_fee_below_rate :
    feeForSerializeSizeOld 1000 7924 = 7924 ∧ (7924 : Int) < 7925 := by decide

/-! ## CE2: OLD needs low-S signatures

5 P2PKH inputs with 73-byte (high-S, consensus-valid but non-standard) ECDSA
signatures plus 1 P2TR input (65-byte signature): OLD omits the five 1-byte empty stacks of the
P2PKH inputs. NEW still bounds it (`upper_bound_new` allows 73). Not reachable
with btcec signing (always low-S); shown to justify `SigBounds 72` in
`upper_bound_old`. -/
def ce2 : ActualTx :=
  { p2pkhSigs := List.replicate 5 73, p2trSigs := [65], p2wpkhSigs := [],
    nestedSigs := [], txOuts := [22], change := none }

theorem ce2_old_needs_low_s :
    ce2.vsize = 846 ∧ estimateOld 5 1 0 0 [22] 0 = 845 ∧
    estimateNew 5 1 0 0 [22] 0 = 846 := by decide

/-! ## CE3: the fee does not cover `rate × weight / 1000` exactly

253 sat/kw (≈ 1.012 sat/vB), 2 P2TR key-path inputs with 64-byte
(default-sighash) signatures, one P2WPKH output, no change. NEW estimate 157 vB,
fee = floor(1012 * 157 / 1000) = 158 sat, actual weight 626 WU, and
253 * 626 / 1000 = 158.378 sat. The shortfall is below 1 sat and comes from
the truncating division in `CheckedFeeForSerializeSize` (same rounding as OLD
`FeeForSerializeSize`, and as lnd's own `SatPerKWeight.FeeForWeight`), not
from the vsize estimate. On this input mix OLD estimates 158 vB and charges
159 sat, so this is a case where F7's 1-vB reduction is visible in the fee. -/
def ce3 : ActualTx :=
  { p2pkhSigs := [], p2trSigs := [64, 64], p2wpkhSigs := [], nestedSigs := [],
    txOuts := [22], change := none }

theorem fee_rational_shortfall :
    estimateNew 0 2 0 0 [22] 0 = 157 ∧
    checkedFee (satPerKVByteVal (4 * 253)) 157 = some 158 ∧
    ce3.weight = 626 ∧
    1000 * (158 : Int) < 253 * 626 ∧
    -- floor semantics (`fee_covers_actual`) are met:
    (253 * 626 / 1000 : Int) ≤ 158 ∧
    -- OLD on the same inputs:
    estimateOld 0 2 0 0 [22] 0 = 158 ∧
    feeForSerializeSizeOld 1012 158 = 159 := by decide

/-! ## CE4: the int64 wrap in `NewSatPerKVByte` defeats the max-rate guard

`CalcSatPerKVByte` computes `fee * kilo` in int64 (pkg/btcunit/rates.go:281)
before the big.Rat is formed, and `validateTxIntent` compares the wrapped
rate against `DefaultMaxFeeRate` (tx_creator.go:485). A requested rate of
18,446,744,073,709,553 sat/kvB becomes 1 sat/kvB and passes both the
positivity and max checks. Reachable from lnd only with an absurd user rate
(e.g. `sat_per_vbyte = 18446744073710`, which lnd turns into
x = 18,446,744,073,710,000 sat/kvB with no cap, lnrpc/rpc_utils.go:259-273,
yielding Val = 448 sat/kvB). OLD had its own wrap in `FeeForSerializeSize`'s
product. Low severity: user-supplied garbage, not an adversarial path. -/
theorem val_wraps :
    satPerKVByteVal 18446744073709553 = 1 ∧
    satPerKVByteVal 18446744073710000 = 448 := by decide

/-! ## CE5: `ChangeFits` is necessary (legacy `NewUnsignedTransaction`)

`NewUnsignedTransaction` with `ChangeSource.ScriptSize = 0` and a NewScript
that returns an empty script keeps a 9-byte change output the estimate did not
count (author.go:185-192, and the comment at :441-442). Same in OLD. lnd does
not use this path in NEW (it goes through `SelectInputs`/`Complete`, where
`Complete` enforces the size). -/
def ce5 : ActualTx :=
  { p2pkhSigs := [], p2trSigs := [64], p2wpkhSigs := [], nestedSigs := [],
    txOuts := [22], change := some 0 }

theorem ce5_change_size_zero :
    ce5.vsize = 108 ∧ estimateNew 0 1 0 0 [22] 0 = 100 := by decide

end Formal
