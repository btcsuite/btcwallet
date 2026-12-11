import Formal.UpperBound
/-!
# Claim 2: the fee

`UpperBound` showed the size estimate is safe. This file asks whether the fee
computed from it is safe. It has three parts:

1. NEW's `CheckedFeeForSerializeSize` against OLD's `FeeForSerializeSize`:
   the same result wherever NEW does not report an error, and NEW never
   errors on the domain the builder admits.
2. lnd's rate conversion from sat/kw to sat/kvB through
   `btcunit.NewSatPerKVByte(...).Val()`: exact on the int64 domain.
3. `fee_covers_actual`: the composition. For lnd's rate, the fee NEW charges
   on its estimate covers the real transaction's weight at floor rounding.

Integer semantics matter here, so the model is explicit about them. Go
`btcutil.Amount` and `int` are int64. Signed arithmetic is `Int` with an
explicit two's-complement wrap (`wrapInt64`). Go's `/` on signed integers
truncates toward zero (`Int.tdiv`). `big.Int.Div` is Euclidean (`Int.ediv`,
Lean's `/` on `Int`).
-/
set_option linter.deprecated false
namespace Formal

/-! ## int64 arithmetic -/

/-- 2^63, one past the largest int64. -/
def two63 : Int := 9223372036854775808
/-- 2^64, the int64 modulus. -/
def two64 : Int := 18446744073709551616

/-- Two's-complement wrap of an integer into int64. -/
def wrapInt64 (z : Int) : Int :=
  let m := z % two64
  if m < two63 then m else m - two64

/-- `btcutil.MaxSatoshi`. -/
def MaxSatoshi : Int := 2100000000000000

/-! ## The two fee functions

Each line of `checkedFee` carries the line of `amounts.go` it comes from.
NEW detects multiplication overflow by dividing the wrapped product back by
the size (`:178`) and errors where OLD would silently clamp to MaxSatoshi.
-/

/-- NEW `CheckedFeeForSerializeSize`, wallet/txauthor/amounts.go:159-193.
`feeRateDivisor` is 1000. `none` is any error return. -/
def checkedFee (feeRatePerKb txSerializeSize : Int) : Option Int :=
  if feeRatePerKb ≤ 0 then none                                   -- :162
  else if txSerializeSize < 0 then none                           -- :167
  else
    let size := txSerializeSize                                   -- :172
    let product := wrapInt64 (feeRatePerKb * size)                -- :173
    if size ≠ 0 ∧ product.tdiv size ≠ feeRatePerKb then none      -- :178
    else
      let fee := product.tdiv 1000                                -- :183
      let fee := if fee = 0 then feeRatePerKb else fee            -- :184
      if fee > MaxSatoshi then none else some fee                 -- :188

/-- OLD `txrules.FeeForSerializeSize`,
.worktrees/old-v0181/wallet/txrules/rules.go:57-69 (NEW keeps an identical
body at wallet/txrules/rules.go:62-74, but transaction building now uses
`checkedFee`). -/
def feeForSerializeSizeOld (relayFeePerKb txSerializeSize : Int) : Int :=
  let fee := (wrapInt64 (relayFeePerKb * txSerializeSize)).tdiv 1000   -- :58
  let fee := if fee = 0 ∧ relayFeePerKb > 0 then relayFeePerKb else fee  -- :60
  if fee < 0 ∨ fee > MaxSatoshi then MaxSatoshi else fee               -- :64

/-! ## NEW equals OLD on the admitted domain

`overflow_check_exact` shows the divide-back test is exact, so on the
no-overflow domain `checkedFee` is plain integer arithmetic
(`checkedFee_spec`). `fee_new_eq_old` compares that with OLD, and
`fee_domain_no_overflow` shows the domain covers every rate the builder
accepts. -/

/-- Truncating division of a negative by a positive is non-positive. -/
theorem tdiv_nonpos_of_neg (p s : Int) (hp : p < 0) (hs : 0 < s) :
    p.tdiv s ≤ 0 := by
  have h : p = -(-p) := by omega
  rw [h, Int.neg_tdiv, Int.tdiv_eq_ediv_of_nonneg (by omega)]
  have : 0 ≤ (-p) / s := Int.ediv_nonneg (by omega) (by omega)
  omega

/-- The overflow test at amounts.go:178 is exact: for a positive rate and
size it passes iff the true product fits in int64. -/
theorem overflow_check_exact (r s : Int) (hr : 0 < r) (hs : 0 < s) :
    (wrapInt64 (r * s)).tdiv s = r ↔ r * s < two63 := by
  have hP : 0 ≤ r * s := Int.mul_nonneg (by omega) (by omega)
  unfold wrapInt64
  simp only
  split
  · rename_i hm
    have hm0 : 0 ≤ r * s % two64 := Int.emod_nonneg _ (by decide)
    rw [Int.tdiv_eq_ediv_of_nonneg hm0]
    constructor
    · intro h
      have := Int.ediv_mul_le (r * s % two64) (show s ≠ 0 by omega)
      rw [h] at this
      unfold two64 two63 at *; omega
    · intro h
      have : r * s % two64 = r * s := Int.emod_eq_of_lt hP (by unfold two64 two63 at *; omega)
      rw [this, Int.mul_ediv_cancel _ (by omega)]
  · rename_i hm
    have hlt : r * s % two64 < two64 := Int.emod_lt_of_pos _ (by decide)
    have := tdiv_nonpos_of_neg (r * s % two64 - two64) s (by omega) hs
    constructor
    · intro h; omega
    · intro h
      have : r * s % two64 = r * s := Int.emod_eq_of_lt hP (by unfold two64 two63 at *; omega)
      omega

/-- On the no-overflow domain the NEW fee is the truncated product, floored
at the rate, or an out-of-range error. -/
theorem checkedFee_spec (r s : Int) (hr : 0 < r) (hs : 0 ≤ s) (ho : r * s < two63) :
    checkedFee r s =
      (let fee := if r * s / 1000 = 0 then r else r * s / 1000
       if fee > MaxSatoshi then none else some fee) := by
  have hP : 0 ≤ r * s := Int.mul_nonneg (by omega) hs
  have hw : wrapInt64 (r * s) = r * s := by
    unfold wrapInt64
    have : r * s % two64 = r * s := Int.emod_eq_of_lt hP (by unfold two64 two63 at *; omega)
    simp only [this]; simp [ho]
  have hc : ¬ (s ≠ 0 ∧ (r * s).tdiv s ≠ r) := by
    intro ⟨h1, h2⟩
    rw [Int.tdiv_eq_ediv_of_nonneg hP, Int.mul_ediv_cancel _ h1] at h2
    exact h2 rfl
  unfold checkedFee
  rw [if_neg (by omega), if_neg (by omega)]
  simp only [hw]
  rw [if_neg hc, Int.tdiv_eq_ediv_of_nonneg hP]

/-- **NEW and OLD fees agree** wherever NEW succeeds; where NEW reports the
fee out of range OLD clamps to MaxSatoshi. (Domain: positive rate,
non-negative size, no int64 overflow, which `fee_domain_no_overflow`
discharges for every rate the NEW builder admits.) -/
theorem fee_new_eq_old (r s : Int) (hr : 0 < r) (hs : 0 ≤ s) (ho : r * s < two63) :
    (∀ f, checkedFee r s = some f → feeForSerializeSizeOld r s = f) ∧
    (checkedFee r s = none → feeForSerializeSizeOld r s = MaxSatoshi) := by
  have hP : 0 ≤ r * s := Int.mul_nonneg (by omega) hs
  have hw : wrapInt64 (r * s) = r * s := by
    unfold wrapInt64
    have : r * s % two64 = r * s := Int.emod_eq_of_lt hP (by unfold two64 two63 at *; omega)
    simp only [this]; simp [ho]
  rw [checkedFee_spec r s hr hs ho]
  unfold feeForSerializeSizeOld
  simp only [hw, Int.tdiv_eq_ediv_of_nonneg hP]
  have hd : 0 ≤ r * s / 1000 := Int.ediv_nonneg hP (by decide)
  constructor
  · intro f hf
    repeat' split at hf
    all_goals (first | cases hf | skip)
    all_goals (repeat' split) <;> simp_all <;> omega
  · intro hf
    repeat' split at hf
    all_goals (first | cases hf | skip)
    all_goals (repeat' split) <;> simp_all <;> omega

/-- The NEW builder rejects rates above `DefaultMaxFeeRate` = 1,000,000
sat/kvB (wallet/tx_creator.go:118, :485). For any such rate and any size up to
2^40 vbytes the product cannot overflow and the fee cannot exceed
MaxSatoshi, so `checkedFee` never errors there and equals OLD. -/
theorem fee_domain_no_overflow (r s : Int) (hr : 0 < r) (hr' : r ≤ 1000000)
    (hs : 0 ≤ s) (hs' : s ≤ 1099511627776) :
    r * s < two63 ∧ ∃ f, checkedFee r s = some f := by
  have hP : r * s ≤ 1000000 * 1099511627776 := by
    have := Int.mul_le_mul hr' hs' hs (by decide); omega
  have ho : r * s < two63 := by unfold two63; omega
  refine ⟨ho, ?_⟩
  rw [checkedFee_spec r s hr hs ho]
  have hd : r * s / 1000 ≤ 1099511627776000 := by omega
  simp only
  split <;> (rw [if_neg (by unfold MaxSatoshi; omega)]; exact ⟨_, rfl⟩)

/-! ## The sat/kw to sat/kvB conversion

lnd: `SatPerKWeight.FeePerKVByte() = s * 4` (lnd-walletdiff-new
lnwallet/chainfee/rates.go:95-97), passed to `btcunit.NewSatPerKVByte`
(lnwallet/btcwallet/btcwallet.go:1311, psbt.go:95). btcwallet then calls
`.Val()` (tx_creator.go:907) to hand an Amount to txauthor.

`NewSatPerKVByte(x)` = `CalcSatPerKVByte(x, NewKVByte(1))`
(pkg/btcunit/rates.go:270-284): numerator `x * kilo` computed in **int64**
(`btcutil.Amount`), denominator `NewKVByte(1).wu = 1*1000*4 = 4000`
(pkg/btcunit/txsize.go:85-87), stored as a big.Rat.
`Val()` = `FeeForKVByte(NewKVByte(1))` = `FeeForWeight(4000 wu)`
(rates.go:292-294, :152-156, :88-110): `Rat(num,4000) * Rat(4000,1000)`, then
`big.Int.Div(Num, Denom)`, i.e. the floor of the rational value. big.Rat
normalization does not change the value, so the floor equals the Euclidean
quotient of the unnormalized numerator and denominator below. -/

/-- `NewSatPerKVByte(x).Val()`. -/
def satPerKVByteVal (x : Int) : Int :=
  (wrapInt64 (x * 1000) * 4000) / (4000 * 1000)

/-- **Conversion is exact** (E7 holds) whenever `x * 1000` fits in int64,
i.e. `|x| ≤ 9,223,372,036,854,775` sat/kvB. -/
theorem val_exact (x : Int) (h1 : -two63 ≤ x * 1000) (h2 : x * 1000 < two63) :
    satPerKVByteVal x = x := by
  unfold satPerKVByteVal wrapInt64
  unfold two63 two64 at *
  simp only
  split <;> omega

/-! ## The composition

lnd's sweeper and funding paths ask for `kw` sat/kw. The theorem below
follows that rate through the conversion, the estimator and the fee function,
and compares the result with the real transaction from `Actual`. It is stated
at floor rounding because that is how lnd itself charges
(`SatPerKWeight.FeeForWeight`); the exact rational bound fails by under one
satoshi (`Counterexamples.fee_rational_shortfall`). -/

/-- **Main fee theorem (claim 2).** lnd asks for `kw` sat/kw. NEW converts
to `4*kw` sat/kvB, takes `Val()`, and charges
`CheckedFeeForSerializeSize(Val, EstimateVirtualSize(...) + extra)`
(txauthor/author.go:339-380, with `extra ≥ 0` the rounded script-witness
excess, 0 for lnd's wallet-only funding). For every actual transaction with
those inputs and outputs (any signature sizes up to the consensus maximum,
change kept or dropped), the fee is at least

  floor(kw * actualWeight / 1000)           (lnd's own `FeeForWeight`)
  floor(4*kw * actualVSize / 1000)          (sat/kvB over the real vsize)

The fee is computed from a truncating division, so the exact rational bound
`1000 * fee ≥ kw * weight` does NOT hold in general: see
`Counterexamples.fee_rational_shortfall` (shortfall < 1 sat). -/
theorem fee_covers_actual (kw : Int) (t : ActualTx) (cs : Nat) (extra : Nat)
    (fee : Int)
    (hkw : 0 < kw) (hx : 4 * kw * 1000 < two63)
    (hs : t.SigBounds 73) (hc : t.ChangeFits cs)
    (hf : checkedFee (satPerKVByteVal (4 * kw))
      ((estimateNew t.p2pkhSigs.length t.p2trSigs.length t.p2wpkhSigs.length
        t.nestedSigs.length t.txOuts cs + extra : Nat) : Int) = some fee) :
    kw * (t.weight : Int) / 1000 ≤ fee ∧ 4 * kw * (t.vsize : Int) / 1000 ≤ fee := by
  rw [val_exact (4 * kw) (by unfold two63 at *; omega) hx] at hf
  have hub := upper_bound_new t cs hs hc
  generalize estimateNew t.p2pkhSigs.length t.p2trSigs.length t.p2wpkhSigs.length
    t.nestedSigs.length t.txOuts cs = E at hf hub
  have hW : t.weight ≤ 4 * t.vsize := by unfold ActualTx.vsize; omega
  -- Split on whether the product overflows; if it does, checkedFee errors.
  have hS : (0 : Int) ≤ ((E + extra : Nat) : Int) := by omega
  by_cases ho : 4 * kw * ((E + extra : Nat) : Int) < two63
  · rw [checkedFee_spec _ _ (by omega) hS ho] at hf
    have hfee : 4 * kw * ((E + extra : Nat) : Int) / 1000 ≤ fee := by
      simp only at hf
      repeat' split at hf
      all_goals (first | cases hf | skip)
      all_goals simp_all
      all_goals omega
    have m1 : kw * (t.weight : Int) ≤ 4 * kw * ((E + extra : Nat) : Int) := by
      have : (t.weight : Int) ≤ 4 * ((E + extra : Nat) : Int) := by omega
      have h1 := Int.mul_le_mul_of_nonneg_left this (Int.le_of_lt hkw)
      have e : kw * (4 * ((E + extra : Nat) : Int)) =
          4 * kw * ((E + extra : Nat) : Int) := by
        rw [← Int.mul_assoc, Int.mul_comm kw 4]
      omega
    have m2 : 4 * kw * (t.vsize : Int) ≤ 4 * kw * ((E + extra : Nat) : Int) := by
      apply Int.mul_le_mul_of_nonneg_left _ (by omega); omega
    constructor
    · have := Int.ediv_le_ediv (by decide : (0:Int) < 1000) m1; omega
    · have := Int.ediv_le_ediv (by decide : (0:Int) < 1000) m2; omega
  · exfalso
    unfold checkedFee at hf
    rw [if_neg (by omega), if_neg (by omega)] at hf
    have hpos : (0 : Int) < ((E + extra : Nat) : Int) := by
      rcases Nat.eq_zero_or_pos (E + extra) with h | h
      · rw [h] at ho; unfold two63 at ho; simp at ho
      · omega
    have hne : ¬ (wrapInt64 (4 * kw * ((E + extra : Nat) : Int))).tdiv ((E + extra : Nat) : Int) = 4 * kw :=
      fun h => ho ((overflow_check_exact (4 * kw) _ (by omega) hpos).mp h)
    simp only at hf
    rw [if_pos ⟨by omega, hne⟩] at hf
    cases hf

end Formal
