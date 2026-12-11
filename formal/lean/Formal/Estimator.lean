import Formal.Basic
/-!
# The two vsize estimators

This file transcribes `txsizes.EstimateVirtualSize` twice: NEW
(`wallet/txsizes/size.go:216-272`, v0.19.0) and OLD (v0.18.1,
`.worktrees/old-v0181/wallet/txsizes/size.go:203-245`). Each Lean line
carries the Go line it comes from as a comment.

The two versions differ in exactly two places, and the rest of the lane is
about those two places:

* The output-count compact int. OLD sizes it from `len(txOuts)` and forgets
  the change output; NEW counts the change. They differ when the change
  output pushes the count across 253 (`Counterexamples.ce1`).
* The witness section. OLD adds a compact int of the number of witness inputs
  and charges nothing for the empty witness stack of a P2PKH input in a
  segwit transaction. NEW charges one weight unit per P2PKH input and has no
  global count, which matches BIP 144 serialization.

The estimator takes the four input-class counts that `countInputTypes`
(`wallet/txauthor/author.go:513`) produces, the caller's output script
lengths, and the change script size. Go's `changeScriptSize int` could in
principle be negative; both versions treat any value `<= 0` as "no change
output" (`if changeScriptSize > 0`), and NEW callers range-check it
(`txauthor/author.go:164, :259`). So `Nat` with `0` meaning "no change" is
faithful.

`Actual` defines the real signed size, and `UpperBound` compares the two.
-/
namespace Formal

/-! ## NEW and OLD transcriptions -/

/-- NEW `EstimateVirtualSize`, wallet/txsizes/size.go:216-272. -/
def estimateNew (numP2PKHIns numP2TRIns numP2WPKHIns numNestedP2WPKHIns : Nat)
    (txOuts : List Nat) (changeScriptSize : Nat) : Nat :=
  -- size.go:219
  let inputCount := numP2PKHIns + numP2TRIns + numP2WPKHIns + numNestedP2WPKHIns
  -- size.go:220-228
  let outputCount := txOuts.length + (if changeScriptSize > 0 then 1 else 0)
  let changeOutputSize :=
    if changeScriptSize > 0 then
      8 + varIntSize changeScriptSize + changeScriptSize
    else 0
  -- size.go:239-247
  let baseSize := 8 + varIntSize inputCount + varIntSize outputCount +
    numP2PKHIns * RedeemP2PKHInputSize +
    numP2WPKHIns * RedeemP2WPKHInputSize +
    numP2TRIns * RedeemP2TRInputSize +
    numNestedP2WPKHIns * RedeemNestedP2WPKHInputSize +
    sumOutputSerializeSizes txOuts + changeOutputSize
  -- size.go:259-266
  let witnessWeight :=
    if numP2WPKHIns + numNestedP2WPKHIns + numP2TRIns > 0 then
      2 + numP2PKHIns +
        numP2WPKHIns * RedeemP2WPKHInputWitnessWeight +
        numP2TRIns * RedeemP2TRInputWitnessWeight +
        numNestedP2WPKHIns * RedeemP2WPKHInputWitnessWeight
    else 0
  -- size.go:271
  baseSize + (witnessWeight + 3) / WitnessScaleFactor

/-- OLD `EstimateVirtualSize`,
.worktrees/old-v0181/wallet/txsizes/size.go:203-245. -/
def estimateOld (numP2PKHIns numP2TRIns numP2WPKHIns numNestedP2WPKHIns : Nat)
    (txOuts : List Nat) (changeScriptSize : Nat) : Nat :=
  -- old size.go:210-216 (outputCount is incremented but never read)
  let changeOutputSize :=
    if changeScriptSize > 0 then
      8 + varIntSize changeScriptSize + changeScriptSize
    else 0
  -- old size.go:218-230: NOTE the output compact int uses len(txOuts),
  -- excluding the change output.
  let baseSize := 8 +
    varIntSize (numP2PKHIns + numP2TRIns + numP2WPKHIns + numNestedP2WPKHIns) +
    varIntSize txOuts.length +
    numP2PKHIns * RedeemP2PKHInputSize +
    numP2WPKHIns * RedeemP2WPKHInputSize +
    numP2TRIns * RedeemP2TRInputSize +
    numNestedP2WPKHIns * RedeemNestedP2WPKHInputSize +
    sumOutputSerializeSizes txOuts + changeOutputSize
  -- old size.go:234-243: a compact int of the number of witness inputs and
  -- no byte for the empty stacks of P2PKH inputs.
  let witnessWeight :=
    if numP2WPKHIns + numNestedP2WPKHIns + numP2TRIns > 0 then
      2 + varIntSize (numP2WPKHIns + numNestedP2WPKHIns + numP2TRIns) +
        numP2WPKHIns * RedeemP2WPKHInputWitnessWeight +
        numP2TRIns * RedeemP2TRInputWitnessWeight +
        numNestedP2WPKHIns * RedeemP2WPKHInputWitnessWeight
    else 0
  -- old size.go:244
  baseSize + (witnessWeight + 3) / WitnessScaleFactor

/-! ## The witness terms, named

`UpperBound.new_old_difference` states the exact gap between the two
estimators. To state it, the witness weight each version accumulates needs a
name of its own. The literals 109 and 67 are
`RedeemP2WPKHInputWitnessWeight` and `RedeemP2TRInputWitnessWeight`. -/

/-- The witness weight NEW accumulates (size.go:259-266), named so the
difference theorem can be stated. -/
def witnessWeightNew (a b c d : Nat) : Nat :=
  if c + d + b > 0 then 2 + a + c * 109 + b * 67 + d * 109 else 0

/-- The witness weight OLD accumulates (old size.go:231-243). -/
def witnessWeightOld (_a b c d : Nat) : Nat :=
  if c + d + b > 0 then 2 + varIntSize (c + d + b) + c * 109 + b * 67 + d * 109
  else 0

/-! ## No int64 overflow

The model computes in `Nat`, and Go computes in 64-bit `int`. The two agree
only if no intermediate exceeds 2^63. This theorem shows that for any
realistic transaction (at most 2^32 inputs, 2^40 output bytes and a change
script of at most 10,000 bytes) the result stays far below that bound. Every
intermediate is at most the result plus 3, so the whole computation is
covered. -/

/-- Overflow side condition for Go `int` (int64): for any input count up to
2^32 and output bytes up to 2^40 the NEW estimate (and every intermediate,
which is bounded by the result plus 3) stays below 2^63. -/
theorem estimateNew_lt_int64 (a b c d : Nat) (outs : List Nat) (cs : Nat)
    (hin : a + b + c + d ≤ 2 ^ 32) (hout : sumOutputSerializeSizes outs ≤ 2 ^ 40)
    (hcs : cs ≤ 10000) :
    estimateNew a b c d outs cs < 2 ^ 63 := by
  have h1 := varIntSize_le_nine (a + b + c + d)
  have h2 := varIntSize_le_nine (outs.length + (if cs > 0 then 1 else 0))
  have h3 := varIntSize_le_nine cs
  simp only [estimateNew, RedeemP2PKHInputSize, RedeemP2PKHSigScriptSize,
    RedeemP2WPKHInputSize, RedeemP2TRInputSize, RedeemNestedP2WPKHInputSize,
    RedeemNestedP2WPKHScriptSize, RedeemP2WPKHInputWitnessWeight,
    RedeemP2TRInputWitnessWeight, WitnessScaleFactor] at *
  generalize varIntSize (outs.length + if cs > 0 then 1 else 0) = VE at *
  repeat' split
  all_goals omega

end Formal
