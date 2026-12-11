import Formal.Estimator
import Formal.Actual
/-
Claim 1: the estimator is an upper bound on the actual signed vsize.
-/
namespace Formal
open ActualTx

/-- Facts about the change output shared by both bounds. -/
theorem change_facts (t : ActualTx) (cs : Nat) (hc : t.ChangeFits cs) :
    t.nOut ≤ t.txOuts.length + (if cs > 0 then 1 else 0) ∧
    t.changeSize ≤ (if cs > 0 then 8 + varIntSize cs + cs else 0) ∧
    (t.change = none ∨ cs > 0) := by
  unfold ChangeFits at hc
  unfold nOut changeSize
  cases h : t.change with
  | none => simp
  | some cl =>
    rw [h] at hc
    obtain ⟨h1, h2⟩ := hc
    have := txOutSize_mono h2
    simp only [txOutSize] at this
    simp only [txOutSize] at *
    simp [h1]; omega

/-- **NEW is an upper bound.** For every input mix of P2PKH, P2TR key-path,
P2WPKH and P2SH-P2WPKH inputs (the four classes `countInputTypes`,
txauthor/author.go:513, maps prevouts to), every signature length up to the
consensus maximum (73-byte ECDSA incl. sighash, i.e. even high-S, and 65-byte
Schnorr), every caller output set, and a change output present or absent, the
actual vsize is at most `EstimateVirtualSize` (NEW). -/
theorem upper_bound_new (t : ActualTx) (cs : Nat)
    (hs : t.SigBounds 73) (hc : t.ChangeFits cs) :
    t.vsize ≤ estimateNew t.p2pkhSigs.length t.p2trSigs.length
      t.p2wpkhSigs.length t.nestedSigs.length t.txOuts cs := by
  have e1 := sum_le_length_mul _ _ hs.p2pkh
  have e2 := sum_le_length_mul _ _ hs.p2wpkh
  have e3 := sum_le_length_mul _ _ hs.nested
  have e4 := sum_le_length_mul _ _ hs.p2tr
  obtain ⟨ho, hch, -⟩ := change_facts t cs hc
  have hv := varIntSize_mono ho
  simp only [vsize, weight, baseSize, witnessSize, nIn, hasWitness, estimateNew,
    RedeemP2PKHInputSize, RedeemP2PKHSigScriptSize, RedeemP2WPKHInputSize,
    RedeemP2TRInputSize, RedeemNestedP2WPKHInputSize,
    RedeemNestedP2WPKHScriptSize, RedeemP2WPKHInputWitnessWeight,
    RedeemP2TRInputWitnessWeight, WitnessScaleFactor] at *
  generalize varIntSize (t.txOuts.length + if cs > 0 then 1 else 0) = VE at *
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE at *
  repeat' split
  all_goals omega

/-- The slack NEW leaves with policy-sized signatures: with low-S ECDSA
(≤ 72 bytes incl. sighash) every P2PKH input over-counts 1 vbyte and every
P2WPKH / nested input 1 weight unit. -/
theorem upper_bound_new_slack (t : ActualTx) (cs : Nat)
    (hs : t.SigBounds 72) (hc : t.ChangeFits cs) :
    4 * t.vsize + 4 * t.p2pkhSigs.length ≤
      4 * estimateNew t.p2pkhSigs.length t.p2trSigs.length
        t.p2wpkhSigs.length t.nestedSigs.length t.txOuts cs + 3 := by
  have e1 := sum_le_length_mul _ _ hs.p2pkh
  have e2 := sum_le_length_mul _ _ hs.p2wpkh
  have e3 := sum_le_length_mul _ _ hs.nested
  have e4 := sum_le_length_mul _ _ hs.p2tr
  obtain ⟨ho, hch, -⟩ := change_facts t cs hc
  have hv := varIntSize_mono ho
  simp only [vsize, weight, baseSize, witnessSize, nIn, hasWitness, estimateNew,
    RedeemP2PKHInputSize, RedeemP2PKHSigScriptSize, RedeemP2WPKHInputSize,
    RedeemP2TRInputSize, RedeemNestedP2WPKHInputSize,
    RedeemNestedP2WPKHScriptSize, RedeemP2WPKHInputWitnessWeight,
    RedeemP2TRInputWitnessWeight, WitnessScaleFactor] at *
  generalize varIntSize (t.txOuts.length + if cs > 0 then 1 else 0) = VE at *
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE at *
  repeat' split
  all_goals omega

/-- **OLD is an upper bound, under two side conditions** that NEW does not
need:
* `hs : SigBounds 72` — low-S ECDSA. OLD omits the 1-byte empty witness stack
  of each P2PKH input in a segwit transaction and relies on the 1-byte
  over-count in `RedeemP2PKHSigScriptSize` (73 vs 72) to cover it.
* `hvo` — adding the change output does not widen the output-count compact
  int (false exactly when `len(txOuts) = 252, 65535, ...` and change is kept).
Both are necessary: see `Counterexamples.lean`. -/
theorem upper_bound_old (t : ActualTx) (cs : Nat)
    (hs : t.SigBounds 72) (hc : t.ChangeFits cs)
    (hvo : t.change = none ∨ varIntSize (t.txOuts.length + 1) = varIntSize t.txOuts.length) :
    t.vsize ≤ estimateOld t.p2pkhSigs.length t.p2trSigs.length
      t.p2wpkhSigs.length t.nestedSigs.length t.txOuts cs := by
  have e1 := sum_le_length_mul _ _ hs.p2pkh
  have e2 := sum_le_length_mul _ _ hs.p2wpkh
  have e3 := sum_le_length_mul _ _ hs.nested
  have e4 := sum_le_length_mul _ _ hs.p2tr
  obtain ⟨-, hch, -⟩ := change_facts t cs hc
  have hvo' : varIntSize t.nOut ≤ varIntSize t.txOuts.length := by
    unfold nOut
    cases h : t.change with
    | none => simp
    | some _ =>
      rcases hvo with h' | h'
      · rw [h] at h'; cases h'
      · simp [h']
  have hw := varIntSize_pos (t.p2wpkhSigs.length + t.nestedSigs.length +
    t.p2trSigs.length)
  simp only [vsize, weight, baseSize, witnessSize, nIn, hasWitness, estimateOld,
    RedeemP2PKHInputSize, RedeemP2PKHSigScriptSize, RedeemP2WPKHInputSize,
    RedeemP2TRInputSize, RedeemNestedP2WPKHInputSize,
    RedeemNestedP2WPKHScriptSize, RedeemP2WPKHInputWitnessWeight,
    RedeemP2TRInputWitnessWeight, WitnessScaleFactor] at *
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE at *
  repeat' split
  all_goals omega

/-- **Exact NEW vs OLD difference.** For every input mix and output set:
  estOld + vi(nOut incl. change) + ceil(Wnew/4)
    = estNew + vi(len txOuts) + ceil(Wold/4)
where `Wnew = 2 + nP2PKH + Σ`, `Wold = 2 + vi(nWitIns) + Σ` (both `0`
without witness inputs). -/
theorem new_old_difference (a b c d : Nat) (outs : List Nat) (cs : Nat) :
    estimateOld a b c d outs cs +
        varIntSize (outs.length + (if cs > 0 then 1 else 0)) +
        (witnessWeightNew a b c d + 3) / 4 =
      estimateNew a b c d outs cs + varIntSize outs.length +
        (witnessWeightOld a b c d + 3) / 4 := by
  simp only [estimateOld, estimateNew, witnessWeightNew, witnessWeightOld,
    RedeemP2PKHInputSize, RedeemP2PKHSigScriptSize, RedeemP2WPKHInputSize,
    RedeemP2TRInputSize, RedeemNestedP2WPKHInputSize,
    RedeemNestedP2WPKHScriptSize, RedeemP2WPKHInputWitnessWeight,
    RedeemP2TRInputWitnessWeight, WitnessScaleFactor]
  generalize varIntSize (outs.length + if cs > 0 then 1 else 0) = VE
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE
  repeat' split
  all_goals omega

/-- **F7 quantified.** All-witness inputs (no P2PKH), at most 65535 witness
inputs (far above the ~2,400 a standard 400k-WU transaction can hold), and no
output-count compact-int boundary crossed by the change output: NEW is never
larger than OLD and at most 1 vbyte smaller. -/
theorem f7_new_within_one_of_old (b c d : Nat) (outs : List Nat) (cs : Nat)
    (hn : b + c + d ≤ 0xffff)
    (hvo : cs = 0 ∨ varIntSize (outs.length + 1) = varIntSize outs.length) :
    estimateNew 0 b c d outs cs ≤ estimateOld 0 b c d outs cs ∧
    estimateOld 0 b c d outs cs ≤ estimateNew 0 b c d outs cs + 1 := by
  have hd := new_old_difference 0 b c d outs cs
  have hvi : varIntSize (outs.length + (if cs > 0 then 1 else 0)) =
      varIntSize outs.length := by
    rcases hvo with h | h
    · simp [h]
    · by_cases hc : cs > 0 <;> simp [hc, h]
  have h3 := varIntSize_le_three (n := c + d + b) (by omega)
  have h1 := varIntSize_pos (c + d + b)
  simp only [witnessWeightNew, witnessWeightOld] at hd
  rw [hvi] at hd
  constructor <;> (repeat' split at hd) <;> omega

/-- The other direction of F7, for completeness: with P2PKH inputs mixed in
NEW can exceed OLD (it now counts their empty stacks), by at most
`ceil(nP2PKH/4)` vbytes plus the output compact-int correction. -/
theorem new_le_old_plus (a b c d : Nat) (outs : List Nat) (cs : Nat) :
    estimateNew a b c d outs cs ≤
      estimateOld a b c d outs cs + (a + 3) / 4 + 8 := by
  have hd := new_old_difference a b c d outs cs
  have h1 := varIntSize_pos (c + d + b)
  have h2 := varIntSize_le_nine (outs.length + (if cs > 0 then 1 else 0))
  have h3 := varIntSize_pos outs.length
  simp only [witnessWeightNew, witnessWeightOld] at hd
  generalize varIntSize (outs.length + if cs > 0 then 1 else 0) = VE at *
  (repeat' split at hd) <;> omega

end Formal
