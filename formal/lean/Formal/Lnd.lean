import Formal.Estimator
/-!
# NEW against lnd's weight estimator

lnd sizes its own transactions (sweeps, channel funding) with
`input.TxWeightEstimator` (`input/size.go` in lnd, checked against the
`lnd-walletdiff-new` checkout), and asks btcwallet to fund others. If the two
estimators disagree, lnd's fee expectations and btcwallet's selection drift
apart. This file transcribes the estimator's `Weight()` after the `Add*Input`
and `AddTxOutput` calls lnd makes, and shows NEW agrees with it exactly.

The one free parameter is the taproot key-spend witness: 67 weight units with
an explicit sighash byte (what NEW's constant assumes), or 66 with the
default sighash (what lnd adds for its own key-spend inputs).
`estimateNew_eq_lnd` takes 67 and gets equality; `lnd_default_sighash_le_new`
takes 66 and gets an upper bound.
-/
namespace Formal

/-- `TxWeightEstimator.Weight()` (input/size.go:1137-1148) after
`AddP2PKHInput` ×a (size.go: `inputSize += InputSize + P2PKHScriptSigSize`,
`inputWitnessSize++`), `AddTaprootKeySpendInput` ×b with a non-default
sighash (`TaprootKeyPathCustomSighashWitnessSize = 67`, size.go:611) or the
default (`TaprootKeyPathWitnessSize = 66`, size.go:604) selected by
`trWit`, `AddP2WKHInput` ×c (`AddWitnessInput(P2WKHWitnessSize = 109)`),
`AddNestedP2WKHInput` ×d (`InputSize + NestedP2WPKHSize = 41 + 23`, witness
109), and `AddTxOutput` for each output and the change output. -/
def lndWeight (a b c d : Nat) (trWit : Nat) (outs : List Nat) (cs : Nat) : Nat :=
  let inputCount := a + b + c + d
  let outputCount := outs.length + (if cs > 0 then 1 else 0)
  let inputSize := a * (41 + 108) + b * 41 + c * 41 + d * (41 + 23)
  let outputSize := sumOutputSerializeSizes outs +
    (if cs > 0 then 8 + varIntSize cs + cs else 0)
  let inputWitnessSize := a * 1 + b * trWit + c * 109 + d * 109
  let txSizeStripped := 8 + varIntSize inputCount + inputSize +
    varIntSize outputCount + outputSize
  4 * txSizeStripped + (if b + c + d > 0 then 2 + inputWitnessSize else 0)

/-- NEW `EstimateVirtualSize` is exactly lnd's `VSize()` (`ceil(Weight/4)`)
for the same inputs with taproot inputs sized for an explicit sighash byte.
So the NEW btcwallet estimator and lnd's estimator now agree byte for byte,
including the 1 WU per P2PKH empty stack and the absence of a global witness
count that F7 is about. -/
theorem estimateNew_eq_lnd (a b c d : Nat) (outs : List Nat) (cs : Nat) :
    estimateNew a b c d outs cs = (lndWeight a b c d 67 outs cs + 3) / 4 := by
  simp only [estimateNew, lndWeight, RedeemP2PKHInputSize,
    RedeemP2PKHSigScriptSize, RedeemP2WPKHInputSize, RedeemP2TRInputSize,
    RedeemNestedP2WPKHInputSize, RedeemNestedP2WPKHScriptSize,
    RedeemP2WPKHInputWitnessWeight, RedeemP2TRInputWitnessWeight,
    WitnessScaleFactor]
  generalize varIntSize (outs.length + if cs > 0 then 1 else 0) = VE
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE
  repeat' split
  all_goals omega

/-- With default-sighash taproot inputs (66 WU, what lnd adds for its own
key-spend inputs) lnd's estimate is at most NEW's. -/
theorem lnd_default_sighash_le_new (a b c d : Nat) (outs : List Nat) (cs : Nat) :
    (lndWeight a b c d 66 outs cs + 3) / 4 ≤ estimateNew a b c d outs cs := by
  rw [estimateNew_eq_lnd]
  simp only [lndWeight]
  generalize varIntSize (outs.length + if cs > 0 then 1 else 0) = VE
  generalize (if cs > 0 then 8 + varIntSize cs + cs else 0) = CE
  repeat' split
  all_goals omega

end Formal
