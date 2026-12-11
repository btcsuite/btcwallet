/-!
# Transaction-size primitives

This is the bottom of the transaction-building lane (`Basic`, `Estimator`,
`Actual`, `UpperBound`, `Lnd`, `Fee`, `Dust`, `Counterexamples`). That lane
checks three claims about how btcwallet sizes and prices a transaction it
builds, comparing v0.19.0 (NEW, `wallet/txsizes`, `wallet/txauthor`) with
v0.18.1 (OLD):

1. `EstimateVirtualSize` never undercounts the signed transaction.
2. The fee charged for that estimate covers the real weight at lnd's rate.
3. The change dust rule is unchanged.

This file holds what every later file shares: btcd's compact-size length
(`wire.VarIntSerializeSize`), the serialized size of a `wire.TxOut`, and the
per-input constants from `wallet/txsizes/size.go`. `Estimator` builds the two
estimators on top of them, and `Actual` builds the real serialized size from
the same primitives, so the bound in `UpperBound` compares like with like.

Go sizes are `int`, which is 64-bit on every platform lnd ships, and every
caller passes non-negative values. They are modeled as `Nat`.
`Formal.estimateNew_lt_int64` discharges the overflow side condition for the
estimator.
-/
namespace Formal

/-! ## Compact-size integers

Bitcoin prefixes every variable-length list with a compact-size count. Its
width jumps at 253, 65536 and 2^32, and those jumps are where estimators go
wrong: an output count of 252 takes one byte, 253 takes three. The lemmas
below give monotonicity and the bounds the size proofs need, so later proofs
can generalize the compact-size term away and finish with `omega`. -/

/-- `wire.VarIntSerializeSize` (btcd wire/common.go, `VarIntSerializeSize`):
1 byte below 0xfd, 3 up to MaxUint16, 5 up to MaxUint32, 9 otherwise. -/
def varIntSize (n : Nat) : Nat :=
  if n < 0xfd then 1
  else if n ≤ 0xffff then 3
  else if n ≤ 0xffffffff then 5
  else 9

theorem varIntSize_mono {a b : Nat} (h : a ≤ b) :
    varIntSize a ≤ varIntSize b := by
  unfold varIntSize
  repeat' split
  all_goals omega

theorem varIntSize_pos (n : Nat) : 1 ≤ varIntSize n := by
  unfold varIntSize; repeat' split
  all_goals omega

theorem varIntSize_le_nine (n : Nat) : varIntSize n ≤ 9 := by
  unfold varIntSize; repeat' split
  all_goals omega

theorem varIntSize_small {n : Nat} (h : n < 0xfd) : varIntSize n = 1 := by
  unfold varIntSize; simp [h]

theorem varIntSize_le_three {n : Nat} (h : n ≤ 0xffff) : varIntSize n ≤ 3 := by
  unfold varIntSize; repeat' split
  all_goals omega

/-! ## Outputs

An output is an 8-byte value, a compact-size script length and the script.
Only the script length varies, so a `TxOut` is identified with that length.
-/

/-- `wire.TxOut.SerializeSize`: 8-byte value, compact-size script length,
script. A TxOut is identified here with the length of its pkScript. -/
def txOutSize (scriptLen : Nat) : Nat := 8 + varIntSize scriptLen + scriptLen

theorem txOutSize_mono {a b : Nat} (h : a ≤ b) : txOutSize a ≤ txOutSize b := by
  unfold txOutSize; have := varIntSize_mono h; omega

/-- `txsizes.SumOutputSerializeSizes` (wallet/txsizes/size.go:171). -/
def sumOutputSerializeSizes (outs : List Nat) : Nat := (outs.map txOutSize).sum

/-! ## The txsizes constants

These are the worst-case per-input sizes the estimator charges, from
`wallet/txsizes/size.go:14-168` (NEW). The const block is byte-identical in
OLD (`.worktrees/old-v0181/wallet/txsizes/size.go:14-168`; `diff` shows no
change), so NEW and OLD differ only in how they combine the constants, which
is what `Estimator` captures. Each definition keeps the Go expression, not
just its value, so a reader can compare it with the source term by term. -/

/-- size.go:23 `RedeemP2PKHSigScriptSize = 1 + 73 + 1 + 33`. -/
def RedeemP2PKHSigScriptSize : Nat := 1 + 73 + 1 + 33
/-- size.go:45 `RedeemP2PKHInputSize = 32 + 4 + 1 + RedeemP2PKHSigScriptSize + 4`. -/
def RedeemP2PKHInputSize : Nat := 32 + 4 + 1 + RedeemP2PKHSigScriptSize + 4
/-- size.go:84 `RedeemP2WPKHInputSize = 32 + 4 + 1 + 0 + 4`. -/
def RedeemP2WPKHInputSize : Nat := 32 + 4 + 1 + 0 + 4
/-- size.go:115 `RedeemP2TRInputSize = 32 + 4 + 1 + 0 + 4`. -/
def RedeemP2TRInputSize : Nat := 32 + 4 + 1 + 0 + 4
/-- size.go:135 `RedeemNestedP2WPKHScriptSize = 1 + 1 + 1 + 20`. -/
def RedeemNestedP2WPKHScriptSize : Nat := 1 + 1 + 1 + 20
/-- size.go:146 `RedeemNestedP2WPKHInputSize = 32 + 4 + 1 + 23 + 4`. -/
def RedeemNestedP2WPKHInputSize : Nat := 32 + 4 + 1 + RedeemNestedP2WPKHScriptSize + 4
/-- size.go:158 `RedeemP2WPKHInputWitnessWeight = 1 + 1 + 73 + 1 + 33`. -/
def RedeemP2WPKHInputWitnessWeight : Nat := 1 + 1 + 73 + 1 + 33
/-- size.go:167 `RedeemP2TRInputWitnessWeight = 1 + 1 + 65`. -/
def RedeemP2TRInputWitnessWeight : Nat := 1 + 1 + 65

/-- `blockchain.WitnessScaleFactor`. -/
def WitnessScaleFactor : Nat := 4

/-- The constants evaluate to the byte counts quoted in the Go comments. This
is a cross-check on the transcription, closed by `decide`. -/
theorem consts :
    RedeemP2PKHInputSize = 149 ∧ RedeemP2WPKHInputSize = 41 ∧
    RedeemP2TRInputSize = 41 ∧ RedeemNestedP2WPKHInputSize = 64 ∧
    RedeemP2WPKHInputWitnessWeight = 109 ∧ RedeemP2TRInputWitnessWeight = 67 ∧
    WitnessScaleFactor = 4 := by decide

/-! ## A list lemma

The size proofs range over every per-input signature length. Each proof
bounds the sum of a signature list by its length times the largest allowed
signature, which turns a list into a count that `omega` can handle. -/

/-- Sum of a list bounded elementwise. -/
theorem sum_le_length_mul (l : List Nat) (m : Nat) (h : ∀ x ∈ l, x ≤ m) :
    l.sum ≤ l.length * m := by
  induction l with
  | nil => simp
  | cons a t ih =>
    simp only [List.sum_cons, List.length_cons]
    have ha := h a (by simp)
    have := ih (fun x hx => h x (by simp [hx]))
    rw [Nat.succ_mul]; omega

end Formal
