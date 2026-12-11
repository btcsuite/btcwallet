import Formal.Basic
/-
The actual signed transaction, serialized per BIP 141/144.

  non-witness ("base") serialization:
    version(4) | compact(nIn) | inputs | compact(nOut) | outputs | locktime(4)
    input = prevout(36) | compact(len scriptSig) | scriptSig | sequence(4)
  BIP 144 extended serialization, only when some input has witness data:
    marker(1) flag(1) after the version, and after the outputs one witness
    stack per input: compact(item count) then each item as
    compact(len) | bytes. An input with no witness serializes as one byte 0x00.
  weight = 3 * base + total = 4 * base + (witness bytes incl. marker/flag)
  vsize  = ceil(weight / 4)

Per-input serialization, with a signature of `s` bytes (DER + sighash byte
for ECDSA, 64 or 65 for BIP 340 Schnorr):
  P2PKH       scriptSig = push(s) sig push(33) pubkey = 1+s+1+33 bytes
              (s ≤ 75 so one-byte push; len ≤ 110 < 253 so one-byte compact)
              base = 36 + 1 + (35 + s) + 4 = 76 + s;  stack = 0x00 (1 byte)
  P2SH-P2WPKH scriptSig = push(22) OP_0 push(20) hash = 23 bytes
              base = 36 + 1 + 23 + 4 = 64;  stack = 1 + (1+s) + (1+33) = 36 + s
  P2WPKH      base = 41;  stack = 36 + s
  P2TR key    base = 41;  stack = 1 + (1+t) = 2 + t
Compressed 33-byte pubkeys only (the wallet derives only compressed keys).

Each signature list carries the actual signature lengths, so the model ranges
over every combination of per-input signature sizes, not only the maximum.
-/
namespace Formal

structure ActualTx where
  /-- ECDSA signature lengths (incl. sighash byte) of the P2PKH inputs. -/
  p2pkhSigs : List Nat
  /-- Schnorr signature lengths (64, or 65 with explicit sighash) of P2TR
  key-path inputs. -/
  p2trSigs : List Nat
  /-- ECDSA signature lengths of native P2WPKH inputs. -/
  p2wpkhSigs : List Nat
  /-- ECDSA signature lengths of P2SH-P2WPKH inputs. -/
  nestedSigs : List Nat
  /-- pkScript lengths of the caller's (non-change) outputs. -/
  txOuts : List Nat
  /-- pkScript length of the change output, if one is present. -/
  change : Option Nat

namespace ActualTx

def nIn (t : ActualTx) : Nat :=
  t.p2pkhSigs.length + t.p2trSigs.length + t.p2wpkhSigs.length +
    t.nestedSigs.length

def nOut (t : ActualTx) : Nat :=
  t.txOuts.length + (match t.change with | some _ => 1 | none => 0)

def changeSize (t : ActualTx) : Nat :=
  match t.change with | some cl => txOutSize cl | none => 0

def baseSize (t : ActualTx) : Nat :=
  4 + varIntSize t.nIn +
    (76 * t.p2pkhSigs.length + t.p2pkhSigs.sum) +
    41 * t.p2trSigs.length + 41 * t.p2wpkhSigs.length +
    64 * t.nestedSigs.length +
    varIntSize t.nOut + sumOutputSerializeSizes t.txOuts + t.changeSize + 4

def hasWitness (t : ActualTx) : Prop :=
  t.p2trSigs.length + t.p2wpkhSigs.length + t.nestedSigs.length > 0

instance (t : ActualTx) : Decidable t.hasWitness := by
  unfold hasWitness; infer_instance

def witnessSize (t : ActualTx) : Nat :=
  if t.hasWitness then
    2 + t.p2pkhSigs.length +
      (36 * t.p2wpkhSigs.length + t.p2wpkhSigs.sum) +
      (36 * t.nestedSigs.length + t.nestedSigs.sum) +
      (2 * t.p2trSigs.length + t.p2trSigs.sum)
  else 0

/-- BIP 141 weight. -/
def weight (t : ActualTx) : Nat := 4 * t.baseSize + t.witnessSize

/-- BIP 141 virtual size, `ceil(weight / 4)`. -/
def vsize (t : ActualTx) : Nat := (t.weight + 3) / 4

/-- Signature size bounds. `ecdsaMax` is 72 for low-S DER (what btcec
produces, and what policy requires) and 73 for the consensus maximum
(high-S). Schnorr is at most 65 (64 + explicit sighash byte). -/
structure SigBounds (t : ActualTx) (ecdsaMax : Nat) : Prop where
  p2pkh : ∀ s ∈ t.p2pkhSigs, s ≤ ecdsaMax
  p2wpkh : ∀ s ∈ t.p2wpkhSigs, s ≤ ecdsaMax
  nested : ∀ s ∈ t.nestedSigs, s ≤ ecdsaMax
  p2tr : ∀ s ∈ t.p2trSigs, s ≤ 65

/-- The change output agrees with the estimator's `changeScriptSize`: a
change output is present only if `cs > 0`, and its script is no larger.
NEW enforces equality in `InputSelection.Complete` (txauthor/author.go:433);
OLD relied on the ChangeSource contract (old author.go:85-86). -/
def ChangeFits (t : ActualTx) (cs : Nat) : Prop :=
  match t.change with
  | some cl => 0 < cs ∧ cl ≤ cs
  | none => True

end ActualTx
end Formal
