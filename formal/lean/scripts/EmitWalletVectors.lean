import Formal.Wallet.Vectors
/-! Prints the wallet transaction-graph conformance vectors as JSON.

Run from `formal/lean`: `lake build && lake env lean --run scripts/EmitWalletVectors.lean`. -/

def main : IO Unit := IO.println Formal.Wallet.Vectors.vectorsJson
