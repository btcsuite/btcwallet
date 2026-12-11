import Formal.Wallet.Import
/-! Prints the wallet transaction-graph conformance vectors as JSON, with
the kvdb import cases.

Run from `formal/lean`: `lake build && lake env lean --run scripts/EmitWalletVectors.lean`. -/

def main : IO Unit := IO.println Formal.Wallet.walletVectorsJson
