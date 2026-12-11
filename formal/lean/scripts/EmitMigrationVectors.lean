import Formal.Migration.Vectors
/-! Prints the migration conformance vectors as JSON.

Run from `formal/lean`: `lake build && lake env lean --run scripts/EmitMigrationVectors.lean`. -/

def main : IO Unit := IO.println Formal.Migration.vectorsJson
