package zero

import "testing"

func TestZeroNilSafe(t *testing.T) {
	BigInt(nil)
	Bytea32(nil)
	Bytea64(nil)
}
