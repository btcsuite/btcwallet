package db

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// spendShape is one way to spend an output: the output's script and the
// signature script and witness of an input that spends it.
type spendShape struct {
	// name is the subtest name.
	name string

	// pkScript is the script of the spent output.
	pkScript []byte

	// sigScript is the spending input's signature script.
	sigScript []byte

	// witness is the spending input's witness.
	witness wire.TxWitness

	// determined reports whether the input determines pkScript. When it
	// does not, WatchInput must leave the script empty.
	determined bool
}

// testKey returns a deterministic private key built from seed.
func testKey(seed byte) *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{seed}, 32))

	return key
}

// testScript builds a script with add and fails the test on a builder error.
func testScript(t *testing.T, add func(*txscript.ScriptBuilder)) []byte {
	t.Helper()

	builder := txscript.NewScriptBuilder()
	add(builder)

	script, err := builder.Script()
	require.NoError(t, err)

	return script
}

// hashScript returns the output script of the given type paying hash.
func hashScript(t *testing.T, class txscript.ScriptClass, hash []byte) []byte {
	t.Helper()

	return testScript(t, func(b *txscript.ScriptBuilder) {
		if class == txscript.PubKeyHashTy {
			b.AddOp(txscript.OP_DUP).AddOp(txscript.OP_HASH160).
				AddData(hash).AddOp(txscript.OP_EQUALVERIFY).
				AddOp(txscript.OP_CHECKSIG)

			return
		}

		if class == txscript.ScriptHashTy {
			b.AddOp(txscript.OP_HASH160).AddData(hash).
				AddOp(txscript.OP_EQUAL)

			return
		}

		b.AddOp(txscript.OP_0).AddData(hash)
	})
}

// spendShapes returns a spend of every output type the wallet sees, with
// signatures of the real size and encoding. The signatures need not verify,
// since the derivation reads only the shape of the input.
func spendShapes(t *testing.T) []spendShape {
	t.Helper()

	keyA, keyB := testKey(0x11), testKey(0x22)
	pubA := keyA.PubKey().SerializeCompressed()
	pubAFull := keyA.PubKey().SerializeUncompressed()

	digest := sha256.Sum256([]byte("spent script"))
	sig := append(ecdsa.Sign(keyA, digest[:]).Serialize(),
		byte(txscript.SigHashAll))
	schnorrSig, err := schnorr.Sign(keyA, digest[:])
	require.NoError(t, err)

	keySig := schnorrSig.Serialize()
	keySigHashType := append(bytes.Clone(keySig), byte(txscript.SigHashAll))

	// A 2-of-2 multisig script serves as both a P2SH redeem script and a
	// P2WSH witness script.
	multisig := testScript(t, func(b *txscript.ScriptBuilder) {
		b.AddOp(txscript.OP_2).AddData(pubA).
			AddData(keyB.PubKey().SerializeCompressed()).
			AddOp(txscript.OP_2).AddOp(txscript.OP_CHECKMULTISIG)
	})
	multisigHash := sha256.Sum256(multisig)

	nestedRedeem := testScript(t, func(b *txscript.ScriptBuilder) {
		b.AddOp(txscript.OP_0).AddData(address.Hash160(pubA))
	})

	// A taproot output whose script tree has two leaves, spent through
	// the first.
	internalKey := keyB.PubKey()
	leafA := testScript(t, func(b *txscript.ScriptBuilder) {
		b.AddData(schnorr.SerializePubKey(keyA.PubKey())).
			AddOp(txscript.OP_CHECKSIG)
	})
	leafB := testScript(t, func(b *txscript.ScriptBuilder) {
		b.AddOp(txscript.OP_RETURN)
	})
	tree := txscript.AssembleTaprootScriptTree(
		txscript.NewBaseTapLeaf(leafA), txscript.NewBaseTapLeaf(leafB),
	)
	rootHash := tree.RootNode.TapHash()
	scriptKey := txscript.ComputeTaprootOutputKey(internalKey, rootHash[:])
	scriptPathScript, err := txscript.PayToTaprootScript(scriptKey)
	require.NoError(t, err)

	block := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	controlBlock, err := block.ToBytes()
	require.NoError(t, err)

	keyPathScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(keyA.PubKey()),
	)
	require.NoError(t, err)

	annex := []byte{txscript.TaprootAnnexTag, 0x01}

	return []spendShape{{
		name: "p2pkh compressed",
		pkScript: hashScript(
			t, txscript.PubKeyHashTy, address.Hash160(pubA),
		),
		sigScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddData(sig).AddData(pubA)
		}),
		determined: true,
	}, {
		name: "p2pkh uncompressed",
		pkScript: hashScript(
			t, txscript.PubKeyHashTy, address.Hash160(pubAFull),
		),
		sigScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddData(sig).AddData(pubAFull)
		}),
		determined: true,
	}, {
		name: "p2sh multisig",
		pkScript: hashScript(
			t, txscript.ScriptHashTy, address.Hash160(multisig),
		),
		sigScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddOp(txscript.OP_0).AddData(sig).AddData(sig).
				AddData(multisig)
		}),
		determined: true,
	}, {
		name: "p2sh p2wpkh",
		pkScript: hashScript(
			t, txscript.ScriptHashTy, address.Hash160(nestedRedeem),
		),
		sigScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddData(nestedRedeem)
		}),
		witness:    wire.TxWitness{sig, pubA},
		determined: true,
	}, {
		name: "p2wpkh",
		pkScript: hashScript(
			t, txscript.WitnessV0PubKeyHashTy, address.Hash160(pubA),
		),
		witness:    wire.TxWitness{sig, pubA},
		determined: true,
	}, {
		name: "p2wsh multisig",
		pkScript: hashScript(
			t, txscript.WitnessV0ScriptHashTy, multisigHash[:],
		),
		witness:    wire.TxWitness{nil, sig, sig, multisig},
		determined: true,
	}, {
		name:       "p2tr script path",
		pkScript:   scriptPathScript,
		witness:    wire.TxWitness{keySig, leafA, controlBlock},
		determined: true,
	}, {
		name:     "p2tr script path with annex",
		pkScript: scriptPathScript,
		witness: wire.TxWitness{
			keySig, leafA, controlBlock, annex,
		},
		determined: true,
	}, {
		name:     "p2tr key path",
		pkScript: keyPathScript,
		witness:  wire.TxWitness{keySig},
	}, {
		name:     "p2tr key path with sighash type",
		pkScript: keyPathScript,
		witness:  wire.TxWitness{keySigHashType},
	}, {
		name:     "p2tr key path with annex",
		pkScript: keyPathScript,
		witness:  wire.TxWitness{keySig, annex},
	}, {
		name: "p2pk",
		pkScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddData(pubA).AddOp(txscript.OP_CHECKSIG)
		}),
		sigScript: testScript(t, func(b *txscript.ScriptBuilder) {
			b.AddData(sig)
		}),
	}, {
		name:     "pay to anchor",
		pkScript: txscript.PayToAnchorScript,
	}, {
		// The syncer DST spends foreign coins with this placeholder
		// witness, which no valid spend of any output type has.
		name:     "placeholder witness",
		pkScript: keyPathScript,
		witness:  wire.TxWitness{{0x01}},
	}}
}

// TestWatchInputDerivesOnlyDeterminedScripts checks the output script that
// WatchInput derives for a foreign input of every spend shape. A compact
// filter scan selects the block of a competitor that spends the input only by
// this script, so a wrong script hides that block. The test exists because
// txscript.ComputePkScript returned a wrong script for taproot spends,
// uncompressed-key P2PKH and P2PK. Each shape must yield the spent output's
// exact script when the input determines it and no script otherwise.
func TestWatchInputDerivesOnlyDeterminedScripts(t *testing.T) {
	t.Parallel()

	for _, shape := range spendShapes(t) {
		t.Run(shape.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: An input spending an output of this shape.
			txIn := &wire.TxIn{
				PreviousOutPoint: wire.OutPoint{Index: 3},
				SignatureScript:  shape.sigScript,
				Witness:          shape.witness,
			}

			// Act: Derive the watch entry for the input.
			info := WatchInput(txIn)

			// Assert: The outpoint is always watched, with the exact
			// script when the input determines it and none
			// otherwise.
			require.Equal(t, txIn.PreviousOutPoint, info.OutPoint)

			if shape.determined {
				require.Equal(t, shape.pkScript, info.PkScript)
			} else {
				require.Empty(t, info.PkScript)
			}
		})
	}
}

// TestWatchInputRejectsInvalidShapes checks that inputs no valid spend can
// have, or whose spent script is ambiguous, yield no script, so the watch
// falls back to reading every block. A P2WSH witness script that does not
// parse and a script path with a malformed control block cannot execute, and
// a signature script that is not push only cannot spend a P2SH or key output.
// A key behind extra pushes and a witness ending in an uncompressed key have
// two readings, so neither may be guessed.
func TestWatchInputRejectsInvalidShapes(t *testing.T) {
	t.Parallel()

	leaf := []byte{txscript.OP_TRUE}
	badControlBlock := append([]byte{0xc0}, bytes.Repeat([]byte{1}, 40)...)

	tests := []struct {
		name      string
		sigScript []byte
		witness   wire.TxWitness
	}{{
		name:    "unparsable witness script",
		witness: wire.TxWitness{{0x01}, {txscript.OP_PUSHDATA1}},
	}, {
		name:    "malformed control block",
		witness: wire.TxWitness{leaf, badControlBlock},
	}, {
		name:      "non push signature script",
		sigScript: []byte{txscript.OP_DUP},
	}, {
		name: "key behind extra pushes",
		sigScript: append(
			[]byte{txscript.OP_0, txscript.OP_1, 33, 0x02},
			make([]byte, 32)...,
		),
	}, {
		name:    "uncompressed key witness",
		witness: wire.TxWitness{
			{0x30}, append([]byte{0x04}, make([]byte, 64)...),
		},
	}, {
		name:      "empty redeem script",
		sigScript: []byte{txscript.OP_0},
	}}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: An input of an invalid shape.
			txIn := &wire.TxIn{
				SignatureScript: test.sigScript,
				Witness:         test.witness,
			}

			// Act: Derive the watch entry for the input.
			info := WatchInput(txIn)

			// Assert: No script is derived.
			require.Empty(t, info.PkScript)
		})
	}
}
