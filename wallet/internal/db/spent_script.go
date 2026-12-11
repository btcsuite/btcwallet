package db

import (
	"crypto/sha256"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// pubKeyBytesLenUncompressed is the length of an uncompressed or hybrid
// public key.
const pubKeyBytesLenUncompressed = 65

// spentOutputScript returns the script of the output that an input with the
// given signature script and witness spends, or nil when they do not
// determine it. It never guesses: a compact filter scan reads every block
// while it watches an outpoint without a script, but a wrong script hides the
// spender's block from the scan.
//
// The input is assumed to be valid, since every transaction the wallet
// records comes from a block, the mempool or the wallet itself. Validity
// settles most shapes:
//   - A P2PKH spend pushes a signature and a public key, compressed or not,
//     and the output pays the key's hash. Any other push count before a key
//     is not determined.
//   - A P2PK or bare multisig spend pushes only signatures, so its output,
//     which holds the keys, is not determined.
//   - Any other push-only signature script is a P2SH spend, including a
//     wrapped segwit spend, and its last push is the redeem script.
//   - A witness whose last element starts with 0x50, after at least one
//     other, carries a taproot annex, since a P2WSH witness script that
//     starts with OP_RESERVED always fails.
//   - A taproot script-path spend ends with the leaf script and a control
//     block, which together fix the output key. A P2WSH witness script cannot
//     start with the tapscript leaf version byte, which is an invalid opcode.
//   - A taproot key-path spend is a lone 64- or 65-byte signature and
//     carries no script. A P2WSH script that takes no arguments is the only
//     other reading, so a lone element of that size is not determined.
//   - A two-element witness that ends with a compressed public key is a
//     P2WPKH spend. One that ends with a 65-byte key encoding may be a
//     non-standard uncompressed P2WPKH spend or a P2WSH spend, so it is not
//     determined.
//   - Any other witness is a P2WSH spend whose last element is the witness
//     script, which must parse to execute.
//
// Like txscript.ComputePkScript, the derivation reads a public key by its
// encoding alone, so a P2SH redeem script or a P2WSH witness script with the
// length and first byte of a public key is read as one. A taproot spend with
// a leaf version other than tapscript is non-standard, and is read as P2WSH.
// An input with neither a signature script nor a witness, such as a
// pay-to-anchor spend, is not determined.
func spentOutputScript(sigScript []byte, witness wire.TxWitness) []byte {
	switch {
	case len(sigScript) > 0:
		return sigScriptOutput(sigScript)

	case len(witness) > 0:
		return witnessOutput(witness)

	default:
		return nil
	}
}

// sigScriptOutput returns the output script spent by a non-witness or wrapped
// segwit input with the given signature script, or nil when the signature
// script does not determine it.
func sigScriptOutput(sigScript []byte) []byte {
	// Only P2SH and the key spends push data alone, and P2SH requires it.
	if !txscript.IsPushOnlyScript(sigScript) {
		return nil
	}

	var (
		pushes int
		last   []byte
	)

	const scriptVersion = 0

	tokenizer := txscript.MakeScriptTokenizer(scriptVersion, sigScript)
	for tokenizer.Next() {
		pushes++
		last = tokenizer.Data()
	}

	if tokenizer.Err() != nil {
		return nil
	}

	switch {
	case pushes == 2 && isPubKeyEncoding(last):
		return buildScript(func(b *txscript.ScriptBuilder) {
			b.AddOp(txscript.OP_DUP).AddOp(txscript.OP_HASH160).
				AddData(address.Hash160(last)).
				AddOp(txscript.OP_EQUALVERIFY).
				AddOp(txscript.OP_CHECKSIG)
		})

	// An empty redeem script leaves nothing on the stack and fails, so
	// an empty last push is never a P2SH spend.
	// A key behind extra pushes is no standard spend, and P2SH of the key
	// would be a guess.
	case len(last) == 0 || isSignatureEncoding(last) ||
		isPubKeyEncoding(last):
		return nil

	default:
		return buildScript(func(b *txscript.ScriptBuilder) {
			b.AddOp(txscript.OP_HASH160).
				AddData(address.Hash160(last)).
				AddOp(txscript.OP_EQUAL)
		})
	}
}

// witnessOutput returns the output script spent by a native witness input
// with the given non-empty witness, or nil when the witness does not
// determine it.
func witnessOutput(witness wire.TxWitness) []byte {
	witness, annexed := stripAnnex(witness)
	last := witness[len(witness)-1]

	switch {
	case isKeyPathWitness(witness, annexed):
		return nil

	case isTapscriptWitness(witness):
		return tapscriptOutput(witness[len(witness)-2], last)

	case annexed:
		return nil

	case len(witness) == 2 && isPubKeyEncoding(last):
		return p2wpkhOutput(last)

	case !scriptParses(last):
		return nil

	default:
		hash := sha256.Sum256(last)

		return buildScript(func(b *txscript.ScriptBuilder) {
			b.AddOp(txscript.OP_0).AddData(hash[:])
		})
	}
}

// p2wpkhOutput returns the P2WPKH script paying pubKey when it is compressed.
// A witness that ends with an uncompressed key encoding is either a
// non-standard P2WPKH spend or a P2WSH spend, so it returns nil.
func p2wpkhOutput(pubKey []byte) []byte {
	if len(pubKey) != btcec.PubKeyBytesLenCompressed {
		return nil
	}

	return buildScript(func(b *txscript.ScriptBuilder) {
		b.AddOp(txscript.OP_0).AddData(address.Hash160(pubKey))
	})
}

// stripAnnex returns witness without its taproot annex and reports whether
// it had one. Only a taproot spend can carry an annex: a last element that
// starts with 0x50 after at least one other.
func stripAnnex(witness wire.TxWitness) (wire.TxWitness, bool) {
	last := witness[len(witness)-1]
	if len(witness) < 2 || len(last) == 0 ||
		last[0] != txscript.TaprootAnnexTag {

		return witness, false
	}

	return witness[:len(witness)-1], true
}

// isKeyPathWitness reports whether witness, with any annex removed, may be a
// taproot key-path spend: a lone signature, with or without a sighash byte.
// Without an annex, a P2WSH script that takes no arguments has the same
// shape, so neither reading is certain.
func isKeyPathWitness(witness wire.TxWitness, annexed bool) bool {
	if len(witness) != 1 {
		return false
	}

	size := len(witness[0])

	return annexed || size == schnorr.SignatureSize ||
		size == schnorr.SignatureSize+1
}

// isTapscriptWitness reports whether witness, with any annex removed, ends
// with a control block of the tapscript leaf version. No P2WSH witness script
// starts with that byte, since it is an invalid opcode.
func isTapscriptWitness(witness wire.TxWitness) bool {
	// A script-path spend reveals at least the leaf script and the
	// control block.
	const minItems = 2
	if len(witness) < minItems {
		return false
	}

	last := witness[len(witness)-1]

	return len(last) > 0 &&
		last[0]&^1 == byte(txscript.BaseLeafVersion)
}

// tapscriptOutput returns the P2TR script committing to leafScript under the
// internal key and merkle proof of controlBlock, or nil when the control block
// does not parse.
func tapscriptOutput(leafScript, controlBlock []byte) []byte {
	block, err := txscript.ParseControlBlock(controlBlock)
	if err != nil {
		return nil
	}

	outputKey := txscript.ComputeTaprootOutputKey(
		block.InternalKey, block.RootHash(leafScript),
	)

	script, err := txscript.PayToTaprootScript(outputKey)
	if err != nil {
		return nil
	}

	return script
}

// isPubKeyEncoding reports whether data has the length and prefix of a
// compressed, uncompressed or hybrid public key.
func isPubKeyEncoding(data []byte) bool {
	switch len(data) {
	case btcec.PubKeyBytesLenCompressed:
		return data[0] == 0x02 || data[0] == 0x03

	case pubKeyBytesLenUncompressed:
		return data[0] == 0x04 || data[0] == 0x06 || data[0] == 0x07

	default:
		return false
	}
}

// isSignatureEncoding reports whether data is a DER signature followed by a
// sighash byte.
func isSignatureEncoding(data []byte) bool {
	if len(data) == 0 {
		return false
	}

	_, err := ecdsa.ParseDERSignature(data[:len(data)-1])

	return err == nil
}

// scriptParses reports whether script tokenizes as a version 0 script.
func scriptParses(script []byte) bool {
	const scriptVersion = 0

	tokenizer := txscript.MakeScriptTokenizer(scriptVersion, script)
	for tokenizer.Next() {
		// Only a tokenizer error matters, so each opcode is skipped.
	}

	return tokenizer.Err() == nil
}

// buildScript runs add on a fresh script builder and returns its script, or
// nil if the builder rejects it.
func buildScript(add func(*txscript.ScriptBuilder)) []byte {
	builder := txscript.NewScriptBuilder()
	add(builder)

	script, err := builder.Script()
	if err != nil {
		return nil
	}

	return script
}
