package db

import (
	"crypto/sha256"
	"slices"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// spentOutputScript returns the spent output script for sigScript and witness
// assuming a consensus-valid input, or nil when undetermined so filter scans
// read blocks until spent (wrong scripts hide spenders). Residual edge cases:
// two-item DER+curve P2SH/P2WSH emit P2PKH/P2WPKH, and < 0xc0 non-tapscript
// leaf versions starting with valid v0 opcodes emit P2WSH (>= 0xc2 nil).
func spentOutputScript(sigScript []byte, witness wire.TxWitness) []byte {
	// Check signature scripts first so P2SH-wrapped segwit hashes the
	// redeem script rather than an inner witness program.
	switch {
	case len(sigScript) > 0:
		return sigScriptOutput(sigScript)
	case len(witness) > 0:
		return witnessOutput(witness)
	default:
		return nil
	}
}

// parsePushOnlySigScript validates push-only opcodes in one pass and returns
// the push count, first push, and last push.
func parsePushOnlySigScript(sigScript []byte) (int, []byte, []byte, bool) {
	pushes, first, last := 0, []byte(nil), []byte(nil)

	tok := txscript.MakeScriptTokenizer(0, sigScript)
	for tok.Next() {
		// Reject non-push opcodes; standard inputs only push data.
		if tok.Opcode() > txscript.OP_16 {
			return 0, nil, nil, false
		}

		if pushes == 0 {
			first = tok.Data()
		}

		pushes++
		last = tok.Data()
	}

	return pushes, first, last, tok.Err() == nil
}

// sigScriptOutput returns the P2PKH or P2SH script, or nil when undetermined.
func sigScriptOutput(sigScript []byte) []byte {
	pushes, first, last, ok := parsePushOnlySigScript(sigScript)
	if !ok || len(last) == 0 {
		return nil
	}

	// Require both a valid DER sig and a valid secp256k1 key for P2PKH so
	// non-curve 65-byte redeem scripts fall through to P2SH.
	_, err := btcec.ParsePubKey(last)
	if pushes == 2 && err == nil && isSignatureEncoding(first) {
		p := []byte{txscript.OP_DUP, txscript.OP_HASH160, txscript.OP_DATA_20}
		s := []byte{txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG}

		return slices.Concat(p, address.Hash160(last), s)
	}

	// Reject bare sigs, unparsable redeem scripts, and buried pubkeys.
	if isSignatureEncoding(last) || err == nil || !scriptParses(last) {
		return nil
	}

	p := []byte{txscript.OP_HASH160, txscript.OP_DATA_20}

	return slices.Concat(p, address.Hash160(last), []byte{txscript.OP_EQUAL})
}

// witnessOutput returns the output script for a non-empty witness, or nil.
func witnessOutput(witness wire.TxWitness) []byte {
	// Strip a trailing BIP 341 annex when >= 2 stack items are present.
	annexed := hasTaprootAnnex(witness)
	if annexed {
		witness = witness[:len(witness)-1]
	}

	// Detect tapscript control blocks (0xc0/0xc1), reject remaining
	// annexed/empty/non-tapscript leaf versions (>= 0xc2), else parse v0.
	last := witness[len(witness)-1]
	switch {
	case len(witness) >= 2 && len(last) > 0 &&
		last[0]&^1 == byte(txscript.BaseLeafVersion):
		return tapscriptOutput(witness[len(witness)-2], last)
	case annexed || len(last) == 0 ||
		last[0] >= byte(txscript.BaseLeafVersion):
		return nil
	default:
		return v0WitnessOutput(witness, last)
	}
}

// hasTaprootAnnex reports whether w ends with a BIP 341 annex tag.
func hasTaprootAnnex(w wire.TxWitness) bool {
	last := w[len(w)-1]
	return len(w) >= 2 && len(last) > 0 && last[0] == txscript.TaprootAnnexTag
}

// v0WitnessOutput returns P2WPKH or P2WSH for witness, or nil if undetermined.
func v0WitnessOutput(witness wire.TxWitness, last []byte) []byte {
	_, err := btcec.ParsePubKey(last)
	switch {
	// Reject 1-item Taproot key-path spends (64- or 65-byte signatures).
	case len(witness) == 1 && (len(last) == schnorr.SignatureSize ||
		len(last) == schnorr.SignatureSize+1):
		return nil
	// Two-item key shapes require a DER sig and compressed curve point;
	// non-DER or uncompressed witnesses fall back to nil.
	case len(witness) == 2 && err == nil:
		if !isSignatureEncoding(witness[0]) ||
			len(last) != btcec.PubKeyBytesLenCompressed {

			return nil
		}

		p := []byte{txscript.OP_0, txscript.OP_DATA_20}

		return append(p, address.Hash160(last)...)
	case !scriptParses(last):
		return nil
	default:
		hash := sha256.Sum256(last)
		return append([]byte{txscript.OP_0, txscript.OP_DATA_32}, hash[:]...)
	}
}

// tapscriptOutput returns the P2TR script for a valid leaf and control block.
func tapscriptOutput(leafScript, controlBlock []byte) []byte {
	block, err := txscript.ParseControlBlock(controlBlock)
	if err != nil {
		return nil
	}

	outputKey := txscript.ComputeTaprootOutputKey(
		block.InternalKey, block.RootHash(leafScript),
	)

	// Reject control blocks whose output Y parity mismatches the derived key.
	oddY := outputKey.SerializeCompressed()[0] ==
		secp256k1.PubKeyFormatCompressedOdd
	if oddY != block.OutputKeyYIsOdd {
		return nil
	}

	script, err := txscript.PayToTaprootScript(outputKey)
	if err != nil {
		return nil
	}

	return script
}

// isSignatureEncoding reports whether data is a DER sig plus sighash byte.
func isSignatureEncoding(data []byte) bool {
	if len(data) == 0 {
		return false
	}

	_, err := ecdsa.ParseDERSignature(data[:len(data)-1])

	return err == nil
}

// scriptParses reports whether script tokenizes cleanly as a v0 script.
func scriptParses(script []byte) bool {
	tok := txscript.MakeScriptTokenizer(0, script)
	for tok.Next() {
		// Only tokenizer errors matter here.
	}

	return tok.Err() == nil
}
