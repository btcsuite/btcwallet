// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"crypto/sha256"
	"math"
	"slices"
	"testing"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/btcsuite/btcwallet/wallet/internal/signing"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// testAuthKeys returns two deterministic private keys, so a fixture can sign
// with one key and name another.
func testAuthKeys() [2]*btcec.PrivateKey {
	first, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{1}, 32))
	second, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{2}, 32))

	return [2]*btcec.PrivateKey{first, second}
}

// testAuthPacket returns a one-input packet spending utxo at the given input
// sighash, along with the sighash cache and prevout fetcher for it.
func testAuthPacket(t *testing.T, utxo *wire.TxOut,
	hashType txscript.SigHashType) (*psbt.Packet, *txscript.TxSigHashes,
	txscript.PrevOutputFetcher) {

	t.Helper()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 3}})
	tx.AddTxOut(&wire.TxOut{Value: 500, PkScript: []byte{txscript.OP_TRUE}})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Inputs[0].WitnessUtxo = utxo
	packet.Inputs[0].SighashType = hashType

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	return packet, txscript.NewTxSigHashes(tx, prevOuts), prevOuts
}

// testP2WPKHScript returns the P2WPKH output script paying a key.
func testP2WPKHScript(t *testing.T, key *btcec.PublicKey) []byte {
	t.Helper()

	addr, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(key.SerializeCompressed()), &chainParams,
	)
	require.NoError(t, err)

	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return script
}

// TestAuthorizeSignRecordsP2WPKH verifies that a P2WPKH partial signature is
// kept only when its key is the one the output pays and it verifies over the
// input's digest at the input's sighash.
func TestAuthorizeSignRecordsP2WPKH(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// signer is the key that produces the signature.
		signer int

		// recordKey is the key the record names.
		recordKey int

		// valueDelta is added to the spent value before signing, so a
		// non-zero value signs the wrong digest.
		valueDelta int64

		// sigHash is the sighash the signature is made with. The input
		// requests SIGHASH_ALL.
		sigHash txscript.SigHashType

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name:    "valid",
		sigHash: txscript.SigHashAll,
	}, {
		name:      "key the output does not pay",
		signer:    1,
		recordKey: 1,
		sigHash:   txscript.SigHashAll,
		wantErr:   ErrInvalidSignatureRecord,
	}, {
		name:    "signed by another key",
		signer:  1,
		sigHash: txscript.SigHashAll,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:       "wrong digest",
		valueDelta: 1,
		sigHash:    txscript.SigHashAll,
		wantErr:    ErrInvalidSignatureRecord,
	}, {
		name:    "other sighash",
		sigHash: txscript.SigHashNone,
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an output paying key 0, and a record signed
			// as the case describes.
			keys := testAuthKeys()
			utxo := &wire.TxOut{
				Value:    1000,
				PkScript: testP2WPKHScript(t, keys[0].PubKey()),
			}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0,
				utxo.Value+tc.valueDelta, utxo.PkScript,
				tc.sigHash, keys[tc.signer],
			)
			require.NoError(t, err)

			recordKey := keys[tc.recordKey].PubKey()
			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    recordKey.SerializeCompressed(),
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the valid record passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsUnsetSighash verifies which partial signatures an
// input that sets no sighash type accepts: SIGHASH_ALL, the BIP 174 default,
// but not the zero byte, which is non-standard for ECDSA, nor anything else.
func TestAuthorizeSignRecordsUnsetSighash(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sigHash txscript.SigHashType
		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name:    "bip 174 default",
		sigHash: txscript.SigHashAll,
	}, {
		name:    "zero byte",
		sigHash: txscript.SigHashDefault,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:    "other sighash",
		sigHash: txscript.SigHashNone,
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an input with no sighash type, carrying a
			// signature made with the case's sighash.
			key := testAuthKeys()[0]
			utxo := &wire.TxOut{
				Value:    1000,
				PkScript: testP2WPKHScript(t, key.PubKey()),
			}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, tc.sigHash, key,
			)
			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    key.PubKey().SerializeCompressed(),
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the default passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsP2PKH verifies that a legacy P2PKH signature is
// checked over the legacy digest.
func TestAuthorizeSignRecordsP2PKH(t *testing.T) {
	t.Parallel()

	// Arrange: a P2PKH output and a signature for it.
	key := testAuthKeys()[0]
	addr, err := address.NewAddressPubKeyHash(
		address.Hash160(key.PubKey().SerializeCompressed()),
		&chainParams,
	)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)

	sig, err := txscript.RawTxInSignature(
		packet.UnsignedTx, 0, pkScript, txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: sig,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record passes.
	require.NoError(t, err)
}

// TestAuthorizeSignRecordsNestedP2WPKH verifies that a nested P2WPKH signature
// is checked through the redeem script the output commits to.
func TestAuthorizeSignRecordsNestedP2WPKH(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// redeemKey is the key whose P2WPKH program the input carries
		// as its redeem script, and that signs over it. The output
		// always wraps key 0's program.
		redeemKey int

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name: "committed redeem script",
	}, {
		name:      "redeem script the output does not pay",
		redeemKey: 1,
		wantErr:   ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a P2SH output wrapping key 0's P2WPKH
			// program, and an input carrying the case's redeem
			// script with a signature over it.
			keys := testAuthKeys()
			addr, err := address.NewAddressScriptHash(
				testP2WPKHScript(t, keys[0].PubKey()),
				&chainParams,
			)
			require.NoError(t, err)
			pkScript, err := txscript.PayToAddrScript(addr)
			require.NoError(t, err)

			utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)

			signer := keys[tc.redeemKey]
			redeem := testP2WPKHScript(t, signer.PubKey())
			packet.Inputs[0].RedeemScript = redeem

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				redeem, txscript.SigHashAll, signer,
			)
			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    signer.PubKey().SerializeCompressed(),
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the committed redeem script passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// testP2WSHMultisig returns a 2-of-2 witness script over both test keys and the
// P2WSH output script paying it.
func testP2WSHMultisig(t *testing.T,
	keys [2]*btcec.PrivateKey) ([]byte, []byte) {

	t.Helper()

	addrKeys := make([]*address.AddressPubKey, 0, len(keys))
	for _, key := range keys {
		addrKey, err := address.NewAddressPubKey(
			key.PubKey().SerializeCompressed(), &chainParams,
		)
		require.NoError(t, err)

		addrKeys = append(addrKeys, addrKey)
	}

	witnessScript, err := txscript.MultiSigScript(addrKeys, 2)
	require.NoError(t, err)

	hash := sha256.Sum256(witnessScript)
	addr, err := address.NewAddressWitnessScriptHash(hash[:], &chainParams)
	require.NoError(t, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	return witnessScript, pkScript
}

// TestAuthorizeSignRecordsP2WSH verifies that a P2WSH signature is checked
// through the witness script the output commits to.
func TestAuthorizeSignRecordsP2WSH(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// scriptSuffix is appended to the witness script the input
		// carries, so a non-empty suffix breaks the commitment.
		scriptSuffix []byte

		// signer is the key that signs and that the record names: 1
		// is the script's co-signer, 2 a key the script does not
		// commit to.
		signer int

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name:   "co-signer in the committed script",
		signer: 1,
	}, {
		name:    "key the script does not commit to",
		signer:  2,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:         "witness script the output does not pay",
		scriptSuffix: []byte{txscript.OP_NOP},
		signer:       1,
		wantErr:      ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a 2-of-2 output, and one signature over the
			// witness script the input carries.
			keys := testAuthKeys()
			witnessScript, pkScript := testP2WSHMultisig(t, keys)

			outsider, _ := btcec.PrivKeyFromBytes(
				bytes.Repeat([]byte{3}, 32),
			)
			signer := [3]*btcec.PrivateKey{
				keys[0], keys[1], outsider,
			}[tc.signer]

			utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)

			packet.Inputs[0].WitnessScript = append(
				bytes.Clone(witnessScript), tc.scriptSuffix...,
			)

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				packet.Inputs[0].WitnessScript,
				txscript.SigHashAll, signer,
			)
			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    signer.PubKey().SerializeCompressed(),
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the committed script passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// testKeyHashScript returns a script that commits to a key by its hash,
// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`.
func testKeyHashScript(t *testing.T, key *btcec.PublicKey) []byte {
	t.Helper()

	script, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_DUP).
		AddOp(txscript.OP_HASH160).
		AddData(address.Hash160(key.SerializeCompressed())).
		AddOp(txscript.OP_EQUALVERIFY).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err)

	return script
}

// TestAuthorizeSignRecordsHashCommittedWitnessKey verifies that a P2WSH
// signature is kept when its witness script commits to the key by hash rather
// than pushing it.
func TestAuthorizeSignRecordsHashCommittedWitnessKey(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WSH output whose witness script pushes only the key's
	// hash, and a valid signature over that script.
	key := testAuthKeys()[0]
	witnessScript := testKeyHashScript(t, key.PubKey())

	hash := sha256.Sum256(witnessScript)
	addr, err := address.NewAddressWitnessScriptHash(hash[:], &chainParams)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)
	packet.Inputs[0].WitnessScript = witnessScript

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, witnessScript,
		txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: sig,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record passes.
	require.NoError(t, err)
}

// TestAuthorizeSignRecordsHashCommittedRedeemKey verifies that a legacy P2SH
// signature is kept when its redeem script commits to the key by hash rather
// than pushing it.
func TestAuthorizeSignRecordsHashCommittedRedeemKey(t *testing.T) {
	t.Parallel()

	// Arrange: a P2SH output whose redeem script pushes only the key's
	// hash, and a valid legacy signature over that script.
	key := testAuthKeys()[0]
	redeem := testKeyHashScript(t, key.PubKey())

	addr, err := address.NewAddressScriptHash(redeem, &chainParams)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)
	packet.Inputs[0].RedeemScript = redeem

	sig, err := txscript.RawTxInSignature(
		packet.UnsignedTx, 0, redeem, txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: sig,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record passes.
	require.NoError(t, err)
}

// TestAuthorizeSignRecordsTrailingDERBytes verifies that a partial signature
// with bytes between its DER signature and its sighash byte is refused, even
// though the DER signature itself verifies.
func TestAuthorizeSignRecordsTrailingDERBytes(t *testing.T) {
	t.Parallel()

	// Arrange: a valid P2WPKH signature with one byte inserted after its
	// DER signature.
	key := testAuthKeys()[0]
	utxo := &wire.TxOut{
		Value: 1000, PkScript: testP2WPKHScript(t, key.PubKey()),
	}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, utxo.PkScript,
		txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	der := sig[:len(sig)-1]
	padded := append(bytes.Clone(der), 0xaa, byte(txscript.SigHashAll))
	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: padded,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// TestAuthorizeSignRecordsWitnessKeyUse verifies that a P2WSH signature is
// kept only when a signature check in the witness script is shown to use its
// key.
func TestAuthorizeSignRecordsWitnessKeyUse(t *testing.T) {
	t.Parallel()

	keys := testAuthKeys()
	key := keys[0].PubKey().SerializeCompressed()
	other := keys[1].PubKey().SerializeCompressed()

	build := func(b *txscript.ScriptBuilder) []byte {
		script, err := b.Script()
		require.NoError(t, err)

		return script
	}

	tests := []struct {
		name string

		// script is the witness script the output commits to.
		script []byte

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name: "key checked by OP_CHECKSIG",
		script: build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_CHECKSIG)),
	}, {
		name: "key in a multisig",
		script: build(txscript.NewScriptBuilder().
			AddOp(txscript.OP_1).
			AddData(other).
			AddData(key).
			AddOp(txscript.OP_2).
			AddOp(txscript.OP_CHECKMULTISIG)),
	}, {
		name: "multisig counting more keys than it pushes",
		script: build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_2).
			AddOp(txscript.OP_CHECKMULTISIG)),
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name: "multisig counting an op that is not a key",
		script: build(txscript.NewScriptBuilder().
			AddOp(txscript.OP_1).
			AddOp(txscript.OP_DUP).
			AddData(key).
			AddOp(txscript.OP_2).
			AddOp(txscript.OP_CHECKMULTISIG)),
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name: "key dropped before another key's check",
		script: build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_DROP).
			AddData(other).
			AddOp(txscript.OP_CHECKSIG)),
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a P2WSH output committing to the case's
			// script, and a valid signature by key 0 over it.
			hash := sha256.Sum256(tc.script)
			addr, err := address.NewAddressWitnessScriptHash(
				hash[:], &chainParams,
			)
			require.NoError(t, err)
			pkScript, err := txscript.PayToAddrScript(addr)
			require.NoError(t, err)

			utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)
			packet.Inputs[0].WitnessScript = tc.script

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				tc.script, txscript.SigHashAll, keys[0],
			)
			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    key,
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only a key a check is shown to use passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsWitnessCodeSeparator verifies that a P2WSH
// signature is checked over the witness script from the code separator its
// signature check runs, and refused when that separator cannot be told from
// the script alone.
func TestAuthorizeSignRecordsWitnessCodeSeparator(t *testing.T) {
	t.Parallel()

	keys := testAuthKeys()
	key := keys[0].PubKey().SerializeCompressed()
	other := keys[1].PubKey().SerializeCompressed()

	build := func(b *txscript.ScriptBuilder) []byte {
		script, err := b.Script()
		require.NoError(t, err)

		return script
	}

	// A 33-byte key push takes 34 bytes and a separator one more.
	separated := build(txscript.NewScriptBuilder().
		AddData(key).
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_CHECKSIG))
	branching := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_IF).
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_ENDIF).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG))
	checkedFirst := build(txscript.NewScriptBuilder().
		AddData(other).
		AddOp(txscript.OP_CHECKSIGVERIFY).
		AddOp(txscript.OP_CODESEPARATOR).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG))
	keyFirst := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_IF).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ELSE).
		AddData(other).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ENDIF))
	keySecond := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_IF).
		AddData(other).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ELSE).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ENDIF))

	tests := []struct {
		name string

		// script is the witness script the output commits to.
		script []byte

		// signedFrom is the byte offset the signed script code starts
		// at.
		signedFrom int

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name:       "separator the script runs",
		script:     separated,
		signedFrom: 35,
	}, {
		name:    "signature over the whole script",
		script:  separated,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:       "separator inside a branch",
		script:     branching,
		signedFrom: 2,
		wantErr:    ErrInvalidSignatureRecord,
	}, {
		name:       "separator after another key's check",
		script:     checkedFirst,
		signedFrom: 36,
	}, {
		name:       "separator before the branch with the key",
		script:     keyFirst,
		signedFrom: 1,
	}, {
		name:       "separator before the other branch with the key",
		script:     keySecond,
		signedFrom: 1,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a P2WSH output committing to the case's
			// script, and a signature by key 0 over its code from the
			// case's offset.
			hash := sha256.Sum256(tc.script)
			addr, err := address.NewAddressWitnessScriptHash(
				hash[:], &chainParams,
			)
			require.NoError(t, err)
			pkScript, err := txscript.PayToAddrScript(addr)
			require.NoError(t, err)

			utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)
			packet.Inputs[0].WitnessScript = tc.script

			sig, err := txscript.RawTxInWitnessSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				tc.script[tc.signedFrom:], txscript.SigHashAll,
				keys[0],
			)
			require.NoError(t, err)

			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    key,
				Signature: sig,
			}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the signature from the separator the
			// script runs passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsMalformedPartialSig verifies that a partial
// signature whose bytes cannot be read is refused rather than trusted.
func TestAuthorizeSignRecordsMalformedPartialSig(t *testing.T) {
	t.Parallel()

	key := testAuthKeys()[0].PubKey().SerializeCompressed()

	tests := []struct {
		name      string
		pubKey    []byte
		signature []byte
	}{{
		name:      "empty signature",
		pubKey:    key,
		signature: []byte{},
	}, {
		// Well-formed lengths, but R and S are zero.
		name:   "invalid DER",
		pubKey: key,
		signature: []byte{
			0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
			byte(txscript.SigHashAll),
		},
	}, {
		name:      "key that does not parse",
		pubKey:    bytes.Repeat([]byte{0x05}, 33),
		signature: []byte{0x30, 0x01, byte(txscript.SigHashAll)},
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a P2WPKH input paying the key, carrying the
			// malformed record.
			keys := testAuthKeys()
			utxo := &wire.TxOut{
				Value:    1000,
				PkScript: testP2WPKHScript(t, keys[0].PubKey()),
			}
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashAll,
			)
			packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
				PubKey:    tc.pubKey,
				Signature: tc.signature,
			}}

			// Act: authorize the packet's records.
			err := authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: the record is refused.
			require.ErrorIs(t, err, ErrInvalidSignatureRecord)
		})
	}
}

// TestAuthorizeSignRecordsUnparseableScriptKey verifies that a partial
// signature naming a key that does not parse is refused, even when the
// committed witness script pushes those exact bytes.
func TestAuthorizeSignRecordsUnparseableScriptKey(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WSH output whose witness script pushes 33 bytes that
	// are not a key, and a record naming them with a well-formed DER
	// signature.
	badKey := bytes.Repeat([]byte{0x05}, 33)
	witnessScript, err := txscript.NewScriptBuilder().
		AddData(badKey).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err)

	hash := sha256.Sum256(witnessScript)
	addr, err := address.NewAddressWitnessScriptHash(hash[:], &chainParams)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)
	packet.Inputs[0].WitnessScript = witnessScript

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, witnessScript,
		txscript.SigHashAll, testAuthKeys()[0],
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    badKey,
		Signature: sig,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// TestAuthorizeSignRecordsDuplicatePartialSig verifies that two records for one
// key are refused, even when each would verify on its own.
func TestAuthorizeSignRecordsDuplicatePartialSig(t *testing.T) {
	t.Parallel()

	// Arrange: the same valid record twice.
	key := testAuthKeys()[0]
	utxo := &wire.TxOut{
		Value: 1000, PkScript: testP2WPKHScript(t, key.PubKey()),
	}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, utxo.PkScript,
		txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	record := &psbt.PartialSig{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: sig,
	}
	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{record, record}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the duplicate is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// TestAuthorizeSignRecordsPartialSigOnTaproot verifies that an ECDSA record is
// refused on a Taproot output, where it can never be part of a valid spend.
func TestAuthorizeSignRecordsPartialSigOnTaproot(t *testing.T) {
	t.Parallel()

	// Arrange: a BIP-86 output carrying an ECDSA record.
	key := testAuthKeys()[0]
	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(key.PubKey()),
	)
	require.NoError(t, err)

	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashAll,
	)

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value,
		testP2WPKHScript(t, key.PubKey()), txscript.SigHashAll, key,
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey:    key.PubKey().SerializeCompressed(),
		Signature: sig,
	}}

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// testOneLeafOutput returns a Taproot output committing to a single leaf with
// the given version and script under internal key 1, along with that leaf and
// the leaf script record proving it into the output.
func testOneLeafOutput(t *testing.T, keys [2]*btcec.PrivateKey,
	version txscript.TapscriptLeafVersion, script []byte) (*wire.TxOut,
	txscript.TapLeaf, *psbt.TaprootTapLeafScript) {

	t.Helper()

	leaf := txscript.NewTapLeaf(version, script)
	tree := txscript.AssembleTaprootScriptTree(leaf)
	root := tree.RootNode.TapHash()

	internalKey := keys[1].PubKey()
	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(internalKey, root[:]),
	)
	require.NoError(t, err)

	controlBlock := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	controlBytes, err := controlBlock.ToBytes()
	require.NoError(t, err)

	leafScript := &psbt.TaprootTapLeafScript{
		ControlBlock: controlBytes,
		Script:       script,
		LeafVersion:  version,
	}

	return &wire.TxOut{Value: 1000, PkScript: pkScript}, leaf, leafScript
}

// testTapscriptFixture returns a Taproot output with one leaf,
// `<key 0> OP_CHECKSIG`, under internal key 1, along with that leaf and the
// leaf script record proving it into the output.
func testTapscriptFixture(t *testing.T, keys [2]*btcec.PrivateKey) (
	*wire.TxOut, txscript.TapLeaf, *psbt.TaprootTapLeafScript) {

	t.Helper()

	script, err := txscript.NewScriptBuilder().
		AddData(schnorr.SerializePubKey(keys[0].PubKey())).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err)

	return testOneLeafOutput(t, keys, txscript.BaseLeafVersion, script)
}

// TestAuthorizeSignRecordsScriptSpend verifies that a Taproot script-path
// record is kept only when the leaf commits to its key, its sighash is one its
// input allows, and it verifies over that leaf's digest.
func TestAuthorizeSignRecordsScriptSpend(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// signer is the key that produces the signature.
		signer int

		// recordKey is the key the record names.
		recordKey int

		// sigHash is the sighash the signature is made with and the
		// record claims. The input sets none.
		sigHash txscript.SigHashType

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name: "valid",
	}, {
		name:    "signed by another key",
		signer:  1,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:      "key not in the leaf",
		signer:    1,
		recordKey: 1,
		wantErr:   ErrInvalidSignatureRecord,
	}, {
		name:    "explicit sighash all on an unset input",
		sigHash: txscript.SigHashAll,
	}, {
		name:    "other sighash",
		sigHash: txscript.SigHashNone,
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: the one-leaf output and a record signed as
			// the case describes.
			keys := testAuthKeys()
			utxo, leaf, leafScript := testTapscriptFixture(t, keys)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)
			packet.Inputs[0].TaprootLeafScript =
				[]*psbt.TaprootTapLeafScript{leafScript}

			sig, err := txscript.RawTxInTapscriptSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, leaf, tc.sigHash,
				keys[tc.signer],
			)
			require.NoError(t, err)

			// The record holds the bare signature, with any sighash
			// byte the signer appended moved to its own field.
			leafHash := leaf.TapHash()
			recordKey := keys[tc.recordKey].PubKey()
			packet.Inputs[0].TaprootScriptSpendSig =
				[]*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: schnorr.SerializePubKey(
						recordKey,
					),
					LeafHash:  leafHash[:],
					Signature: sig[:schnorr.SignatureSize],
					SigHash:   tc.sigHash,
				}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the valid record passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsScriptSpendKeyUse verifies that a script-path record
// is kept only when a signature check in its leaf is shown to use its key.
func TestAuthorizeSignRecordsScriptSpendKeyUse(t *testing.T) {
	t.Parallel()

	keys := testAuthKeys()
	key := schnorr.SerializePubKey(keys[0].PubKey())
	other := schnorr.SerializePubKey(keys[1].PubKey())

	build := func(b *txscript.ScriptBuilder) []byte {
		script, err := b.Script()
		require.NoError(t, err)

		return script
	}

	tests := []struct {
		name string

		// script is the leaf the output commits to.
		script []byte

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name: "key checked by OP_CHECKSIG",
		script: build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_CHECKSIG)),
	}, {
		name: "key committed by hash",
		script: build(txscript.NewScriptBuilder().
			AddOp(txscript.OP_DUP).
			AddOp(txscript.OP_HASH160).
			AddData(address.Hash160(key)).
			AddOp(txscript.OP_EQUALVERIFY).
			AddOp(txscript.OP_CHECKSIG)),
	}, {
		name: "key committed by another hash",
		script: build(txscript.NewScriptBuilder().
			AddOp(txscript.OP_DUP).
			AddOp(txscript.OP_SHA256).
			AddData(address.Hash160(key)).
			AddOp(txscript.OP_EQUALVERIFY).
			AddOp(txscript.OP_CHECKSIG)),
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name: "key checked by OP_CHECKSIGADD",
		script: build(txscript.NewScriptBuilder().
			AddData(other).
			AddOp(txscript.OP_CHECKSIG).
			AddData(key).
			AddOp(txscript.OP_CHECKSIGADD).
			AddOp(txscript.OP_2).
			AddOp(txscript.OP_NUMEQUAL)),
	}, {
		name: "key dropped before another key's check",
		script: build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_DROP).
			AddData(other).
			AddOp(txscript.OP_CHECKSIG)),
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an output committing to the case's leaf, and
			// a valid signature by key 0 over that leaf.
			utxo, leaf, leafScript := testOneLeafOutput(
				t, keys, txscript.BaseLeafVersion, tc.script,
			)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)
			packet.Inputs[0].TaprootLeafScript =
				[]*psbt.TaprootTapLeafScript{leafScript}

			sig, err := txscript.RawTxInTapscriptSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, leaf, txscript.SigHashDefault,
				keys[0],
			)
			require.NoError(t, err)

			leafHash := leaf.TapHash()
			packet.Inputs[0].TaprootScriptSpendSig =
				[]*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: key,
					LeafHash:    leafHash[:],
					Signature:   sig,
				}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only a key a check is shown to use passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsScriptSpendCodeSeparator verifies that a
// script-path record is checked under the code separator its signature check
// runs, and refused when that separator cannot be told from the leaf alone.
func TestAuthorizeSignRecordsScriptSpendCodeSeparator(t *testing.T) {
	t.Parallel()

	keys := testAuthKeys()
	key := schnorr.SerializePubKey(keys[0].PubKey())
	other := schnorr.SerializePubKey(keys[1].PubKey())

	build := func(b *txscript.ScriptBuilder) []byte {
		script, err := b.Script()
		require.NoError(t, err)

		return script
	}

	separated := build(txscript.NewScriptBuilder().
		AddData(key).
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_CHECKSIG))
	branching := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_IF).
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_ENDIF).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG))
	checkedFirst := build(txscript.NewScriptBuilder().
		AddData(other).
		AddOp(txscript.OP_CHECKSIGVERIFY).
		AddOp(txscript.OP_CODESEPARATOR).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG))
	keyFirst := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_IF).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ELSE).
		AddData(other).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ENDIF))
	keySecond := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_CODESEPARATOR).
		AddOp(txscript.OP_IF).
		AddData(other).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ELSE).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG).
		AddOp(txscript.OP_ENDIF))
	afterBranch := build(txscript.NewScriptBuilder().
		AddOp(txscript.OP_IF).
		AddData(other).
		AddOp(txscript.OP_CHECKSIGVERIFY).
		AddOp(txscript.OP_ENDIF).
		AddOp(txscript.OP_CODESEPARATOR).
		AddData(key).
		AddOp(txscript.OP_CHECKSIG))
	unparseable := append(
		build(txscript.NewScriptBuilder().
			AddData(key).
			AddOp(txscript.OP_CHECKSIG)),
		txscript.OP_PUSHDATA1,
	)

	tests := []struct {
		name string

		// script is the leaf the output commits to.
		script []byte

		// codeSepPos is the separator position the signature commits
		// to. math.MaxUint32 means no separator.
		codeSepPos uint32

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name:       "separator the leaf runs",
		script:     separated,
		codeSepPos: 1,
	}, {
		name:       "signature that omits the separator",
		script:     separated,
		codeSepPos: math.MaxUint32,
		wantErr:    ErrInvalidSignatureRecord,
	}, {
		name:       "separator inside a branch",
		script:     branching,
		codeSepPos: 1,
		wantErr:    ErrInvalidSignatureRecord,
	}, {
		name:       "separator after another key's check",
		script:     checkedFirst,
		codeSepPos: 2,
	}, {
		name:       "separator before the branch with the key",
		script:     keyFirst,
		codeSepPos: 0,
	}, {
		name:       "separator before the other branch with the key",
		script:     keySecond,
		codeSepPos: 0,
	}, {
		name:       "separator after a closed branch",
		script:     afterBranch,
		codeSepPos: 4,
	}, {
		name:       "leaf that does not parse",
		script:     unparseable,
		codeSepPos: math.MaxUint32,
		wantErr:    ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: an output committing to the case's leaf, and
			// a signature by key 0 at the case's separator position.
			utxo, leaf, leafScript := testOneLeafOutput(
				t, keys, txscript.BaseLeafVersion, tc.script,
			)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)
			packet.Inputs[0].TaprootLeafScript =
				[]*psbt.TaprootTapLeafScript{leafScript}

			leafHash := leaf.TapHash()
			digest, err := txscript.CalcTapscriptSignaturehash(
				sigHashes, txscript.SigHashDefault,
				packet.UnsignedTx, 0, prevOuts, leaf,
				txscript.WithBaseTapscriptVersion(
					tc.codeSepPos, leafHash[:],
				),
			)
			require.NoError(t, err)

			sig, err := schnorr.Sign(keys[0], digest)
			require.NoError(t, err)

			packet.Inputs[0].TaprootScriptSpendSig =
				[]*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: key,
					LeafHash:    leafHash[:],
					Signature:   sig.Serialize(),
				}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the signature under the separator the
			// leaf runs passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsScriptSpendLeaf verifies that a script-path record
// must name a leaf the output commits to: one the input carries, under a
// control block that proves it into the output key under the same leaf
// version.
func TestAuthorizeSignRecordsScriptSpendLeaf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// leafScripts is how many copies of the leaf script the input
		// carries.
		leafScripts int

		// controlBlockFlip is XORed into the control block's last byte,
		// so a non-zero value breaks the proof.
		controlBlockFlip byte

		// controlBlockTrim is how many bytes are cut from the end of
		// the control block, so a non-zero value leaves it too short to
		// parse.
		controlBlockTrim int

		// leafHashFlip is XORed into the first byte of the leaf hash
		// the record names, so a non-zero value names another leaf.
		leafHashFlip byte

		// leafVersionFlip is XORed into the leaf version the input's
		// leaf script states, so a non-zero value disagrees with its
		// control block. The record names and signs that stated leaf.
		leafVersionFlip byte
	}{{
		name: "leaf the input does not carry",
	}, {
		name:             "control block that does not prove the leaf",
		leafScripts:      1,
		controlBlockFlip: 0x01,
	}, {
		name:             "control block that does not parse",
		leafScripts:      1,
		controlBlockTrim: 1,
	}, {
		name:         "leaf hash other than the proven leaf",
		leafScripts:  1,
		leafHashFlip: 0x01,
	}, {
		name:            "leaf version its control block does not name",
		leafScripts:     1,
		leafVersionFlip: 0x02,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a valid signature for the leaf the input
			// states, with the leaf's proof missing or broken, or the
			// record naming another leaf.
			keys := testAuthKeys()
			utxo, _, leafScript := testTapscriptFixture(t, keys)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)

			leafScript.ControlBlock[len(leafScript.ControlBlock)-1] ^=
				tc.controlBlockFlip
			leafScript.ControlBlock = leafScript.ControlBlock[:len(
				leafScript.ControlBlock)-tc.controlBlockTrim]
			leafScript.LeafVersion ^= txscript.TapscriptLeafVersion(
				tc.leafVersionFlip,
			)
			packet.Inputs[0].TaprootLeafScript = slices.Repeat(
				[]*psbt.TaprootTapLeafScript{leafScript},
				tc.leafScripts,
			)

			stated := txscript.TapLeaf{
				LeafVersion: leafScript.LeafVersion,
				Script:      leafScript.Script,
			}
			sig, err := txscript.RawTxInTapscriptSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, stated, txscript.SigHashDefault,
				keys[0],
			)
			require.NoError(t, err)

			leafHash := stated.TapHash()
			leafHash[0] ^= tc.leafHashFlip
			packet.Inputs[0].TaprootScriptSpendSig =
				[]*psbt.TaprootScriptSpendSig{{
					XOnlyPubKey: schnorr.SerializePubKey(
						keys[0].PubKey(),
					),
					LeafHash:  leafHash[:],
					Signature: sig,
				}}

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: the record is refused.
			require.ErrorIs(t, err, ErrInvalidSignatureRecord)
		})
	}
}

// TestAuthorizeSignRecordsScriptSpendEncoding verifies that a script-path
// record must hold a bare 64-byte signature with its sighash in its own field,
// and may appear only once per key and leaf.
func TestAuthorizeSignRecordsScriptSpendEncoding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// sigHash is used for both the input and the signature.
		sigHash txscript.SigHashType

		// copies is how many times the record appears.
		copies int
	}{{
		// The signer appends a non-default sighash byte, so this
		// record's signature field is 65 bytes.
		name:    "sighash byte left in the signature",
		sigHash: txscript.SigHashAll,
		copies:  1,
	}, {
		name:    "duplicate record",
		sigHash: txscript.SigHashDefault,
		copies:  2,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a record exactly as the signer returns it.
			keys := testAuthKeys()
			utxo, leaf, leafScript := testTapscriptFixture(t, keys)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, tc.sigHash,
			)
			packet.Inputs[0].TaprootLeafScript =
				[]*psbt.TaprootTapLeafScript{leafScript}

			sig, err := txscript.RawTxInTapscriptSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, leaf, tc.sigHash, keys[0],
			)
			require.NoError(t, err)

			leafHash := leaf.TapHash()
			record := &psbt.TaprootScriptSpendSig{
				XOnlyPubKey: schnorr.SerializePubKey(
					keys[0].PubKey(),
				),
				LeafHash:  leafHash[:],
				Signature: sig,
				SigHash:   tc.sigHash,
			}

			packet.Inputs[0].TaprootScriptSpendSig = slices.Repeat(
				[]*psbt.TaprootScriptSpendSig{record}, tc.copies,
			)

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: the record is refused.
			require.ErrorIs(t, err, ErrInvalidSignatureRecord)
		})
	}
}

// TestAuthorizeSignRecordsScriptSpendOnSegwit verifies that a script-path
// record is refused on an output that is not Taproot, which has no output key
// to prove a leaf into.
func TestAuthorizeSignRecordsScriptSpendOnSegwit(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WPKH output carrying a script-path record.
	keys := testAuthKeys()
	utxo := &wire.TxOut{
		Value: 1000, PkScript: testP2WPKHScript(t, keys[0].PubKey()),
	}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashDefault,
	)
	packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{{
		XOnlyPubKey: schnorr.SerializePubKey(keys[0].PubKey()),
		LeafHash:    bytes.Repeat([]byte{0x01}, 32),
		Signature:   bytes.Repeat([]byte{0x01}, 64),
	}}

	// Act: authorize the packet's records.
	err := authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// testKeySpendOutput returns a BIP-86 output for key 0.
func testKeySpendOutput(t *testing.T, keys [2]*btcec.PrivateKey) *wire.TxOut {
	t.Helper()

	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(keys[0].PubKey()),
	)
	require.NoError(t, err)

	return &wire.TxOut{Value: 1000, PkScript: pkScript}
}

// TestAuthorizeSignRecordsKeySpend verifies that a Taproot key-path record is
// kept only when it verifies against the output key at a sighash its input
// allows.
func TestAuthorizeSignRecordsKeySpend(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// signer is the internal key that produces the signature.
		signer int

		// inputSigHash is the sighash the input requests.
		inputSigHash txscript.SigHashType

		// sigHash is the sighash the signature is made with.
		sigHash txscript.SigHashType

		// wantErr is nil for a record that passes.
		wantErr error
	}{{
		name: "valid default sighash",
	}, {
		name:         "valid explicit sighash",
		inputSigHash: txscript.SigHashAll,
		sigHash:      txscript.SigHashAll,
	}, {
		name:    "signed by another key",
		signer:  1,
		wantErr: ErrInvalidSignatureRecord,
	}, {
		name:    "explicit sighash all on an unset input",
		sigHash: txscript.SigHashAll,
	}, {
		name:    "other sighash",
		sigHash: txscript.SigHashNone,
		wantErr: ErrInvalidSignatureRecord,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a BIP-86 output for key 0 and a key-path
			// signature made as the case describes.
			keys := testAuthKeys()
			utxo := testKeySpendOutput(t, keys)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, tc.inputSigHash,
			)

			sig, err := txscript.RawTxInTaprootSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, nil, tc.sigHash, keys[tc.signer],
			)
			require.NoError(t, err)

			packet.Inputs[0].TaprootKeySpendSig = sig

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: only the valid record passes.
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestAuthorizeSignRecordsKeySpendEncoding verifies that a key-path record
// whose bytes are not a signature is refused, including a present but empty
// one and one spelling out the default sighash.
func TestAuthorizeSignRecordsKeySpendEncoding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// suffix is appended to a valid default-sighash signature.
		suffix []byte

		// truncate is how many bytes are cut from its end.
		truncate int
	}{{
		name:   "explicit default sighash byte",
		suffix: []byte{byte(txscript.SigHashDefault)},
	}, {
		name:     "short signature",
		truncate: 1,
	}, {
		name:     "empty but present",
		truncate: schnorr.SignatureSize,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a valid signature, then reshaped.
			keys := testAuthKeys()
			utxo := testKeySpendOutput(t, keys)
			packet, sigHashes, prevOuts := testAuthPacket(
				t, utxo, txscript.SigHashDefault,
			)

			sig, err := txscript.RawTxInTaprootSignature(
				packet.UnsignedTx, sigHashes, 0, utxo.Value,
				utxo.PkScript, nil, txscript.SigHashDefault,
				keys[0],
			)
			require.NoError(t, err)

			sig = append(sig[:len(sig)-tc.truncate], tc.suffix...)
			packet.Inputs[0].TaprootKeySpendSig = sig

			// Act: authorize the packet's records.
			err = authorizeSignRecords(packet, sigHashes, prevOuts)

			// Assert: the record is refused.
			require.ErrorIs(t, err, ErrInvalidSignatureRecord)
		})
	}
}

// TestAuthorizeSignRecordsKeySpendOnSegwit verifies that a key-path record is
// refused on an output that is not Taproot.
func TestAuthorizeSignRecordsKeySpendOnSegwit(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WPKH output carrying a key-path record.
	keys := testAuthKeys()
	utxo := &wire.TxOut{
		Value: 1000, PkScript: testP2WPKHScript(t, keys[0].PubKey()),
	}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashDefault,
	)
	packet.Inputs[0].TaprootKeySpendSig = bytes.Repeat([]byte{0x01}, 64)

	// Act: authorize the packet's records.
	err := authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// TestAuthorizeSignRecordsKeySpendBadOutputKey verifies that a key-path record
// is refused when the Taproot output's program is not a valid key.
func TestAuthorizeSignRecordsKeySpendBadOutputKey(t *testing.T) {
	t.Parallel()

	// Arrange: a Taproot output whose program is not on the curve, with a
	// well-formed key-path signature.
	pkScript := append(
		[]byte{txscript.OP_1, txscript.OP_DATA_32},
		bytes.Repeat([]byte{0xff}, 32)...,
	)
	utxo := &wire.TxOut{Value: 1000, PkScript: pkScript}
	packet, sigHashes, prevOuts := testAuthPacket(
		t, utxo, txscript.SigHashDefault,
	)

	sig, err := txscript.RawTxInTaprootSignature(
		packet.UnsignedTx, sigHashes, 0, utxo.Value, utxo.PkScript,
		nil, txscript.SigHashDefault, testAuthKeys()[0],
	)
	require.NoError(t, err)

	packet.Inputs[0].TaprootKeySpendSig = sig

	// Act: authorize the packet's records.
	err = authorizeSignRecords(packet, sigHashes, prevOuts)

	// Assert: the record is refused.
	require.ErrorIs(t, err, ErrInvalidSignatureRecord)
}

// testBip32Path returns the derivation path of a purpose's account 0, branch
// 0, index 0, whose key expectVaultSigner serves.
func testBip32Path(purpose uint32) []uint32 {
	return []uint32{
		hdkeychain.HardenedKeyStart + purpose,
		hdkeychain.HardenedKeyStart + 1,
		hdkeychain.HardenedKeyStart + 0,
		0, 0,
	}
}

// testBip86Output returns a BIP-86 output paying an internal key.
func testBip86Output(t *testing.T, key *btcec.PublicKey) *wire.TxOut {
	t.Helper()

	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(key),
	)
	require.NoError(t, err)

	return &wire.TxOut{Value: 1000, PkScript: pkScript}
}

// testTaprootSignPacket returns a packet spending utxo with the wallet's
// BIP-86 derivation record for the given leaf, or for the key path when
// leafScript is nil.
func testTaprootSignPacket(t *testing.T, utxo *wire.TxOut,
	leafScript *psbt.TaprootTapLeafScript) *psbt.Packet {

	t.Helper()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	derivation := &psbt.TaprootBip32Derivation{
		XOnlyPubKey: schnorr.SerializePubKey(walletPub),
		Bip32Path:   testBip32Path(86),
	}

	packet, _, _ := testAuthPacket(t, utxo, txscript.SigHashDefault)
	if leafScript != nil {
		leaf := txscript.TapLeaf{
			LeafVersion: leafScript.LeafVersion,
			Script:      leafScript.Script,
		}
		leafHash := leaf.TapHash()

		derivation.LeafHashes = [][]byte{leafHash[:]}
		packet.Inputs[0].TaprootLeafScript =
			[]*psbt.TaprootTapLeafScript{leafScript}
	}

	packet.Inputs[0].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{derivation}

	return packet
}

// testScript assembles a script from pushes and opcodes, where a []byte is a
// push and an int, as an untyped opcode constant becomes, is an opcode.
func testScript(t *testing.T, parts ...any) []byte {
	t.Helper()

	builder := txscript.NewScriptBuilder()
	for _, part := range parts {
		switch p := part.(type) {
		case []byte:
			builder.AddData(p)
		case int:
			builder.AddOp(byte(p))
		default:
			t.Fatalf("unknown script part %T", part)
		}
	}

	script, err := builder.Script()
	require.NoError(t, err)

	return script
}

// testP2SHScript returns the P2SH output script paying a redeem script.
func testP2SHScript(t *testing.T, redeem []byte) []byte {
	t.Helper()

	return testScript(
		t, txscript.OP_HASH160, address.Hash160(redeem),
		txscript.OP_EQUAL,
	)
}

// testP2WSHScript returns the P2WSH output script paying a witness script.
func testP2WSHScript(t *testing.T, witnessScript []byte) []byte {
	t.Helper()

	hash := sha256.Sum256(witnessScript)

	return testScript(t, txscript.OP_0, hash[:])
}

// requireInputSpends runs the script engine on one input of the packet's
// transaction, unlocked by the given signature script and witness.
func requireInputSpends(t *testing.T, packet *psbt.Packet, idx int,
	sigScript []byte, witness wire.TxWitness) {

	t.Helper()

	tx := packet.UnsignedTx.Copy()
	tx.TxIn[idx].SignatureScript = sigScript
	tx.TxIn[idx].Witness = witness

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	utxo := packet.Inputs[idx].WitnessUtxo
	vm, err := txscript.NewEngine(
		utxo.PkScript, tx, idx, txscript.StandardVerifyFlags, nil,
		txscript.NewTxSigHashes(tx, prevOuts), utxo.Value, prevOuts,
	)
	require.NoError(t, err)
	require.NoError(t, vm.Execute())
}

// testEcdsaSignPacket returns a packet spending pkScript, with the given
// redeem and witness scripts, and the wallet's derivation record for the
// purpose's account 0, branch 0, index 0.
func testEcdsaSignPacket(t *testing.T, pkScript, redeemScript,
	witnessScript []byte, purpose uint32) *psbt.Packet {

	t.Helper()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)

	packet, _, _ := testAuthPacket(
		t, &wire.TxOut{Value: 1000, PkScript: pkScript},
		txscript.SigHashAll,
	)
	packet.Inputs[0].RedeemScript = redeemScript
	packet.Inputs[0].WitnessScript = witnessScript
	packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{{
		PubKey:    walletPub.SerializeCompressed(),
		Bip32Path: testBip32Path(purpose),
	}}

	return packet
}

// testTweakedKey returns the key a tweak makes of a base key.
func testTweakedKey(t *testing.T, tweak KeyTweak,
	base *btcec.PublicKey) *btcec.PublicKey {

	t.Helper()

	key, err := tweakedPubKey(&tweak, base)
	require.NoError(t, err)

	return key
}

// testEcdsaForm is the script an ECDSA signing test pays the signing key to.
type testEcdsaForm uint8

const (
	// testKeyHashForm pays the key's hash as a witness program.
	testKeyHashForm testEcdsaForm = iota

	// testWitnessScriptForm pays the witness script `<key> OP_CHECKSIG`.
	testWitnessScriptForm

	// testLegacyKeyHashForm pays the key's hash as P2PKH.
	testLegacyKeyHashForm
)

// TestSignPsbtEcdsaEffectiveKey tests that SignPsbt signs an ECDSA input with
// the derived key plus any tweak, files the record under that key, and keeps
// the base derivation, for each script form and scope the wallet signs. The
// signature must spend the input, and a second pass must add nothing.
func TestSignPsbtEcdsaEffectiveKey(t *testing.T) {
	t.Parallel()

	_, basePub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)

	forms := []struct {
		name    string
		purpose uint32
		form    testEcdsaForm

		// nested wraps the witness program in P2SH.
		nested bool
	}{
		{name: "p2wpkh", purpose: 84, form: testKeyHashForm},
		{
			name: "custom scope p2wpkh", purpose: 1017,
			form: testKeyHashForm,
		},
		{
			name: "np2wpkh", purpose: 49, form: testKeyHashForm,
			nested: true,
		},
		{name: "p2wsh", purpose: 84, form: testWitnessScriptForm},
		{
			name: "p2sh-p2wsh", purpose: 84,
			form: testWitnessScriptForm, nested: true,
		},
		{name: "p2pkh", purpose: 44, form: testLegacyKeyHashForm},
	}

	for _, form := range forms {
		for _, tc := range testLndTweaks(t, basePub) {
			t.Run(form.name+" "+tc.name, func(t *testing.T) {
				t.Parallel()

				// Arrange: an output in the form paying the
				// derived key plus the tweak.
				key := testTweakedKey(t, tc.tweak, basePub).
					SerializeCompressed()

				var pkScript, witnessScript []byte
				switch form.form {
				case testKeyHashForm:
					pkScript = testScript(
						t, txscript.OP_0,
						address.Hash160(key),
					)

				case testWitnessScriptForm:
					witnessScript = testScript(
						t, key, txscript.OP_CHECKSIG,
					)
					pkScript = testP2WSHScript(t, witnessScript)

				case testLegacyKeyHashForm:
					pkScript = testScript(
						t, txscript.OP_DUP,
						txscript.OP_HASH160,
						address.Hash160(key),
						txscript.OP_EQUALVERIFY,
						txscript.OP_CHECKSIG,
					)
				}

				var redeemScript, sigScript []byte
				if form.nested {
					redeemScript = pkScript
					pkScript = testP2SHScript(t, redeemScript)
					sigScript = testScript(t, redeemScript)
				}

				packet := testEcdsaSignPacket(
					t, pkScript, redeemScript, witnessScript,
					form.purpose,
				)
				derivations := clonePacket(packet).Inputs[0].
					Bip32Derivation

				w, mocks := createUnlockedWalletWithMocks(t)
				_, _ = expectVaultSigner(
					t, mocks, waddrmgr.KeyScope{
						Purpose: form.purpose, Coin: 1,
					},
					waddrmgr.DerivationPath{},
				)
				params := &SignPsbtParams{
					Packet:      packet,
					InputTweaks: map[int]KeyTweak{0: tc.tweak},
				}

				// Act: sign the packet twice.
				first, err := w.SignPsbt(t.Context(), params)
				require.NoError(t, err)

				signed := clonePacket(packet)

				second, err := w.SignPsbt(t.Context(), params)
				require.NoError(t, err)

				// Assert: the first pass filed a record under
				// the tweaked key that spends the input, the
				// derivation is unchanged, and the second
				// pass changed nothing.
				require.Equal(t, []uint32{0}, first.SignedInputs)

				records := packet.Inputs[0].PartialSigs
				require.Len(t, records, 1)
				require.Equal(t, key, records[0].PubKey)

				sig := records[0].Signature

				var witness wire.TxWitness
				switch form.form {
				case testKeyHashForm:
					witness = wire.TxWitness{sig, key}

				case testWitnessScriptForm:
					witness = wire.TxWitness{sig, witnessScript}

				case testLegacyKeyHashForm:
					sigScript = testScript(t, sig, key)
				}

				requireInputSpends(t, packet, 0, sigScript, witness)

				require.Equal(
					t, derivations,
					packet.Inputs[0].Bip32Derivation,
				)
				require.Empty(t, second.SignedInputs)
				require.Equal(t, signed, packet)
			})
		}
	}
}

// TestSignPsbtEcdsaSighash tests the sighash SignPsbt signs an ECDSA input
// with. An input that sets none is signed with SIGHASH_ALL, the BIP 174
// default, since the zero byte is non-standard for ECDSA; a set type is kept.
// The input's own field is left as the caller set it, and the script engine
// judges each signature under standard policy.
func TestSignPsbtEcdsaSighash(t *testing.T) {
	t.Parallel()

	_, basePub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	key := basePub.SerializeCompressed()

	// The segwit and legacy signers add the sighash byte in different
	// places, so one form of each is signed.
	forms := []struct {
		name     string
		purpose  uint32
		pkScript []byte
		legacy   bool
	}{{
		name: "p2wpkh", purpose: 84,
		pkScript: testScript(t, txscript.OP_0, address.Hash160(key)),
	}, {
		name: "p2pkh", purpose: 44,
		pkScript: testScript(
			t, txscript.OP_DUP, txscript.OP_HASH160,
			address.Hash160(key), txscript.OP_EQUALVERIFY,
			txscript.OP_CHECKSIG,
		),
		legacy: true,
	}}

	sighashes := []struct {
		name  string
		input txscript.SigHashType
		want  txscript.SigHashType
	}{{
		name:  "unset",
		input: txscript.SigHashDefault,
		want:  txscript.SigHashAll,
	}, {
		name:  "none",
		input: txscript.SigHashNone,
		want:  txscript.SigHashNone,
	}, {
		name:  "all anyonecanpay",
		input: txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		want:  txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
	}}

	for _, form := range forms {
		for _, sh := range sighashes {
			t.Run(form.name+" "+sh.name, func(t *testing.T) {
				t.Parallel()

				// Arrange: an owned input asking for the case's
				// sighash.
				packet := testEcdsaSignPacket(
					t, form.pkScript, nil, nil,
					form.purpose,
				)
				packet.Inputs[0].SighashType = sh.input

				w, mocks := createUnlockedWalletWithMocks(t)
				_, _ = expectVaultSigner(
					t, mocks, waddrmgr.KeyScope{
						Purpose: form.purpose, Coin: 1,
					},
					waddrmgr.DerivationPath{},
				)

				// Act: sign the packet.
				params := &SignPsbtParams{Packet: packet}
				result, err := w.SignPsbt(t.Context(), params)
				require.NoError(t, err)

				// Assert: the record ends in the wanted
				// sighash, the input's field is unchanged, and
				// the signature spends under standard policy.
				require.Equal(
					t, []uint32{0}, result.SignedInputs,
				)
				require.Equal(
					t, sh.input,
					packet.Inputs[0].SighashType,
				)

				records := packet.Inputs[0].PartialSigs
				require.Len(t, records, 1)

				sig := records[0].Signature
				require.Equal(
					t, byte(sh.want), sig[len(sig)-1],
				)

				var (
					sigScript []byte
					witness   wire.TxWitness
				)

				if form.legacy {
					sigScript = testScript(t, sig, key)
				} else {
					witness = wire.TxWitness{sig, key}
				}

				requireInputSpends(
					t, packet, 0, sigScript, witness,
				)
			})
		}
	}
}

// TestSignPsbtSignsBranchedWitnessScript tests that SignPsbt signs for a key a
// P2WSH script selects by branch, in the shape of lnd's to_local script. The
// script engine judges the completed witness.
func TestSignPsbtSignsBranchedWitnessScript(t *testing.T) {
	t.Parallel()

	_, basePub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	other := testAuthKeys()[0].PubKey().SerializeCompressed()

	lndTweaks := testLndTweaks(t, basePub)
	single, revocation := lndTweaks[1].tweak, lndTweaks[2].tweak

	tests := []struct {
		name     string
		tweak    KeyTweak
		ifBranch bool
		sequence uint32
		selector []byte
	}{{
		name: "revocation branch", tweak: revocation, ifBranch: true,
		selector: []byte{1},
	}, {
		name: "delay branch", tweak: single, sequence: 144,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a to_local output whose row branch checks
			// the derived key plus the tweak.
			key := testTweakedKey(t, tc.tweak, basePub).
				SerializeCompressed()

			revocationKey, delayedKey := other, key
			if tc.ifBranch {
				revocationKey, delayedKey = key, other
			}

			script := testScript(
				t, txscript.OP_IF, revocationKey,
				txscript.OP_ELSE, []byte{0x90, 0x00},
				txscript.OP_CHECKSEQUENCEVERIFY,
				txscript.OP_DROP, delayedKey,
				txscript.OP_ENDIF, txscript.OP_CHECKSIG,
			)
			packet := testEcdsaSignPacket(
				t, testP2WSHScript(t, script), nil, script, 1017,
			)
			packet.UnsignedTx.Version = 2
			packet.UnsignedTx.TxIn[0].Sequence = tc.sequence

			w, mocks := createUnlockedWalletWithMocks(t)
			_, _ = expectVaultSigner(
				t, mocks,
				waddrmgr.KeyScope{Purpose: 1017, Coin: 1},
				waddrmgr.DerivationPath{},
			)

			// Act: sign the packet.
			_, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet:      packet,
				InputTweaks: map[int]KeyTweak{0: tc.tweak},
			})

			// Assert: the record is under the tweaked key and its
			// signature spends the branch.
			require.NoError(t, err)

			records := packet.Inputs[0].PartialSigs
			require.Len(t, records, 1)
			require.Equal(t, key, records[0].PubKey)
			requireInputSpends(t, packet, 0, nil, wire.TxWitness{
				records[0].Signature, tc.selector, script,
			})
		})
	}
}

// TestSignPsbtSignsBranchedTapscript tests that SignPsbt signs for a key a
// committed leaf selects by branch. The script engine judges the completed
// witness.
func TestSignPsbtSignsBranchedTapscript(t *testing.T) {
	t.Parallel()

	// Arrange: a leaf that checks the wallet's key on its first branch.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	keys := testAuthKeys()
	script := testScript(
		t, txscript.OP_IF, schnorr.SerializePubKey(walletPub),
		txscript.OP_ELSE, schnorr.SerializePubKey(keys[0].PubKey()),
		txscript.OP_ENDIF, txscript.OP_CHECKSIG,
	)
	utxo, _, leafScript := testOneLeafOutput(
		t, keys, txscript.BaseLeafVersion, script,
	)
	packet := testTaprootSignPacket(t, utxo, leafScript)

	w, mocks := createUnlockedWalletWithMocks(t)
	_, _ = expectVaultSigner(
		t, mocks, waddrmgr.KeyScope{Purpose: 86, Coin: 1},
		waddrmgr.DerivationPath{},
	)

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the signature spends the branch.
	require.NoError(t, err)

	records := packet.Inputs[0].TaprootScriptSpendSig
	require.Len(t, records, 1)
	requireInputSpends(t, packet, 0, nil, wire.TxWitness{
		records[0].Signature, []byte{1}, script, leafScript.ControlBlock,
	})
}

// TestSignPsbtUncompressedLegacyKey tests that a legacy input whose derivation
// record names the derived key uncompressed is signed under those record
// bytes, which its output commits to, with no tweak or an identity tweak.
func TestSignPsbtUncompressedLegacyKey(t *testing.T) {
	t.Parallel()

	zeroAdd, err := NewAddTweak([32]byte{})
	require.NoError(t, err)

	tests := []testTweakCase{
		{name: "no tweak"},
		{name: "zero add tweak", tweak: zeroAdd},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: a P2PKH output paying the uncompressed
			// derived key.
			_, pubKey := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
			key := pubKey.SerializeUncompressed()

			pkScript := testScript(
				t, txscript.OP_DUP, txscript.OP_HASH160,
				address.Hash160(key), txscript.OP_EQUALVERIFY,
				txscript.OP_CHECKSIG,
			)
			packet := testEcdsaSignPacket(t, pkScript, nil, nil, 44)
			packet.Inputs[0].Bip32Derivation[0].PubKey = key

			w, mocks := createUnlockedWalletWithMocks(t)
			_, _ = expectVaultSigner(
				t, mocks,
				waddrmgr.KeyScope{Purpose: 44, Coin: 1},
				waddrmgr.DerivationPath{},
			)

			// Act: sign the packet.
			_, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet:      packet,
				InputTweaks: map[int]KeyTweak{0: tc.tweak},
			})

			// Assert: the record names the uncompressed key and
			// its signature spends the input.
			require.NoError(t, err)

			records := packet.Inputs[0].PartialSigs
			require.Len(t, records, 1)
			require.Equal(t, key, records[0].PubKey)
			requireInputSpends(
				t, packet, 0,
				testScript(t, records[0].Signature, key), nil,
			)
		})
	}
}

// testParityIndices returns the first derivation indices, on branch 0 of the
// test account, whose keys have an even and an odd Y coordinate.
func testParityIndices(t *testing.T) (uint32, uint32) {
	t.Helper()

	var (
		even, odd           uint32
		foundEven, foundOdd bool
	)
	for i := uint32(0); !foundEven || !foundOdd; i++ {
		_, pubKey := deriveLeafKeys(t, testAccountXPrv(t), 0, i)

		switch {
		case pubKey.Y().Bit(0) == 0 && !foundEven:
			even, foundEven = i, true

		case pubKey.Y().Bit(0) == 1 && !foundOdd:
			odd, foundOdd = i, true
		}
	}

	return even, odd
}

// TestSignPsbtTaprootEffectiveKey tests that SignPsbt signs a Taproot input
// whose internal key, or leaf key, is the derived key plus any tweak, for a
// derived key of either parity and under any sighash. The signature must
// spend the input, with its sighash encoded once, and the base derivation must
// be kept. A second pass must add nothing and sign nothing.
func TestSignPsbtTaprootEffectiveKey(t *testing.T) {
	t.Parallel()

	even, odd := testParityIndices(t)

	tests := []struct {
		name    string
		oddBase bool

		// scriptPath spends a leaf `<key> OP_CHECKSIG` rather than the
		// key path.
		scriptPath bool

		// merkleRoot commits a key-path output to a script tree.
		merkleRoot []byte

		sigHash txscript.SigHashType
	}{
		{name: "key path even base key"},
		{name: "key path odd base key", oddBase: true},
		{
			name:       "key path odd base key with merkle root",
			oddBase:    true,
			merkleRoot: bytes.Repeat([]byte{0x05}, 32),
		},
		{
			name: "key path sighash all", oddBase: true,
			sigHash: txscript.SigHashAll,
		},
		{name: "script path even base key", scriptPath: true},
		{
			name: "script path odd base key", oddBase: true,
			scriptPath: true,
		},
		{
			name: "script path sighash all", oddBase: true,
			scriptPath: true, sigHash: txscript.SigHashAll,
		},
	}

	for _, tc := range tests {
		index := even
		if tc.oddBase {
			index = odd
		}

		basePriv, basePub := deriveLeafKeys(
			t, testAccountXPrv(t), 0, index,
		)

		// A tweak adding d cancels the negated base key, the one the
		// derived key does not have.
		cancelNegated, err := NewAddTweak(testScalarBytes(&basePriv.Key))
		require.NoError(t, err)

		tweaks := append(testLndTweaks(t, basePub), testTweakCase{
			name: "tweak cancelling the negated key", tweak: cancelNegated,
		})

		for _, tw := range tweaks {
			t.Run(tc.name+" "+tw.name, func(t *testing.T) {
				t.Parallel()

				// Arrange: an output spending the derived key
				// plus the tweak on the row's path.
				key := testTweakedKey(t, tw.tweak, basePub)
				xOnlyKey := schnorr.SerializePubKey(key)

				var (
					utxo       *wire.TxOut
					leafScript *psbt.TaprootTapLeafScript
					script     []byte
				)
				if tc.scriptPath {
					script = testScript(
						t, xOnlyKey, txscript.OP_CHECKSIG,
					)
					utxo, _, leafScript = testOneLeafOutput(
						t, testAuthKeys(),
						txscript.BaseLeafVersion, script,
					)
				} else {
					pkScript, err := txscript.PayToTaprootScript(
						txscript.ComputeTaprootOutputKey(
							key, tc.merkleRoot,
						),
					)
					require.NoError(t, err)

					utxo = &wire.TxOut{
						Value: 1000, PkScript: pkScript,
					}
				}

				packet := testTaprootSignPacket(t, utxo, leafScript)
				packet.Inputs[0].TaprootMerkleRoot = tc.merkleRoot
				packet.Inputs[0].SighashType = tc.sigHash

				derivation := packet.Inputs[0].
					TaprootBip32Derivation[0]
				derivation.XOnlyPubKey = schnorr.SerializePubKey(
					basePub,
				)
				derivation.Bip32Path[4] = index
				derivations := clonePacket(packet).Inputs[0].
					TaprootBip32Derivation

				// The vault serves the key, and each pass reads
				// a tweaked key's base through it.
				w, mocks := createUnlockedWalletWithMocks(t)
				scope := waddrmgr.KeyScope{Purpose: 86, Coin: 1}
				path := waddrmgr.DerivationPath{Index: index}

				_, _ = expectVaultSigner(
					t, mocks, scope, path,
				)

				params := &SignPsbtParams{
					Packet:      packet,
					InputTweaks: map[int]KeyTweak{0: tw.tweak},
				}

				// Act: sign the packet twice.
				first, err := w.SignPsbt(t.Context(), params)
				require.NoError(t, err)

				signed := clonePacket(packet)

				second, err := w.SignPsbt(t.Context(), params)
				require.NoError(t, err)

				// Assert: the first pass signed under the
				// tweaked key with the sighash encoded once, the
				// signature spends the input, the derivation is
				// unchanged, and the second pass changed
				// nothing.
				require.Equal(t, []uint32{0}, first.SignedInputs)

				pIn := packet.Inputs[0]

				sigLen := schnorr.SignatureSize
				if tc.sigHash != txscript.SigHashDefault {
					sigLen++
				}

				witness := wire.TxWitness{pIn.TaprootKeySpendSig}
				if tc.scriptPath {
					records := pIn.TaprootScriptSpendSig
					require.Len(t, records, 1)
					require.Equal(
						t, xOnlyKey, records[0].XOnlyPubKey,
					)
					require.Equal(t, tc.sigHash, records[0].SigHash)
					require.Len(
						t, records[0].Signature,
						schnorr.SignatureSize,
					)

					sig := records[0].Signature
					if tc.sigHash != txscript.SigHashDefault {
						sig = append(
							slices.Clone(sig),
							byte(tc.sigHash),
						)
					}

					witness = wire.TxWitness{
						sig, script, leafScript.ControlBlock,
					}
				} else {
					require.Len(t, pIn.TaprootKeySpendSig, sigLen)
				}

				requireInputSpends(t, packet, 0, nil, witness)

				require.Equal(
					t, derivations, pIn.TaprootBip32Derivation,
				)
				require.Empty(t, second.SignedInputs)
				require.Equal(t, signed, packet)
			})
		}
	}
}

// TestSignPsbtTaprootFilesRecordUnderDerivedParity tests that when a 2-of-2
// leaf checks the tweaked key for both parities of the base key, the wallet
// signs under the one the derived key becomes, even when a valid signature by
// the other is already present, which it keeps.
func TestSignPsbtTaprootFilesRecordUnderDerivedParity(t *testing.T) {
	t.Parallel()

	// Arrange: an odd base key under a single tweak of 7, and a leaf
	// checking the tweaked key for the other parity, -d + 7, then for the
	// derived parity.
	_, odd := testParityIndices(t)
	basePriv, basePub := deriveLeafKeys(t, testAccountXPrv(t), 0, odd)

	seven := new(btcec.ModNScalar).SetInt(7)
	tweak, err := NewAddTweak(testScalarBytes(seven))
	require.NoError(t, err)

	otherPriv := &btcec.PrivateKey{Key: basePriv.Key}
	otherPriv.Key.Negate().Add(seven)

	otherKey := schnorr.SerializePubKey(otherPriv.PubKey())
	derivedKey := schnorr.SerializePubKey(
		testTweakedKey(t, tweak, basePub),
	)
	script := testScript(
		t, otherKey, txscript.OP_CHECKSIGVERIFY, derivedKey,
		txscript.OP_CHECKSIG,
	)
	utxo, leaf, leafScript := testOneLeafOutput(
		t, testAuthKeys(), txscript.BaseLeafVersion, script,
	)

	// The other key's signature, as every case's packet signs the same
	// transaction.
	otherPacket := testTaprootSignPacket(t, utxo, leafScript)
	prevOuts, err := PsbtPrevOutputFetcher(otherPacket)
	require.NoError(t, err)

	otherSig, err := txscript.RawTxInTapscriptSignature(
		otherPacket.UnsignedTx,
		txscript.NewTxSigHashes(otherPacket.UnsignedTx, prevOuts), 0,
		utxo.Value, utxo.PkScript, leaf, txscript.SigHashDefault,
		otherPriv,
	)
	require.NoError(t, err)

	leafHash := leaf.TapHash()
	otherRecord := &psbt.TaprootScriptSpendSig{
		XOnlyPubKey: otherKey,
		LeafHash:    leafHash[:],
		Signature:   otherSig,
	}

	tests := []struct {
		name string

		// existing are the records the packet starts with.
		existing []*psbt.TaprootScriptSpendSig
	}{{
		name: "no existing record",
	}, {
		name:     "other parity already signed",
		existing: []*psbt.TaprootScriptSpendSig{otherRecord},
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			packet := testTaprootSignPacket(t, utxo, leafScript)
			packet.Inputs[0].TaprootScriptSpendSig = tc.existing

			derivation := packet.Inputs[0].TaprootBip32Derivation[0]
			derivation.XOnlyPubKey = schnorr.SerializePubKey(basePub)
			derivation.Bip32Path[4] = odd

			w, mocks := createUnlockedWalletWithMocks(t)
			scope := waddrmgr.KeyScope{Purpose: 86, Coin: 1}
			path := waddrmgr.DerivationPath{Index: odd}
			_, _ = expectVaultSigner(t, mocks, scope, path)

			// Act: sign the packet.
			result, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet:      packet,
				InputTweaks: map[int]KeyTweak{0: tweak},
			})

			// Assert: the existing records are kept, the wallet
			// added one under the derived parity's key, and with
			// the other key's signature it spends the input.
			require.NoError(t, err)
			require.Equal(t, []uint32{0}, result.SignedInputs)

			records := packet.Inputs[0].TaprootScriptSpendSig
			require.Len(t, records, len(tc.existing)+1)

			for i, record := range tc.existing {
				require.Equal(t, record, records[i])
			}

			walletRecord := records[len(tc.existing)]
			require.Equal(t, derivedKey, walletRecord.XOnlyPubKey)
			requireInputSpends(t, packet, 0, nil, wire.TxWitness{
				walletRecord.Signature, otherSig, script,
				leafScript.ControlBlock,
			})
		})
	}
}

// TestSignPsbtSkipsWalletCodeSeparatorRecord tests that a valid existing
// signature by the wallet's key stops it signing again even where the wallet
// could not sign itself: a witness script that checks the key after a code
// separator.
func TestSignPsbtSkipsWalletCodeSeparatorRecord(t *testing.T) {
	t.Parallel()

	// Arrange: the witness script `OP_CODESEPARATOR <wallet key>
	// OP_CHECKSIG`, with the wallet's signature over the script after the
	// separator.
	walletKey, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	key := walletPub.SerializeCompressed()
	script := testScript(
		t, txscript.OP_CODESEPARATOR, key, txscript.OP_CHECKSIG,
	)
	packet := testEcdsaSignPacket(
		t, testP2WSHScript(t, script), nil, script, 84,
	)

	prevOuts, err := PsbtPrevOutputFetcher(packet)
	require.NoError(t, err)

	sig, err := txscript.RawTxInWitnessSignature(
		packet.UnsignedTx,
		txscript.NewTxSigHashes(packet.UnsignedTx, prevOuts), 0, 1000,
		script[1:], txscript.SigHashAll, walletKey,
	)
	require.NoError(t, err)

	packet.Inputs[0].PartialSigs = []*psbt.PartialSig{{
		PubKey: key, Signature: sig,
	}}
	requireInputSpends(t, packet, 0, nil, wire.TxWitness{sig, script})

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	result, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the input is skipped, no key was looked up, and the packet
	// is unchanged.
	require.NoError(t, err)
	require.Empty(t, result.SignedInputs)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// TestSignPsbtRejectsEcdsaSignerBeforeSigning tests that a local ECDSA input
// whose output does not commit to the key or script SignPsbt would sign with
// fails before any SignDigest call and leaves the caller's packet unchanged.
func TestSignPsbtRejectsEcdsaSignerBeforeSigning(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	walletKey := walletPub.SerializeCompressed()

	singleTweak, err := NewAddTweak([32]byte{31: 7})
	require.NoError(t, err)

	checkSig := testScript(t, walletKey, txscript.OP_CHECKSIG)

	tests := []struct {
		name          string
		pkScript      []byte
		witnessScript []byte
		tweaks        map[int]KeyTweak
		wantErr       error
	}{{
		name:     "output pays another key",
		pkScript: testP2WPKHScript(t, testAuthKeys()[0].PubKey()),
		wantErr:  ErrSigningKeyMismatch,
	}, {
		name:     "tweak the output does not pay",
		pkScript: testP2WPKHScript(t, walletPub),
		tweaks:   map[int]KeyTweak{0: singleTweak},
		wantErr:  ErrSigningKeyMismatch,
	}, {
		name:     "taproot output",
		pkScript: testBip86Output(t, walletPub).PkScript,
		wantErr:  ErrSigningKeyMismatch,
	}, {
		name:     "legacy script that does not parse",
		pkScript: []byte{txscript.OP_PUSHDATA1},
		wantErr:  ErrSigningKeyMismatch,
	}, {
		name: "witness script the output does not commit to",
		pkScript: testP2WSHScript(
			t, testScript(t, txscript.OP_TRUE),
		),
		witnessScript: checkSig,
		wantErr:       ErrSigningKeyMismatch,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build the local-key packet and expect one
			// vault PubKey lookup confirming local ownership.
			packet := testEcdsaSignPacket(
				t, tc.pkScript, nil, tc.witnessScript, 84,
			)
			before := clonePacket(packet)
			w, mocks := createUnlockedWalletWithMocks(t)
			mocks.vault.On(
				"PubKey", mock.Anything, mock.Anything,
			).Return(walletPub, nil).Once()

			// Act: Submit the mismatched local ECDSA input.
			_, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet: packet, InputTweaks: tc.tweaks,
			})

			// Assert: Output mismatch fails before SignDigest and
			// leaves the caller's packet unchanged.
			require.ErrorIs(t, err, tc.wantErr)
			mocks.vault.AssertNotCalled(
				t, "SignDigest", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestSignPsbtRejectsTaprootSignerBeforeSigning tests that a Taproot input
// whose output does not commit to the key or leaf SignPsbt would sign with
// fails the call before the vault is asked to sign, and leaves the caller's
// packet unchanged.
func TestSignPsbtRejectsTaprootSignerBeforeSigning(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	walletX := schnorr.SerializePubKey(walletPub)
	keys := testAuthKeys()
	foreign := keys[0].PubKey()
	foreignX := schnorr.SerializePubKey(foreign)

	seven := new(btcec.ModNScalar).SetInt(7)
	singleTweak, err := NewAddTweak(testScalarBytes(seven))
	require.NoError(t, err)

	walletOutput := testBip86Output(t, walletPub)

	_, _, walletLeaf := testOneLeafOutput(
		t, keys, txscript.BaseLeafVersion,
		testScript(t, walletX, txscript.OP_CHECKSIG),
	)
	versionOutput, _, versionLeaf := testOneLeafOutput(
		t, keys, 0xc2, testScript(t, walletX, txscript.OP_CHECKSIG),
	)

	tests := []struct {
		name        string
		utxo        *wire.TxOut
		leafScript  *psbt.TaprootTapLeafScript
		internalKey []byte
		tweaks      map[int]KeyTweak
		wantErr     error
	}{{
		name:        "internal key is another key",
		utxo:        walletOutput,
		internalKey: foreignX,
		wantErr:     ErrSigningKeyMismatch,
	}, {
		name:    "output pays another key",
		utxo:    testBip86Output(t, foreign),
		wantErr: ErrSigningKeyMismatch,
	}, {
		name:    "tweak the output does not pay",
		utxo:    walletOutput,
		tweaks:  map[int]KeyTweak{0: singleTweak},
		wantErr: ErrSigningKeyMismatch,
	}, {
		name: "non-taproot output",
		utxo: &wire.TxOut{
			Value: 1000, PkScript: testP2WPKHScript(t, walletPub),
		},
		wantErr: ErrSigningKeyMismatch,
	}, {
		name:       "leaf the output does not commit to",
		utxo:       walletOutput,
		leafScript: walletLeaf,
		wantErr:    ErrSigningKeyMismatch,
	}, {
		name:       "leaf version other than tapscript",
		utxo:       versionOutput,
		leafScript: versionLeaf,
		wantErr:    ErrSigningKeyMismatch,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build the local Taproot packet and expect
			// one vault PubKey lookup confirming local ownership.
			packet := testTaprootSignPacket(t, tc.utxo, tc.leafScript)
			packet.Inputs[0].TaprootInternalKey = tc.internalKey
			before := clonePacket(packet)

			w, mocks := createUnlockedWalletWithMocks(t)
			mocks.vault.On(
				"PubKey", mock.Anything, mock.Anything,
			).Return(walletPub, nil).Once()

			// Act: sign the packet.
			_, err := w.SignPsbt(t.Context(), &SignPsbtParams{
				Packet: packet, InputTweaks: tc.tweaks,
			})

			// Assert: the input is refused before any signature,
			// and the caller's packet is unchanged.
			require.ErrorIs(t, err, tc.wantErr)
			mocks.vault.AssertNotCalled(
				t, "SignDigest", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestSignPsbtSkipsEcdsaDerivedKeyMismatchSuccess tests that an ECDSA record
// naming a foreign key at an overlapping wallet path is skipped cleanly
// without signing and leaves the caller's packet unchanged.
func TestSignPsbtSkipsEcdsaDerivedKeyMismatchSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Build an input naming a foreign key at a path where the
	// wallet derives a different key.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	foreign := testAuthKeys()[0].PubKey()
	packet := testEcdsaSignPacket(
		t, testP2WPKHScript(t, foreign), nil, nil, 84,
	)
	packet.Inputs[0].Bip32Derivation[0].PubKey =
		foreign.SerializeCompressed()
	before := clonePacket(packet)

	w, mocks := createUnlockedWalletWithMocks(t)
	mocks.vault.On(
		"PubKey", mock.Anything, mock.Anything,
	).Return(walletPub, nil).Once()

	// Act: Sign the packet containing only the foreign overlapping origin.
	result, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: The foreign origin is skipped without signing and the
	// caller's packet is unchanged.
	require.NoError(t, err)
	require.Empty(t, result.SignedInputs)
	mocks.vault.AssertNotCalled(
		t, "SignDigest", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// TestSignPsbtSkipsTaprootDerivedKeyMismatchSuccess tests that a Taproot
// record whose x-only key differs from the wallet's derived base key (whether
// untweaked or accompanied by an input tweak) is skipped cleanly without
// signing and leaves the caller's packet unchanged.
func TestSignPsbtSkipsTaprootDerivedKeyMismatchSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Use a distinct aggregate output key so the untweaked
	// foreign participant must be skipped before output authorization.
	// Keep a false base key (D + 14G under a +7 tweak) at the wallet's
	// BIP-0086 path to test the ownership check with a tweak present.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	keys := testAuthKeys()
	foreign, aggregate := keys[0].PubKey(), keys[1].PubKey()

	seven := new(btcec.ModNScalar).SetInt(7)
	singleTweak, err := NewAddTweak(testScalarBytes(seven))
	require.NoError(t, err)

	var fourteenG, walletPoint, falsePoint btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(
		new(btcec.ModNScalar).SetInt(14), &fourteenG,
	)
	walletPub.AsJacobian(&walletPoint)
	btcec.AddNonConst(&walletPoint, &fourteenG, &falsePoint)
	falsePoint.ToAffine()

	falseBase := btcec.NewPublicKey(&falsePoint.X, &falsePoint.Y)

	tests := []struct {
		name      string
		utxo      *wire.TxOut
		recordKey []byte
		tweaks    map[int]KeyTweak
	}{
		{
			name:      "untweaked foreign key",
			utxo:      testBip86Output(t, aggregate),
			recordKey: schnorr.SerializePubKey(foreign),
		},
		{
			name: "tweaked false base key",
			utxo: testBip86Output(
				t, testTweakedKey(t, singleTweak, walletPub),
			),
			recordKey: schnorr.SerializePubKey(falseBase),
			tweaks:    map[int]KeyTweak{0: singleTweak},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Attach the mismatched x-only key at the
			// wallet path and expect a single vault PubKey check.
			packet := testTaprootSignPacket(t, tc.utxo, nil)
			packet.Inputs[0].TaprootBip32Derivation[0].
				XOnlyPubKey = tc.recordKey
			before := clonePacket(packet)

			w, mocks := createUnlockedWalletWithMocks(t)
			mocks.vault.On(
				"PubKey", mock.Anything, mock.Anything,
			).Return(walletPub, nil).Once()

			// Act: Call SignPsbt with the mismatched Taproot key.
			result, signErr := w.SignPsbt(
				t.Context(), &SignPsbtParams{
					Packet:      packet,
					InputTweaks: tc.tweaks,
				},
			)

			// Assert: The foreign record is skipped without signing
			// and the caller's packet is unchanged.
			require.NoError(t, signErr)
			require.Empty(t, result.SignedInputs)
			mocks.vault.AssertNotCalled(
				t, "SignDigest", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestSignPsbtChecksVaultSignatureKey tests that SignPsbt refuses a signature
// the vault makes with a key other than the one its PubKey reported for the
// record. The record check before signing passes, so only the check of the
// returned signature can keep a vault whose two calls resolve different keys
// from having its signature filed under the record's key.
func TestSignPsbtChecksVaultSignatureKey(t *testing.T) {
	t.Parallel()

	// Arrange: an input paying the wallet key, and a vault that reports
	// that key but signs with another one.
	packet := testP2WPKHSignPacket(t, 0)
	before := clonePacket(packet)

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	other := testAuthKeys()[0]

	w, mocks := createUnlockedWalletWithMocks(t)
	mocks.vault.On("PubKey", mock.Anything, mock.Anything).Return(
		walletPub, nil,
	).Once()
	mocks.vault.On("SignDigest", mock.Anything, mock.Anything).Return(
		func(req signing.DigestRequest) (Signature, error) {
			key, _ := btcec.PrivKeyFromBytes(other.Serialize())
			defer key.Zero()

			return keyvault.SignDigestWithKey(key, &req)
		},
	).Once()

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the vault signed, the signature is refused, and the
	// caller's packet is unchanged.
	require.ErrorIs(t, err, ErrSigningKeyMismatch)
	mocks.vault.AssertNumberOfCalls(t, "SignDigest", 1)
	require.Equal(t, before, clonePacket(packet))
}

// TestAuthorizeTaprootSignerRejectsOffCurveKey tests that a key-path
// derivation key that is not a curve point is refused rather than used.
// SignPsbt's packet validation refuses such a key first, so the check is
// reached only directly.
func TestAuthorizeTaprootSignerRejectsOffCurveKey(t *testing.T) {
	t.Parallel()

	offCurve := bytes.Repeat([]byte{0xff}, 32)

	err := authorizeTaprootSigner(
		&psbt.PInput{}, testBip86Output(t, testAuthKeys()[0].PubKey()),
		&psbt.TaprootBip32Derivation{XOnlyPubKey: offCurve}, offCurve,
	)

	require.ErrorIs(t, err, ErrSigningKeyMismatch)
}

// testSingleWithoutOutputPacket returns a packet with two inputs and one
// output. Input 1 spends utxo under SIGHASH_SINGLE, so it has no output at its
// index; input 0 is not the wallet's.
func testSingleWithoutOutputPacket(t *testing.T, utxo *wire.TxOut,
	hashType txscript.SigHashType) *psbt.Packet {

	t.Helper()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 2}})
	tx.AddTxOut(&wire.TxOut{Value: 500, PkScript: []byte{txscript.OP_TRUE}})

	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	packet.Inputs[0].WitnessUtxo = &wire.TxOut{
		Value: 700, PkScript: []byte{txscript.OP_TRUE},
	}
	packet.Inputs[1].WitnessUtxo = utxo
	packet.Inputs[1].SighashType = hashType

	return packet
}

// TestSignPsbtRejectsLegacySingleWithoutOutput tests that a legacy input
// requesting SIGHASH_SINGLE with no output at its index fails before any key
// is looked up. Its signature would sign the constant digest 1, which any
// transaction can reuse.
func TestSignPsbtRejectsLegacySingleWithoutOutput(t *testing.T) {
	t.Parallel()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	walletKey := walletPub.SerializeCompressed()
	p2pkh := testScript(
		t, txscript.OP_DUP, txscript.OP_HASH160,
		address.Hash160(walletKey), txscript.OP_EQUALVERIFY,
		txscript.OP_CHECKSIG,
	)

	tests := []struct {
		name     string
		hashType txscript.SigHashType
	}{{
		name:     "single",
		hashType: txscript.SigHashSingle,
	}, {
		name: "single anyonecanpay",
		hashType: txscript.SigHashSingle |
			txscript.SigHashAnyOneCanPay,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			packet := testSingleWithoutOutputPacket(
				t, &wire.TxOut{Value: 1000, PkScript: p2pkh},
				tc.hashType,
			)
			packet.Inputs[1].Bip32Derivation =
				[]*psbt.Bip32Derivation{{
					PubKey:    walletKey,
					Bip32Path: testBip32Path(44),
				}}

			before := clonePacket(packet)
			w, mocks := createUnlockedWalletWithMocks(t)

			// Act: sign the packet.
			_, err := w.SignPsbt(
				t.Context(), &SignPsbtParams{Packet: packet},
			)

			// Assert: the input is refused, no key was looked up,
			// and the caller's packet is unchanged.
			require.ErrorIs(t, err, ErrUnsafeSighash)
			mocks.vault.AssertNotCalled(
				t, "PubKey", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestSignPsbtRejectsTaprootSingleWithoutOutput tests that a Taproot input
// requesting SIGHASH_SINGLE with no output at its index fails before any key
// is looked up. BIP 341 defines no digest for it.
func TestSignPsbtRejectsTaprootSingleWithoutOutput(t *testing.T) {
	t.Parallel()

	// Arrange: a BIP-86 input at index 1 of a one-output transaction.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	packet := testSingleWithoutOutputPacket(
		t, testBip86Output(t, walletPub), txscript.SigHashSingle,
	)
	packet.Inputs[1].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{{
			XOnlyPubKey: schnorr.SerializePubKey(walletPub),
			Bip32Path:   testBip32Path(86),
		}}

	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the input is refused, no key was looked up, and the
	// caller's packet is unchanged.
	require.ErrorIs(t, err, ErrUnsafeSighash)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// newSegwitSingleWithoutOutputPacket builds a two-input, one-output PSBT whose
// second P2WPKH input requests SIGHASH_SINGLE with no matching output.
func newSegwitSingleWithoutOutputPacket(t *testing.T) *psbt.Packet {
	t.Helper()

	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	walletKey := walletPub.SerializeCompressed()

	packet := testSingleWithoutOutputPacket(
		t, &wire.TxOut{
			Value: 1000, PkScript: testP2WPKHScript(t, walletPub),
		}, txscript.SigHashSingle,
	)
	packet.Inputs[1].Bip32Derivation = []*psbt.Bip32Derivation{{
		PubKey:    walletKey,
		Bip32Path: testBip32Path(84),
	}}

	return packet
}

// TestSignPsbtRejectsSegwitSingleWithoutOutput tests that a segwit v0 input
// requesting SIGHASH_SINGLE with no output at its index fails before any key
// is looked up, matching txscript/v2 v2.0.1+.
func TestSignPsbtRejectsSegwitSingleWithoutOutput(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WPKH input at index 1 of a one-output transaction.
	packet := newSegwitSingleWithoutOutputPacket(t)
	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: sign the packet.
	_, err := w.SignPsbt(t.Context(), &SignPsbtParams{Packet: packet})

	// Assert: the input is refused, no key was looked up, and the
	// caller's packet is unchanged.
	require.ErrorIs(t, err, ErrUnsafeSighash)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// TestFinalizePsbtRejectsSegwitSingleWithoutOutput tests that FinalizePsbt
// refuses a segwit v0 input requesting SIGHASH_SINGLE with no output at its
// index before any vault key lookup occurs.
func TestFinalizePsbtRejectsSegwitSingleWithoutOutput(t *testing.T) {
	t.Parallel()

	// Arrange: a P2WPKH input at index 1 of a one-output transaction.
	packet := newSegwitSingleWithoutOutputPacket(t)
	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: finalize the packet through strict single-origin planning.
	err := w.FinalizePsbt(t.Context(), packet)

	// Assert: planBip32Origin refuses the input, skips vault key lookup,
	// and leaves the caller's packet unchanged.
	require.ErrorIs(t, err, ErrUnsafeSighash)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// TestSignPsbtRejectsOutOfRangeInputTweakError verifies that an InputTweaks
// entry targeting a missing input index fails with ErrInvalidSignParam before
// any vault key lookup or signing occurs.
func TestSignPsbtRejectsOutOfRangeInputTweakError(t *testing.T) {
	t.Parallel()

	// Arrange: Build a single-input P2WPKH packet and a tweak targeting
	// out-of-range index 1 with no vault expectations registered.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	singleTweak, err := NewAddTweak([32]byte{31: 7})
	require.NoError(t, err)

	packet := testEcdsaSignPacket(
		t, testP2WPKHScript(t, walletPub), nil, nil, 84,
	)
	before := clonePacket(packet)
	w, mocks := createUnlockedWalletWithMocks(t)

	// Act: Call SignPsbt with the out-of-range input tweak.
	_, err = w.SignPsbt(t.Context(), &SignPsbtParams{
		Packet:      packet,
		InputTweaks: map[int]KeyTweak{1: singleTweak},
	})

	// Assert: ErrInvalidSignParam is returned before any vault access and
	// the caller's packet is unchanged.
	require.ErrorIs(t, err, ErrInvalidSignParam)
	mocks.vault.AssertNotCalled(
		t, "PubKey", mock.Anything, mock.Anything,
	)
	require.Equal(t, before, clonePacket(packet))
}

// TestSignPsbtSkipsForeignAndWatchOnlyOriginsSuccess verifies that
// collaborative multi-derivation BIP32 and Taproot inputs carrying non-BIP44
// paths, missing accounts, watch-only accounts, and overlapping-path foreign
// keys alongside one local spendable key sign only the local key without
// mutating the caller's derivation slices.
func TestSignPsbtSkipsForeignAndWatchOnlyOriginsSuccess(t *testing.T) {
	t.Parallel()

	walletPriv, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	t.Cleanup(walletPriv.Zero)

	foreignKeys := testAuthKeys()
	foreignPub0 := foreignKeys[0].PubKey()
	foreignPub1 := foreignKeys[1].PubKey()
	_, foreignPub2 := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{3}, 32))
	_, foreignPub3 := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{4}, 32))

	// expectLocalSignOnce enforces exactly one vault PubKey lookup (proving
	// per-input caching across the foreign and local records sharing
	// localPath and basePub reuse during signing) and one SignDigest call.
	expectLocalSignOnce := func(mocks *mockWalletDeps,
		scope waddrmgr.KeyScope) {

		localKey := signing.DerivedKey{
			KeyScope: scope,
		}
		mocks.vault.On(
			"PubKey", mock.Anything, localKey,
		).Return(walletPub, nil).Once()
		mocks.vault.On(
			"SignDigest", mock.Anything, mock.MatchedBy(
				func(req signing.DigestRequest) bool {
					return req.Key == localKey
				},
			),
		).Return(func(req signing.DigestRequest) (Signature, error) {
			key, _ := btcec.PrivKeyFromBytes(walletPriv.Serialize())
			defer key.Zero()

			return keyvault.SignDigestWithKey(key, &req)
		}).Once()
	}

	t.Run("collaborative BIP32 multisig", func(t *testing.T) {
		t.Parallel()

		// Arrange: Build a 2-of-2 P2WSH input with five BIP32 origins:
		// non-BIP44, missing account, watch-only account, foreign key
		// on the wallet's own path, and the wallet's spendable key.
		witnessScript, pkScript := testP2WSHMultisig(
			t, [2]*btcec.PrivateKey{walletPriv, foreignKeys[0]},
		)
		packet := testEcdsaSignPacket(
			t, pkScript, nil, witnessScript, 84,
		)

		localPath := testBip32Path(84)
		missingPath := []uint32{
			hdkeychain.HardenedKeyStart + 84,
			hdkeychain.HardenedKeyStart + 1,
			hdkeychain.HardenedKeyStart + 2, 0, 0,
		}
		watchPath := []uint32{
			hdkeychain.HardenedKeyStart + 84,
			hdkeychain.HardenedKeyStart + 1,
			hdkeychain.HardenedKeyStart + 3, 0, 0,
		}

		packet.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{
			{
				PubKey:    foreignPub0.SerializeCompressed(),
				Bip32Path: []uint32{1, 2, 3},
			},
			{
				PubKey:    foreignPub1.SerializeCompressed(),
				Bip32Path: missingPath,
			},
			{
				PubKey:    foreignPub2.SerializeCompressed(),
				Bip32Path: watchPath,
			},
			{
				PubKey:    foreignPub3.SerializeCompressed(),
				Bip32Path: localPath,
			},
			{
				PubKey:    walletPub.SerializeCompressed(),
				Bip32Path: localPath,
			},
		}
		wantDerivs := clonePacket(packet).Inputs[0].Bip32Derivation

		w, mocks := createUnlockedWalletWithMocks(t)
		scope := waddrmgr.KeyScope{Purpose: 84, Coin: 1}
		mocks.vault.On(
			"PubKey", mock.Anything, signing.DerivedKey{
				KeyScope: scope,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 2,
					Account:         2,
				},
			},
		).Return(nil, db.ErrAccountNotFound).Once()
		mocks.vault.On(
			"PubKey", mock.Anything, signing.DerivedKey{
				KeyScope: scope,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 3,
					Account:         3,
				},
			},
		).Return(nil, keyvault.ErrNoPrivateKey).Once()
		expectLocalSignOnce(mocks, scope)

		// Act: Sign the collaborative multi-origin P2WSH input.
		result, err := w.SignPsbt(
			t.Context(), &SignPsbtParams{Packet: packet},
		)

		// Assert: Only the local key signs, the cached path is looked
		// up once, and Bip32Derivation stays intact.
		require.NoError(t, err)
		require.Equal(t, []uint32{0}, result.SignedInputs)
		require.Len(t, packet.Inputs[0].PartialSigs, 1)
		require.Equal(
			t, walletPub.SerializeCompressed(),
			packet.Inputs[0].PartialSigs[0].PubKey,
		)
		require.Equal(t, wantDerivs, packet.Inputs[0].Bip32Derivation)
	})

	t.Run("collaborative Taproot script path", func(t *testing.T) {
		t.Parallel()

		// Arrange: Build a Taproot script-path input carrying five
		// TaprootBip32Derivation records spanning non-BIP44, missing,
		// watch-only, foreign-overlapping, and local spendable keys.
		walletX := schnorr.SerializePubKey(walletPub)
		utxo, _, leafScript := testOneLeafOutput(
			t, foreignKeys, txscript.BaseLeafVersion,
			testScript(t, walletX, txscript.OP_CHECKSIG),
		)
		packet := testTaprootSignPacket(t, utxo, leafScript)
		leafHashes := packet.Inputs[0].TaprootBip32Derivation[0].
			LeafHashes

		localPath := testBip32Path(86)
		missingPath := []uint32{
			hdkeychain.HardenedKeyStart + 86,
			hdkeychain.HardenedKeyStart + 1,
			hdkeychain.HardenedKeyStart + 2, 0, 0,
		}
		watchPath := []uint32{
			hdkeychain.HardenedKeyStart + 86,
			hdkeychain.HardenedKeyStart + 1,
			hdkeychain.HardenedKeyStart + 3, 0, 0,
		}

		packet.Inputs[0].TaprootBip32Derivation =
			[]*psbt.TaprootBip32Derivation{
				{
					XOnlyPubKey: schnorr.SerializePubKey(
						foreignPub0,
					),
					LeafHashes: leafHashes,
					Bip32Path:  []uint32{1, 2, 3},
				},
				{
					XOnlyPubKey: schnorr.SerializePubKey(
						foreignPub1,
					),
					LeafHashes: leafHashes,
					Bip32Path:  missingPath,
				},
				{
					XOnlyPubKey: schnorr.SerializePubKey(
						foreignPub2,
					),
					LeafHashes: leafHashes,
					Bip32Path:  watchPath,
				},
				{
					XOnlyPubKey: schnorr.SerializePubKey(
						foreignPub3,
					),
					LeafHashes: leafHashes,
					Bip32Path:  localPath,
				},
				{
					XOnlyPubKey: walletX,
					LeafHashes:  leafHashes,
					Bip32Path:   localPath,
				},
			}
		wantDerivs := clonePacket(packet).Inputs[0].
			TaprootBip32Derivation

		w, mocks := createUnlockedWalletWithMocks(t)
		scope := waddrmgr.KeyScope{Purpose: 86, Coin: 1}
		mocks.vault.On(
			"PubKey", mock.Anything, signing.DerivedKey{
				KeyScope: scope,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 2,
					Account:         2,
				},
			},
		).Return(nil, db.ErrAccountNotFound).Once()
		mocks.vault.On(
			"PubKey", mock.Anything, signing.DerivedKey{
				KeyScope: scope,
				DerivationPath: waddrmgr.DerivationPath{
					InternalAccount: 3,
					Account:         3,
				},
			},
		).Return(nil, keyvault.ErrNoPrivateKey).Once()
		expectLocalSignOnce(mocks, scope)

		// Act: Sign the collaborative Taproot script-path input.
		result, err := w.SignPsbt(
			t.Context(), &SignPsbtParams{Packet: packet},
		)

		// Assert: Only the local key signs and TaprootBip32Derivation
		// stays intact.
		require.NoError(t, err)
		require.Equal(t, []uint32{0}, result.SignedInputs)
		require.Len(t, packet.Inputs[0].TaprootScriptSpendSig, 1)
		require.Equal(
			t, walletX,
			packet.Inputs[0].TaprootScriptSpendSig[0].XOnlyPubKey,
		)
		require.Equal(
			t, wantDerivs, packet.Inputs[0].TaprootBip32Derivation,
		)
	})
}

// TestSignPsbtSkipsForeignScriptlessAndTweakedInputsSuccess verifies that
// SignPsbt skips foreign single-origin inputs with a missing witness script
// or a supplied input tweak.
func TestSignPsbtSkipsForeignScriptlessAndTweakedInputsSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: Build foreign P2WSH and P2WPKH inputs to exercise the
	// missing-script and supplied-tweak paths before ownership is known.
	_, walletPub := deriveLeafKeys(t, testAccountXPrv(t), 0, 0)
	foreignPub := testAuthKeys()[0].PubKey()
	singleTweak, err := NewAddTweak([32]byte{31: 7})
	require.NoError(t, err)

	scriptlessP2WSH := testEcdsaSignPacket(
		t, testP2WSHScript(t, testScript(t, txscript.OP_TRUE)), nil,
		nil, 84,
	)
	scriptlessP2WSH.Inputs[0].Bip32Derivation[0].PubKey =
		foreignPub.SerializeCompressed()

	tweakedP2WPKH := testEcdsaSignPacket(
		t, testP2WPKHScript(t, foreignPub), nil, nil, 84,
	)
	tweakedP2WPKH.Inputs[0].Bip32Derivation[0].PubKey =
		foreignPub.SerializeCompressed()

	tests := []struct {
		name   string
		packet *psbt.Packet
		tweaks map[int]KeyTweak
	}{
		{
			name:   "foreign scriptless P2WSH",
			packet: scriptlessP2WSH,
		},
		{
			name:   "foreign tweaked P2WPKH",
			packet: tweakedP2WPKH,
			tweaks: map[int]KeyTweak{0: singleTweak},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Clone the fixture and expect one vault
			// PubKey lookup returning the local key so the foreign
			// origin is filtered out in Pass 2.
			packet := clonePacket(tc.packet)
			before := clonePacket(packet)
			w, mocks := createUnlockedWalletWithMocks(t)
			mocks.vault.On(
				"PubKey", mock.Anything, mock.Anything,
			).Return(walletPub, nil).Once()

			// Act: Submit the foreign input to SignPsbt.
			result, signErr := w.SignPsbt(
				t.Context(), &SignPsbtParams{
					Packet:      packet,
					InputTweaks: tc.tweaks,
				},
			)

			// Assert: The foreign input is skipped without error
			// or signing and the packet remains unchanged.
			require.NoError(t, signErr)
			require.Empty(t, result.SignedInputs)
			mocks.vault.AssertNotCalled(
				t, "SignDigest", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}

// TestSignPsbtMultipleLocalSpendableOriginsError verifies that an input
// carrying more than one local spendable derivation in either family still
// fails with ErrUnsupportedMultipleBip32Derivation or
// ErrUnsupportedMultipleTaprootDerivation before any signing occurs.
func TestSignPsbtMultipleLocalSpendableOriginsError(t *testing.T) {
	t.Parallel()

	// Arrange: Derive two distinct local wallet keys (indices 0 and 1) and
	// build one BIP32 packet and one Taproot packet carrying both local
	// origins on input 0.
	xprv := testAccountXPrv(t)
	_, pub0 := deriveLeafKeys(t, xprv, 0, 0)
	_, pub1 := deriveLeafKeys(t, xprv, 0, 1)

	bipPacket := testEcdsaSignPacket(
		t, testP2WPKHScript(t, pub0), nil, nil, 84,
	)
	bipPath0 := testBip32Path(84)
	bipPath1 := append([]uint32(nil), bipPath0...)
	bipPath1[4] = 1
	bipPacket.Inputs[0].Bip32Derivation = []*psbt.Bip32Derivation{
		{
			PubKey:    pub0.SerializeCompressed(),
			Bip32Path: bipPath0,
		},
		{
			PubKey:    pub1.SerializeCompressed(),
			Bip32Path: bipPath1,
		},
	}

	tapPacket := testTaprootSignPacket(t, testBip86Output(t, pub0), nil)
	tapPath0 := testBip32Path(86)
	tapPath1 := append([]uint32(nil), tapPath0...)
	tapPath1[4] = 1
	tapPacket.Inputs[0].TaprootBip32Derivation =
		[]*psbt.TaprootBip32Derivation{
			{
				XOnlyPubKey: schnorr.SerializePubKey(pub0),
				Bip32Path:   tapPath0,
			},
			{
				XOnlyPubKey: schnorr.SerializePubKey(pub1),
				Bip32Path:   tapPath1,
			},
		}

	tests := []struct {
		name    string
		purpose uint32
		packet  *psbt.Packet
		wantErr error
	}{
		{
			name:    "multiple local BIP32 origins",
			purpose: 84,
			packet:  bipPacket,
			wantErr: ErrUnsupportedMultipleBip32Derivation,
		},
		{
			name:    "multiple local Taproot origins",
			purpose: 86,
			packet:  tapPacket,
			wantErr: ErrUnsupportedMultipleTaprootDerivation,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Mock vault PubKey for both local indices 0
			// and 1 so both origins resolve as local spendable.
			packet := clonePacket(tc.packet)
			before := clonePacket(packet)
			w, mocks := createUnlockedWalletWithMocks(t)
			scope := waddrmgr.KeyScope{Purpose: tc.purpose, Coin: 1}
			mocks.vault.On(
				"PubKey", mock.Anything, signing.DerivedKey{
					KeyScope:       scope,
					DerivationPath: waddrmgr.DerivationPath{Index: 0},
				},
			).Return(pub0, nil).Once()
			mocks.vault.On(
				"PubKey", mock.Anything, signing.DerivedKey{
					KeyScope:       scope,
					DerivationPath: waddrmgr.DerivationPath{Index: 1},
				},
			).Return(pub1, nil).Once()

			// Act: Submit the input with two local origins.
			result, err := w.SignPsbt(
				t.Context(), &SignPsbtParams{Packet: packet},
			)

			// Assert: Duplicate local origins fail before signing
			// and leave the caller's packet unchanged.
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, result)
			mocks.vault.AssertNotCalled(
				t, "SignDigest", mock.Anything, mock.Anything,
			)
			require.Equal(t, before, clonePacket(packet))
		})
	}
}
