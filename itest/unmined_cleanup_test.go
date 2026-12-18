//go:build itest

package itest

import (
	"errors"
	"math"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/bwtest"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/stretchr/testify/require"
)

// errPhantomPaymentKept reports that a replaced-away payment is still a
// wallet UTXO.
var errPhantomPaymentKept = errors.New("replaced payment still listed")

// outsidePayer is a P2WPKH key outside every wallet, standing in for the
// counterparty that pays the wallet and then replaces the payment.
type outsidePayer struct {
	key      *btcec.PrivateKey
	pkScript []byte
}

// newOutsidePayer derives the outside payer's key and output script.
func newOutsidePayer(h *bwtest.HarnessTest) *outsidePayer {
	key, _ := btcec.PrivKeyFromBytes(
		chainhash.HashB([]byte("unmined cleanup outside payer")),
	)

	hash := address.Hash160(key.PubKey().SerializeCompressed())
	addr, err := address.NewAddressWitnessPubKeyHash(hash, h.NetParams())
	require.NoError(h, err)

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(h, err)

	return &outsidePayer{key: key, pkScript: pkScript}
}

// spend returns a signed tx spending the payer's coin to one output. When
// replaceable is set, the input signals BIP 125 replaceability.
func (p *outsidePayer) spend(h *bwtest.HarnessTest, coin wire.OutPoint,
	coinValue int64, out *wire.TxOut, replaceable bool) *wire.MsgTx {

	tx := wire.NewMsgTx(2)
	txIn := wire.NewTxIn(&coin, nil, nil)

	if replaceable {
		txIn.Sequence = wire.MaxTxInSequenceNum - 2
	}

	tx.AddTxIn(txIn)
	tx.AddTxOut(out)

	fetcher := txscript.NewCannedPrevOutputFetcher(p.pkScript, coinValue)
	witness, err := txscript.WitnessSignature(
		tx, txscript.NewTxSigHashes(tx, fetcher), 0, coinValue,
		p.pkScript, txscript.SigHashAll, p.key, true,
	)
	require.NoError(h, err)

	tx.TxIn[0].Witness = witness

	return tx
}

// testUnminedReplacedPaymentCleared verifies that an incoming payment whose
// unseen foreign parent is replaced away stops being a wallet coin once the
// wallet retries it (btcwallet#1620). The payer creates an unconfirmed foreign
// parent spending their coin, pays the wallet from that parent, and then
// confirms a replacement spending the original coin back to themselves. The
// payment's own prevout is never spent on chain, so even foreign-input watches
// cannot deliver the replacement; without the missing-inputs cleanup the dead
// payment stays a spendable unconfirmed coin across restarts.
//
// The case needs a full node: the cleanup relies on testmempoolaccept.
func testUnminedReplacedPaymentCleared(h *bwtest.HarnessTest) {
	if _, ok := h.ChainClient.(*chain.NeutrinoClient); ok {
		h.Skip("missing-inputs cleanup requires testmempoolaccept")
	}

	// Arrange: fund an outside payer, have it broadcast a replaceable
	// unconfirmed parent paying itself, and pay the wallet from that
	// parent's output.
	receiver, _ := h.NewWallet(bwtest.WalletFixture{})
	payer := newOutsidePayer(h)

	fundingHash := h.SendOutput(
		wire.NewTxOut(oneBTC, payer.pkScript), bwtest.MinerFeeRate,
	)
	fundingTx := h.AssertTxInMempool(*fundingHash)
	h.MineBlockWithTx(fundingTx)

	coin := wire.OutPoint{Hash: *fundingHash}
	for i, out := range fundingTx.TxOut {
		if string(out.PkScript) == string(payer.pkScript) {
			coin.Index = uint32(i)
		}
	}

	parentValue := int64(oneBTC - 1_000)
	parent := payer.spend(
		h, coin, oneBTC, wire.NewTxOut(parentValue, payer.pkScript),
		true,
	)
	_, err := h.ChainClient.SendRawTransaction(parent, false)
	require.NoError(h, err)

	receiverScript, err := txscript.PayToAddrScript(
		h.NewWalletAddress(receiver),
	)
	require.NoError(h, err)

	parentOut := wire.OutPoint{Hash: parent.TxHash()}
	payment := payer.spend(
		h, parentOut, parentValue,
		wire.NewTxOut(parentValue-1_000, receiverScript), true,
	)
	_, err = h.ChainClient.SendRawTransaction(payment, false)
	require.NoError(h, err)

	paymentOut := wire.OutPoint{Hash: payment.TxHash()}
	err = wait.NoError(func() error {
		_, err := receiver.GetUtxo(h.Context(), paymentOut)

		return err
	}, pollTimeout)
	require.NoError(h, err, "receiver did not see the payment")

	// Act: the payer replaces the unseen foreign parent with a higher-fee
	// tx spending coin back to themselves, and the replacement confirms.
	replacement := payer.spend(
		h, coin, oneBTC, wire.NewTxOut(oneBTC-20_000, payer.pkScript),
		false,
	)
	_, err = h.ChainClient.SendRawTransaction(replacement, false)
	require.NoError(h, err)
	h.MineBlockWithTx(replacement)
	h.AssertWalletSynced(receiver)

	// Neither the payment's output nor its prevout is touched on chain, so
	// the payment stays listed until the wallet retries its unmined txs.
	_, err = receiver.GetUtxo(h.Context(), paymentOut)
	require.NoError(h, err)

	// Re-entering live mode, as a restart or reconnect does, retries the
	// wallet's unmined transactions. A short resync takes the same path.
	_, tipHeight := h.GetBestBlock()
	require.NoError(h, receiver.Resync(h.Context(), uint32(tipHeight-1)))
	h.AssertWalletSynced(receiver)

	// Assert: the retry finds the payment's input spent and the payment no
	// longer counts as a wallet coin.
	err = wait.NoError(func() error {
		_, err := receiver.GetUtxo(h.Context(), paymentOut)
		switch {
		case err == nil:
			return errPhantomPaymentKept

		case errors.Is(err, wallet.ErrUnknownOutput):
			return nil

		default:
			return err
		}
	}, pollTimeout)
	require.NoError(h, err)

	utxos, err := receiver.ListUnspent(h.Context(), wallet.UtxoQuery{
		MaxConfs: math.MaxInt32,
	})
	require.NoError(h, err)
	require.Empty(h, utxos)
}
