//go:build itest

package itest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestCreateTxStoresWalletCredit verifies that CreateTx stores the transaction
// row and the requested wallet-owned output in one atomic write.
//
// Scenario:
//   - One wallet records a new unmined transaction with one wallet-owned
//     credited output.
//
// Setup:
//   - Create one wallet, one derived account, and one wallet-owned address.
//   - Build one transaction that pays that address.
//
// Action:
//   - Insert the transaction through CreateTx.
//
// Assertions:
//   - The transaction row exists.
//   - The credited output exists in the wallet UTXO set.
func TestCreateTxStoresWalletCredit(t *testing.T) {
	t.Parallel()

	// Arrange: Resolve one owned output and two distinct external prevouts.
	// A nonzero prevout index must be retained without parent credit rows.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-tx-credit")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	first, second := randomOutPoint(), randomOutPoint()
	second.Index = 3
	tx := newRegularTx(
		[]wire.OutPoint{first, second},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	// Act: Record the transaction through the public Store write boundary.
	// Its input facts and requested credit must commit with the same row.
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000300, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})

	// Assert: The history and credit exist, and each stored input position
	// points to its original external outpoint without reversal or shifting.
	require.NoError(t, err)

	_, ok := txIDByHash(t, store, walletID, tx.TxHash())
	require.True(t, ok)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))
	require.Equal(t, map[int64]wire.OutPoint{
		0: first,
		1: second,
	}, txInputOutPoints(t, store, walletID, tx.TxHash()))
}

// TestCreateTxCreditBareMultisigMember verifies that CreateTx records a
// bare-multisig output that the wallet partly owns: the wallet holds one
// member pubkey address, but not the full multisig output script.
//
// This is the SQL counterpart to the kvdb TestCreateTxCreditBareMultisigMember
// and locks in parity between the two backends. The publisher's ownership
// filter resolves such an output to the wallet-owned member address and passes
// it as the credit address; the store must therefore key ownership on the
// member's own script, not on the full multisig output script that no address
// row would ever match.
//
// Scenario:
//   - The wallet imports one P2PK member address (script-only on a watch-only
//     wallet, which the ADR 0012 invariant allows).
//   - A transaction pays a 1-of-2 bare-multisig output built from that member
//     plus a foreign key. The full multisig script is NOT a wallet address.
//
// Action:
//   - Insert the transaction through CreateTx with Credits[0] set to the
//     member address.
//
// Assertions:
//   - CreateTx succeeds (no ErrAddressNotFound) and the credited output exists.
//   - GetUtxo resolves the UTXO to the imported member address (imported
//     origin, raw-pubkey type) rather than the multisig output script.
//
// Without the fix, the store looks the credit up by the full multisig output
// script, finds no address row, and CreateTx fails with ErrAddressNotFound.
func TestCreateTxCreditBareMultisigMember(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	// A script-only import (no private key) requires a watch-only wallet per
	// the ADR 0012 spendable-wallet invariant.
	walletID := newWatchOnlyWallet(t, store, "wallet-bare-multisig-credit")

	// Build a 1-of-2 bare-multisig script. memberScript is the member's own
	// P2PK script (what PayToAddrScript(memberAddr) yields), which the wallet
	// imports as an address. multiSigScript is the full on-chain output script,
	// which is deliberately never registered as a wallet address.
	memberAddr, memberScript, multiSigScript := newMultisigScript(t)
	require.NotEqual(t, memberScript, multiSigScript)

	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:        walletID,
			AddressType:     db.RawPubKey,
			PubKey:          memberAddr.ScriptAddress(),
			ScriptPubKey:    memberScript,
			EncryptedScript: RandomBytes(48),
		},
	)
	require.NoError(t, err)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: multiSigScript}},
	)

	// Credits[0] carries the resolved member address, exactly as the publisher
	// supplies it after filtering ownership by the member script.
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004000, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: memberAddr},
	})
	require.NoError(t, err)

	outPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
	require.True(t, walletUtxoExists(t, store, walletID, outPoint))

	// The credit must resolve to the imported member address, not the multisig
	// output script. Empty account identity and address type prove the resolved
	// address row is the raw member import.
	utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: outPoint,
	})
	require.NoError(t, err)
	require.Empty(t, utxo.AccountName)
	require.Equal(t, db.RawPubKey, utxo.AddrType)
}

// TestCreateTxDuplicateCreditBareMultisigMemberMismatch verifies that an
// idempotent duplicate cannot change the wallet-owned member address recorded
// for a bare-multisig credit.
//
// Scenario:
//   - The wallet imports both members of a 1-of-2 bare-multisig output.
//   - The first CreateTx records the output as owned by the first member.
//   - A duplicate CreateTx call reports the same transaction and output, but
//     claims ownership through the second member.
//
// Assertions:
//   - The duplicate is rejected with ErrTxAlreadyExists because it is not an
//     exact replay of the stored ownership metadata.
func TestCreateTxDuplicateCreditBareMultisigMemberMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWatchOnlyWallet(
		t, store, "wallet-bare-multisig-duplicate-mismatch",
	)

	firstKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	secondKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	firstAddr, err := address.NewAddressPubKey(
		firstKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	secondAddr, err := address.NewAddressPubKey(
		secondKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	firstScript, err := txscript.PayToAddrScript(firstAddr)
	require.NoError(t, err)

	secondScript, err := txscript.PayToAddrScript(secondAddr)
	require.NoError(t, err)

	for _, member := range []struct {
		addr   *address.AddressPubKey
		script []byte
	}{
		{
			addr:   firstAddr,
			script: firstScript,
		},
		{
			addr:   secondAddr,
			script: secondScript,
		},
	} {
		_, err := store.NewImportedAddress(
			t.Context(), db.NewImportedAddressParams{
				WalletID:        walletID,
				AddressType:     db.RawPubKey,
				PubKey:          member.addr.ScriptAddress(),
				ScriptPubKey:    member.script,
				EncryptedScript: RandomBytes(48),
			},
		)
		require.NoError(t, err)
	}

	multiSigScript, err := txscript.NewScriptBuilder().
		AddInt64(1).
		AddData(firstKey.PubKey().SerializeCompressed()).
		AddData(secondKey.PubKey().SerializeCompressed()).
		AddInt64(2).
		AddOp(txscript.OP_CHECKMULTISIG).
		Script()
	require.NoError(t, err)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: multiSigScript}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004400, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: firstAddr},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004401, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: secondAddr},
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)
}

// TestCreateTxCreditAddrMismatch verifies that CreateTx rejects a non-nil
// credit address that the credited output does not pay to, instead of
// recording a UTXO owned by an unrelated address.
//
// A non-nil Credits[index] is authoritative for ownership, so the store must
// confirm the output actually pays that address before trusting it. This is
// the SQL counterpart to the kvdb TestCreateTxCreditAddrMismatch and keeps the
// two backends consistent: kvdb validates membership via its own
// validateCreditAddr, and the SQL backends validate it through the shared
// ValidateCreditAddrMembership before the credit lookup.
//
// Scenario:
//   - The output pays a wallet-owned derived address.
//   - Credits[0] instead names an unrelated address the output never pays.
//
// Assertions:
//   - CreateTx fails with ErrInvalidParam and records nothing.
func TestCreateTxCreditAddrMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-credit-addr-mismatch")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	// The output pays this wallet-owned address.
	paidAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	// The credit names a different address that the output script does not
	// pay to, simulating a caller mislabeling the credited output.
	wrongKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	wrongAddr, err := address.NewAddressPubKey(
		wrongKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 6000, PkScript: paidAddr.ScriptPubKey}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004200, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: wrongAddr},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The rejected insert must not have created the transaction row or a
	// UTXO.
	_, ok := txIDByHash(t, store, walletID, tx.TxHash())
	require.False(t, ok)
	require.False(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))
}

// TestCreateTxStoresConfirmedCoinbase verifies that CreateTx can record one
// coinbase transaction directly in its confirmed state when the block is
// already known.
//
// Scenario:
//   - One wallet learns about one coinbase credit together with its confirming
//     block.
//
// Setup:
//   - Create one wallet, one derived account, one wallet-owned address, and one
//     matching block fixture.
//   - Build one coinbase transaction that pays that wallet-owned address.
//
// Action:
//   - Insert the coinbase through CreateTx with the block assignment present.
//
// Assertions:
//   - The transaction row exists.
//   - The wallet-owned coinbase output exists in the current UTXO set.
func TestCreateTxStoresConfirmedCoinbase(t *testing.T) {
	t.Parallel()

	// Arrange: Build an actual coinbase credit anchored to a stored block.
	// Its wire null prevout identifies coinbase rather than an ordinary spend.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-confirmed-coinbase")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 210)
	coinbaseTx := newCoinbaseTx(addr.ScriptPubKey)

	// Act: Record the confirmed coinbase through the same public Store API.
	// Credit creation must succeed while input indexing skips the null prevout.
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       coinbaseTx,
		Received: time.Unix(1710000350, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})

	// Assert: Coinbase history and its credit are retained without inventing
	// an input claim for the null outpoint.
	require.NoError(t, err)

	_, ok := txIDByHash(t, store, walletID, coinbaseTx.TxHash())
	require.True(t, ok)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: coinbaseTx.TxHash(), Index: 0,
	}))
	require.Empty(t, txInputOutPoints(t, store, walletID, coinbaseTx.TxHash()))
}

// TestCreateTxRejectsInvalidParentWalletOutput verifies that CreateTx rejects a
// child that spends a wallet-owned output whose parent transaction is already
// invalid.
//
// Scenario:
//   - One wallet output exists, but its parent transaction has already been
//     marked failed.
//
// Setup:
//   - Create one wallet-owned parent credit.
//   - Rewrite the parent transaction status to failed.
//   - Build one child transaction that spends that wallet-owned output.
//
// Action:
//   - Insert the child through CreateTx.
//
// Assertions:
//   - CreateTx returns ErrTxInputInvalidParent.
//   - No child row or child spend edge is persisted.
//   - The original parent row remains stored.
func TestCreateTxRejectsInvalidParentWalletOutput(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-invalid-parent")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 50000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710000400, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	setTxStatus(t, store, walletID, parentTx.TxHash(), db.TxStatusFailed)

	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 49000, PkScript: []byte{0x51}}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710000410, 0),
		Status:   db.TxStatusPending,
	})
	require.ErrorIs(t, err, db.ErrTxInputInvalidParent)
	require.Empty(t, childSpendingTxIDs(t, store, walletID, parentTx.TxHash()))
	_, ok := txIDByHash(t, store, walletID, childTx.TxHash())
	require.False(t, ok)
	_, ok = txIDByHash(t, store, walletID, parentTx.TxHash())
	require.True(t, ok)
}

// TestCreateTxValidatesParentWithoutCredit rejects an unconfirmed child of
// a failed parent without credits, but accepts the child with a confirming
// block. Parent status alone cannot override the supplied chain fact.
func TestCreateTxValidatesParentWithoutCredit(t *testing.T) {
	t.Parallel()

	// Arrange: Mark a recorded parent without credits Failed. Its child
	// pays the wallet, so acceptance would store a transaction and credit.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "invalid-parent-no-credit")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	parent := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 5000, PkScript: []byte{0x51}},
			{Value: 5000, PkScript: []byte{0x51}},
		},
	)

	// Arrange: The store deletes unanchored foreign unmined rows, so an
	// owned sibling, recorded first, spends the parent's second output.
	// That keeps the credit-less parent on the owned branch until it is
	// marked Failed.
	anchor := newRegularTx(
		[]wire.OutPoint{{Hash: parent.TxHash(), Index: 1}},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 4000)},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID, Tx: anchor, Status: db.TxStatusPending,
		Received: time.Unix(1, 0),
		Credits:  map[uint32]address.Address{0: nil},
	}))
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID, Tx: parent, Status: db.TxStatusPending,
		Received: time.Unix(1, 0),
	}))
	setTxStatus(t, store, walletID, parent.TxHash(), db.TxStatusFailed)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: parent.TxHash()}},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)

	block := CreateBlockFixture(t, store.Queries(), walletID, 220)

	// Act: Request a wallet credit from a child of the failed parent.
	// Retained inputs must reject it without a parent credit.
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID, Tx: child, Status: db.TxStatusPending,
		Received: time.Unix(2, 0),
		Credits:  map[uint32]address.Address{0: nil},
	})

	// Assert: The public error identifies the invalid parent; neither
	// the rejected transaction nor its requested credit is committed.
	require.ErrorIs(t, err, db.ErrTxInputInvalidParent)
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID, Txid: child.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
	_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: child.TxHash()},
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)

	// Act: Submit the same child with a stored confirming block. The chain
	// observation must take precedence over the parent's stale Failed state.
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID, Tx: child, Status: db.TxStatusPublished,
		Received: time.Unix(2, 0), Block: &block,
		Credits: map[uint32]address.Address{0: nil},
	})

	// Assert: The child is recorded as published in the supplied block,
	// rather than rejected by the unconfirmed-parent admission rule.
	require.NoError(t, err)
	stored, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID, Txid: child.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, stored.Status)
	require.NotNil(t, stored.Block)
	require.Equal(t, block.Hash, stored.Block.Hash)
	require.Equal(t, block.Height, stored.Block.Height)
}

// TestCreateTxRejectsConfirmedExternalInputConflict rejects both unconfirmed
// and confirming competitors of a confirmed spend, including external inputs
// with no wallet-owned credit to enforce the conflict.
func TestCreateTxRejectsConfirmedExternalInputConflict(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm a transaction with an external input and no credits.
	// Another transaction shares that input and requests an owned credit.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "confirmed-external-input")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	first := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: []byte{0x51}}},
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 221)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID, Tx: first, Status: db.TxStatusPublished,
		Received: time.Unix(1, 0), Block: &block,
	}))
	second := first.Copy()
	second.TxOut[0].Value = 4000
	second.TxOut[0].PkScript = addr.ScriptPubKey

	// Arrange: Vary only the target's block context. Sequential subtests
	// share the confirmed spender because every rejected write rolls back.
	testCases := []struct {
		name   string
		status db.TxStatus
		block  *db.Block
	}{
		{
			name:   "pending without block",
			status: db.TxStatusPending,
			block:  nil,
		},
		{
			name:   "published with block",
			status: db.TxStatusPublished,
			block:  &block,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Act: Offer the competitor with the row's block context.
			// Retained inputs identify the existing confirmed spender.
			err := store.CreateTx(t.Context(), db.CreateTxParams{
				WalletID: walletID, Tx: second, Status: tc.status,
				Received: time.Unix(2, 0), Block: tc.block,
				Credits: map[uint32]address.Address{0: nil},
			})

			// Assert: The confirmed spend wins in either context; rollback
			// leaves neither a competing transaction nor its requested credit.
			require.ErrorIs(t, err, db.ErrTxInputConflict)
			_, err = store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: walletID, Txid: second.TxHash(),
			})
			require.ErrorIs(t, err, db.ErrTxNotFound)
			_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
				WalletID: walletID,
				OutPoint: wire.OutPoint{Hash: second.TxHash()},
			})
			require.ErrorIs(t, err, db.ErrUtxoNotFound)
		})
	}
}

// TestCreateTxSkipsDuplicateTx verifies that CreateTx inserts one wallet-
// scoped transaction row only once for an idempotent duplicate.
//
// Scenario:
//   - One wallet transaction hash is already present in the store.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//
// Action:
//   - Attempt to insert the same transaction hash again.
//
// Assertions:
//   - CreateTx treats the duplicate as a no-op.
//   - The original row remains stored once.
func TestCreateTxSkipsDuplicateTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-tx-duplicate")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 5000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000580, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000590, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	_, ok := txIDByHash(t, store, walletID, tx.TxHash())
	require.True(t, ok)
}

// TestCreateTxReplaysDuplicateCredit verifies that an idempotent duplicate
// transaction observation still records newly supplied wallet credit edges.
func TestCreateTxReplaysDuplicateCredit(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-tx-replay-credit")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)
	params := db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000580, 0),
		Status:   db.TxStatusPending,
	}

	err := store.CreateTx(t.Context(), params)
	require.NoError(t, err)

	outPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
	require.False(t, walletUtxoExists(t, store, walletID, outPoint))

	params.Credits = map[uint32]address.Address{0: nil}
	err = store.CreateTx(t.Context(), params)
	require.NoError(t, err)
	require.True(t, walletUtxoExists(t, store, walletID, outPoint))
}

// TestCreateTxReplayedCreditMarksExistingChildSpent verifies that replaying a
// parent credit also reconciles an already-stored child that spends it.
func TestCreateTxReplayedCreditMarksExistingChildSpent(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-tx-replay-spent")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	parentAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	childAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: parentAddr.ScriptPubKey}},
	)
	parentParams := db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710000580, 0),
		Status:   db.TxStatusPending,
	}

	err := store.CreateTx(t.Context(), parentParams)
	require.NoError(t, err)

	parentOutPoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 0}
	require.False(t, walletUtxoExists(t, store, walletID, parentOutPoint))

	childTx := newRegularTx(
		[]wire.OutPoint{parentOutPoint},
		[]*wire.TxOut{{Value: 4000, PkScript: childAddr.ScriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710000590, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	require.False(t, walletUtxoExists(t, store, walletID, parentOutPoint))

	parentParams.Credits = map[uint32]address.Address{0: nil}
	err = store.CreateTx(t.Context(), parentParams)
	require.NoError(t, err)
	require.True(t, walletUtxoSpent(t, store, walletID, parentOutPoint))
}

// TestCreateTxReplayedCreditConfirmedChildReplacesUnmined verifies that
// confirmation replaces a competing child before parent-credit discovery,
// and replay preserves the resulting confirmed spend.
func TestCreateTxReplayedCreditConfirmedChildReplacesUnmined(t *testing.T) {
	t.Parallel()

	// Arrange: Record a parent without its credit and an unmined child, so
	// confirmation must match retained inputs before that credit is known.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-create-tx-replay-replace")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	parentAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	unminedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	confirmedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: parentAddr.ScriptPubKey}},
	)
	parentParams := db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710000600, 0),
		Status:   db.TxStatusPending,
	}

	err := store.CreateTx(t.Context(), parentParams)
	require.NoError(t, err)

	parentOutPoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 0}
	require.False(t, walletUtxoExists(t, store, walletID, parentOutPoint))

	unminedChild := newRegularTx(
		[]wire.OutPoint{parentOutPoint},
		[]*wire.TxOut{{Value: 4000, PkScript: unminedAddr.ScriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unminedChild,
		Received: time.Unix(1710000610, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	confirmedChild := newRegularTx(
		[]wire.OutPoint{parentOutPoint},
		[]*wire.TxOut{{Value: 3000, PkScript: confirmedAddr.ScriptPubKey}},
	)
	// Act: Confirm a competing child while the shared parent has no credit.
	confirmedBlock := CreateBlockFixture(t, store.Queries(), walletID, 262)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       confirmedChild,
		Received: time.Unix(1710000620, 0),
		Block:    &confirmedBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// Assert: Confirmation replaces the competing child before the parent
	// credit is recorded, without depending on the later replay.
	beforeReplay, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     unminedChild.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, beforeReplay.Status)

	// Act: Discover the parent credit through the ordinary replay API.
	parentParams.Credits = map[uint32]address.Address{0: nil}
	err = store.CreateTx(t.Context(), parentParams)
	require.NoError(t, err)

	// Assert: Replay preserves the winning spend and both transaction states.
	confirmedID, ok := txIDByHash(
		t, store, walletID, confirmedChild.TxHash(),
	)
	require.True(t, ok)
	require.Equal(
		t, []int64{confirmedID},
		childSpendingTxIDs(t, store, walletID, parentTx.TxHash()),
	)

	unminedInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     unminedChild.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, unminedInfo.Status)

	confirmedInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     confirmedChild.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, confirmedInfo.Status)
	require.NotNil(t, confirmedInfo.Block)
	require.Equal(t, confirmedBlock.Height, confirmedInfo.Block.Height)
}

// TestCreateTxConfirmsExistingUnminedRow verifies that CreateTx reuses one live
// unmined row when the same transaction later arrives with confirming block
// metadata.
//
// Scenario:
//   - One wallet already stores the transaction in its unmined history.
//
// Setup:
//   - Create one wallet-owned credited transaction in pending state.
//   - Create one matching confirming block fixture for the same transaction
//     hash.
//
// Action:
//   - Call CreateTx again with the same transaction hash and confirming block.
//
// Assertions:
//   - The existing row remains stored once.
//   - The transaction becomes confirmed and published.
//   - The existing label remains unchanged.
func TestCreateTxConfirmsExistingUnminedRow(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-confirm-existing-unmined")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	queries := store.Queries()
	confirmedBlock := CreateBlockFixture(t, queries, walletID, 250)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000500, 0),
		Status:   db.TxStatusPending,
		Label:    "seed",
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000600, 0),
		Block:    &confirmedBlock,
		Status:   db.TxStatusPublished,
		Label:    "ignored",
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, info.Block)
	require.Equal(t, confirmedBlock.Height, info.Block.Height)
	require.Equal(t, db.TxStatusPublished, info.Status)
	require.Equal(t, "seed", info.Label)

	unminedTxs, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Empty(t, unminedTxs)

	confirmedTxs, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: confirmedBlock.Height,
		EndHeight:   confirmedBlock.Height,
	})
	require.NoError(t, err)
	require.Len(t, confirmedTxs, 1)
	require.Equal(t, tx.TxHash(), confirmedTxs[0].Hash)
}

// TestCreateTxConfirmedWinnerInvalidatesConflictBranch verifies that a newly
// confirmed transaction invalidates the conflicting unmined branch before it
// claims the shared wallet-owned input.
//
// Scenario:
//   - One wallet-owned output already has one unmined spend chain.
//   - A confirmed conflicting transaction later arrives for the same outpoint.
//
// Setup:
//   - Create one wallet-owned parent credit.
//   - Insert one unmined child and one unmined grandchild depending on it.
//   - Build one confirmed conflicting transaction spending the same parent
//     outpoint.
//
// Action:
//   - Insert the confirmed conflicting transaction through CreateTx.
//
// Assertions:
//   - The direct conflicting root becomes replaced.
//   - The descendant row becomes failed.
//   - The confirmed winner is stored.
//   - The parent outpoint remains spent instead of returning to the UTXO set.
func TestCreateTxConfirmedWinnerInvalidatesConflictBranch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-confirmed-conflict-winner")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710001500, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	spentOutPoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 0}
	firstChild := newRegularTx(
		[]wire.OutPoint{spentOutPoint},
		[]*wire.TxOut{{Value: 4000, PkScript: []byte{0x51}}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       firstChild,
		Received: time.Unix(1710001510, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	// The store deletes unanchored foreign unmined rows, so the grandchild
	// of the foreign child pays an owned output.
	grandchild := newRegularTx(
		[]wire.OutPoint{{Hash: firstChild.TxHash(), Index: 0}},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 3000)},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       grandchild,
		Received: time.Unix(1710001520, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	confirmedBlock := CreateBlockFixture(t, store.Queries(), walletID, 260)
	confirmedWinner := newRegularTx(
		[]wire.OutPoint{spentOutPoint},
		[]*wire.TxOut{{Value: 3500, PkScript: []byte{0x53}}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       confirmedWinner,
		Received: time.Unix(1710001530, 0),
		Block:    &confirmedBlock,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	childInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     firstChild.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, childInfo.Block)
	require.Equal(t, db.TxStatusReplaced, childInfo.Status)

	grandchildInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     grandchild.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, grandchildInfo.Block)
	require.Equal(t, db.TxStatusFailed, grandchildInfo.Status)

	winnerInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     confirmedWinner.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, winnerInfo.Block)
	require.Equal(t, db.TxStatusPublished, winnerInfo.Status)

	_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: spentOutPoint,
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestGetTxReturnsStoredPendingTx verifies that GetTx rebuilds the public
// transaction view for one stored unmined row.
//
// Scenario:
//   - One pending wallet transaction has already been inserted.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//
// Action:
//   - Retrieve the transaction through GetTx.
//
// Assertions:
//   - GetTx returns the stored hash, status, label, and nil block metadata.
func TestGetTxReturnsStoredPendingTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-tx")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 5000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000600, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
		Label:    "pending-note",
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, tx.TxHash(), info.Hash)
	require.Equal(t, db.TxStatusPending, info.Status)
	require.Equal(t, "pending-note", info.Label)
	require.Nil(t, info.Block)
}

// TestGetTxNotFound verifies that GetTx returns ErrTxNotFound when the wallet
// has no matching transaction row.
//
// Scenario:
//   - One wallet has no stored transaction for the requested hash.
//
// Setup:
//   - Create one wallet and choose one random transaction hash.
//
// Action:
//   - Query the missing hash through GetTx.
//
// Assertions:
//   - GetTx returns ErrTxNotFound.
func TestGetTxNotFound(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-tx-missing")

	_, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     RandomHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestUpdateTxRequiresExistingConfirmedBlock verifies that UpdateTx rejects a
// state patch whose referenced block height is missing from the shared blocks
// table.
//
// Scenario:
//   - One stored pending transaction is later patched with a missing block.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//   - Build one block reference without inserting that block row.
//
// Action:
//   - Apply the confirmation patch through UpdateTx.
//
// Assertions:
//   - UpdateTx returns ErrBlockNotFound.
//   - The transaction remains unconfirmed.
func TestUpdateTxRequiresExistingConfirmedBlock(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-confirmed-tx-missing-block")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 5000)},
	)
	block := db.Block{
		Hash:      RandomHash(),
		Height:    240,
		Timestamp: time.Unix(1710000560, 0),
	}

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000570, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     tx.TxHash(),
		State: &db.UpdateTxState{
			Block:  &block,
			Status: db.TxStatusPublished,
		},
	})
	require.ErrorIs(t, err, db.ErrBlockNotFound)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, info.Block)
}

// TestUpdateTxRejectsMismatchedConfirmedBlock verifies that UpdateTx rejects a
// state patch when the supplied block metadata does not match the stored block
// row for that height.
//
// Scenario:
//   - One stored pending transaction is later patched with mismatched block
//     metadata for an existing height.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//   - Insert the real block row for the target height.
//   - Build a second block reference with the same height but different hash.
//
// Action:
//   - Apply the mismatched confirmation patch through UpdateTx.
//
// Assertions:
//   - UpdateTx returns ErrBlockMismatch.
//   - The existing transaction row remains unconfirmed and pending.
func TestUpdateTxRejectsMismatchedConfirmedBlock(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-tx-block-mismatch")
	queries := store.Queries()

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 5000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000550, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	block := CreateBlockFixture(t, queries, walletID, 240)
	mismatchBlock := block
	mismatchBlock.Hash = RandomHash()

	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     tx.TxHash(),
		State: &db.UpdateTxState{
			Block:  &mismatchBlock,
			Status: db.TxStatusPublished,
		},
	})
	require.ErrorIs(t, err, db.ErrBlockMismatch)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, info.Block)
	require.Equal(t, db.TxStatusPending, info.Status)
}

// TestUpdateTxUpdatesStoredLabel verifies that UpdateTx can patch the stored
// user-visible label without mutating chain-state metadata.
//
// Scenario:
//   - One pending wallet transaction already exists with an old label.
//
// Setup:
//   - Create one wallet and insert one pending transaction row with a label.
//
// Action:
//   - Patch only the label through UpdateTx.
//
// Assertions:
//   - The stored label changes.
//   - The transaction stays pending and unconfirmed.
func TestUpdateTxUpdatesStoredLabel(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-tx-label")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 5000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000700, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
		Label:    "old-label",
	})
	require.NoError(t, err)

	label := "new-label"
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     tx.TxHash(),
		Label:    &label,
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, "new-label", info.Label)
	require.Equal(t, db.TxStatusPending, info.Status)
}

// TestUpdateTxConfirmsStoredPendingTx verifies that UpdateTx can attach a
// confirming block to an already-stored unmined row.
//
// Scenario:
//   - One pending wallet transaction is later observed in a block.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//   - Insert one matching block row.
//
// Action:
//   - Apply a published state patch with that block through UpdateTx.
//
// Assertions:
//   - The transaction now carries the block metadata.
//   - The status becomes published.
func TestUpdateTxConfirmsStoredPendingTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-tx-confirm")
	queries := store.Queries()

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 6000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000710, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	block := CreateBlockFixture(t, queries, walletID, 220)
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     tx.TxHash(),
		State: &db.UpdateTxState{
			Block:  &block,
			Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, info.Block)
	require.Equal(t, block.Height, info.Block.Height)
	require.Equal(t, block.Hash, info.Block.Hash)
	require.Equal(t, db.TxStatusPublished, info.Status)
}

// TestUpdateTxNotFound verifies that UpdateTx returns ErrTxNotFound when the
// wallet has no matching transaction row.
//
// Scenario:
//   - One wallet has no stored transaction for the requested hash.
//
// Setup:
//   - Create one wallet and one label patch.
//
// Action:
//   - Apply the patch to a random missing tx hash.
//
// Assertions:
//   - UpdateTx returns ErrTxNotFound.
func TestUpdateTxNotFound(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-label-missing")

	label := "new-label"
	err := store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     RandomHash(),
		Label:    &label,
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestUpdateTxRejectsEmptyPatch verifies that UpdateTx rejects a request that
// does not ask to mutate any transaction field.
//
// Scenario:
//   - One wallet transaction exists, but the caller provides no label or state
//     mutation.
//
// Setup:
//   - Create one wallet and insert one pending transaction row.
//
// Action:
//   - Call UpdateTx with an empty patch.
//
// Assertions:
//   - UpdateTx returns ErrInvalidParam.
func TestUpdateTxRejectsEmptyPatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-empty-patch")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 6000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000720, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestListTxnsReturnsRowsWithoutBlock verifies that the no-confirming-block
// query path excludes confirmed rows while still surfacing retained invalid
// history that no longer has block metadata.
//
// Scenario:
//   - One wallet has confirmed history, active unmined history, and retained
//     invalid history without blocks.
//
// Setup:
//   - Insert one confirmed transaction, one pending transaction, and one failed
//     transaction whose block is nil.
//
// Action:
//   - Query ListTxns with UnminedOnly set.
//
// Assertions:
//   - Only unmined rows are returned.
//   - Both the active pending row and the failed history row are present.
func TestListTxnsReturnsRowsWithoutBlock(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-txns-without-block")
	queries := store.Queries()

	confirmedBlock := CreateBlockFixture(t, queries, walletID, 200)
	// The store deletes unanchored foreign unmined rows, so every
	// transaction, each unmined when first recorded, pays an owned output.
	confirmedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 7000)},
	)
	unminedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 8000)},
	)
	failedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 8100)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       confirmedTx,
		Received: time.Unix(1710000800, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     confirmedTx.TxHash(),
		State: &db.UpdateTxState{
			Block:  &confirmedBlock,
			Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unminedTx,
		Received: time.Unix(1710000810, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       failedTx,
		Received: time.Unix(1710000815, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	setTxStatus(t, store, walletID, failedTx.TxHash(), db.TxStatusFailed)

	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, infos, 2)

	statusesByHash := make(map[chainhash.Hash]db.TxStatus, len(infos))
	for _, info := range infos {
		require.Nil(t, info.Block)
		statusesByHash[info.Hash] = info.Status
	}

	require.Equal(t, db.TxStatusPending, statusesByHash[unminedTx.TxHash()])
	require.Equal(t, db.TxStatusFailed, statusesByHash[failedTx.TxHash()])
}

// TestListTxnsReturnsConfirmedTxsByHeightRange verifies that the
// confirmed-range query path excludes unmined rows and respects the height
// bounds.
//
// Scenario:
//   - One wallet has confirmed transactions at multiple heights plus one
//     unmined row.
//
// Setup:
//   - Insert two confirmed transactions at different heights and one pending
//     transaction without a block.
//
// Action:
//   - Query ListTxns for one exact confirmed height range.
//
// Assertions:
//   - Only the matching confirmed transaction is returned.
//   - The unmined row is excluded.
func TestListTxnsReturnsConfirmedTxsByHeightRange(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-txns-confirmed")
	queries := store.Queries()

	blockOne := CreateBlockFixture(t, queries, walletID, 210)
	blockTwo := CreateBlockFixture(t, queries, walletID, 211)

	// The store deletes unanchored foreign unmined rows, so every
	// transaction, each unmined when first recorded, pays an owned output.
	txOne := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 9000)},
	)
	txTwo := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 10000)},
	)
	unminedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 11000)},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txOne,
		Received: time.Unix(1710000900, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     txOne.TxHash(),
		State: &db.UpdateTxState{
			Block:  &blockOne,
			Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txTwo,
		Received: time.Unix(1710000910, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	err = store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID,
		Txid:     txTwo.TxHash(),
		State: &db.UpdateTxState{
			Block:  &blockTwo,
			Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       unminedTx,
		Received: time.Unix(1710000920, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: 211,
		EndHeight:   211,
	})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	require.Equal(t, txTwo.TxHash(), infos[0].Hash)
	require.NotNil(t, infos[0].Block)
	require.Equal(t, uint32(211), infos[0].Block.Height)
}

// TestListTxnsUsesConfirmationOrder verifies that confirmed reads do not use
// row IDs as the same-block ordering tie-breaker.
//
// Scenario:
//   - One wallet sees a transaction as unmined before another transaction that
//     appears earlier in the same block.
//
// Setup:
//   - Insert the later block transaction as unmined first.
//   - Insert the earlier block transaction directly as confirmed.
//   - Confirm the older unmined row in the same block.
//   - Insert the last block transaction directly as confirmed.
//
// Action:
//   - Query summary and detail transactions for that exact block height.
//
// Assertions:
//   - Both SQL reader paths return each row in the order it was confirmed,
//     whether it was inserted confirmed or confirmed from unmined.
func TestListTxnsUsesConfirmationOrder(t *testing.T) {
	t.Parallel()

	// Arrange: Give laterBlockTx the smaller row ID, which used to make it sort
	// before earlierBlockTx after both rows were attached to the same block.
	// lastBlockTx is inserted confirmed after that, so it must sort last.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-txns-confirm-order")
	queries := store.Queries()

	const blockHeight = 222

	block := CreateBlockFixture(t, queries, walletID, blockHeight)

	laterBlockTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 17000, PkScript: []byte{0x51}}},
	)
	earlierBlockTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 18000, PkScript: []byte{0x52}}},
	)
	lastBlockTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 19000, PkScript: []byte{0x53}}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       laterBlockTx,
		Received: time.Unix(1710000980, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       earlierBlockTx,
		Received: time.Unix(1710000990, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       laterBlockTx,
		Received: time.Unix(1710001000, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       lastBlockTx,
		Received: time.Unix(1710001010, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	// Act: Read the same confirmed block through summary and detail APIs.
	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: blockHeight,
		EndHeight:   blockHeight,
	})
	require.NoError(t, err)

	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletID,
		StartHeight: blockHeight,
		EndHeight:   blockHeight,
	})
	require.NoError(t, err)

	// Assert: Rows sort in the order they were confirmed, so the old row sits
	// between the two direct confirmed rows.
	wantOrder := []chainhash.Hash{
		earlierBlockTx.TxHash(),
		laterBlockTx.TxHash(),
		lastBlockTx.TxHash(),
	}
	require.Equal(t, wantOrder, txHashes(infos))
	require.Equal(t, wantOrder, txDetailHashes(details))
}

// TestListTxnsOrdersReconfirmedTxns verifies that a disconnect clears the
// confirmation order, so reconfirming rows orders them afresh.
func TestListTxnsOrdersReconfirmedTxns(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm two rows, disconnect their block, then reconfirm them
	// in the opposite order at the same height.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-txns-reconfirm-order")

	const blockHeight = 224

	oldBlock := CreateBlockFixture(t, store.Queries(), walletID, blockHeight)
	a := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 17000, PkScript: []byte{0x51}}},
	)
	b := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 18000, PkScript: []byte{0x52}}},
	)

	for _, tx := range []*wire.MsgTx{a, b} {
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
			Block: &oldBlock, Status: db.TxStatusPublished,
		})
		require.NoError(t, err)
	}

	require.NoError(t, store.DisconnectBlock(
		t.Context(), walletID, oldBlock, nil,
		map[uint32]*chainhash.Hash{oldBlock.Height: nil},
	))
	block := CreateBlockFixture(t, store.Queries(), walletID, blockHeight)

	for _, tx := range []*wire.MsgTx{b, a} {
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: tx, Received: time.Unix(2, 0),
			Block: &block, Status: db.TxStatusPublished,
		})
		require.NoError(t, err)
	}

	// Act: Read the new block back in confirmed order.
	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: blockHeight,
		EndHeight:   blockHeight,
	})
	require.NoError(t, err)

	// Assert: The reconfirmation order replaces the original one.
	require.Equal(
		t, []chainhash.Hash{b.TxHash(), a.TxHash()}, txHashes(infos),
	)
}

// TestUpdateTxSameBlockKeepsConfirmationOrder verifies that restating a
// row's current block does not move it within that block.
func TestUpdateTxSameBlockKeepsConfirmationOrder(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm two rows in one block.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-update-same-block-order")

	const blockHeight = 225

	block := CreateBlockFixture(t, store.Queries(), walletID, blockHeight)
	a := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 17000, PkScript: []byte{0x51}}},
	)
	b := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 18000, PkScript: []byte{0x52}}},
	)

	for _, tx := range []*wire.MsgTx{a, b} {
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
			Block: &block, Status: db.TxStatusPublished,
		})
		require.NoError(t, err)
	}

	// Act: Restate the first row's block and status.
	err := store.UpdateTx(t.Context(), db.UpdateTxParams{
		WalletID: walletID, Txid: a.TxHash(),
		State: &db.UpdateTxState{
			Block: &block, Status: db.TxStatusPublished,
		},
	})
	require.NoError(t, err)

	// Assert: The first row keeps its place ahead of the second.
	infos, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletID,
		StartHeight: blockHeight,
		EndHeight:   blockHeight,
	})
	require.NoError(t, err)
	require.Equal(
		t, []chainhash.Hash{a.TxHash(), b.TxHash()}, txHashes(infos),
	)
}

// TestGetTxDetailFindsOwnedInputAfterInvalidation verifies that detail
// reads retain historical debits after input eligibility is invalidated.
//
// Scenario:
//   - One wallet-owned parent output is spent by an unmined child transaction.
//   - The child becomes Failed while its input facts and row remain retained.
//
// Setup:
//   - Insert one wallet-owned parent credit and one child that spends it.
//   - Invalidate the child transaction.
//
// Action:
//   - Query the failed child through GetTxDetail.
//
// Assertions:
//   - The parent is unspent because its failed child's retained input no longer
//     reserves it.
//   - The child detail still reports the wallet-owned input from its raw tx.
func TestGetTxDetailFindsOwnedInputAfterInvalidation(t *testing.T) {
	t.Parallel()

	// Arrange: Create a wallet-owned parent credit and a child that spends it.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-detail-cleared-spend-edge")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710001010, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	spentOutPoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 0}
	childTx := newRegularTx(
		[]wire.OutPoint{spentOutPoint},
		[]*wire.TxOut{{Value: 4000, PkScript: []byte{0x51}}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710001020, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	err = store.InvalidateUnminedTx(t.Context(), db.InvalidateUnminedTxParams{
		WalletID: walletID,
		Txid:     childTx.TxHash(),
	})
	require.NoError(t, err)

	// Act: Read the failed child detail after its retained claim becomes
	// ineligible.
	detail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: walletID,
		Txid:     childTx.TxHash(),
	})
	require.NoError(t, err)

	parentUtxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: spentOutPoint,
	})
	require.NoError(t, err)

	// Assert: The current UTXO set is restored, but historical child details
	// still report the wallet-owned debit from the serialized child
	// transaction.
	require.Equal(t, btcutil.Amount(5000), parentUtxo.Amount)
	require.Equal(t, db.TxStatusFailed, detail.Status)
	require.Len(t, detail.OwnedInputs, 1)
	require.Equal(t, uint32(0), detail.OwnedInputs[0].Index)
	require.Equal(t, btcutil.Amount(5000), detail.OwnedInputs[0].Amount)
}

// TestDeleteTxRemovesLeafUnminedTx verifies that DeleteTx removes a leaf
// unmined row and releases its claim on an otherwise unspent parent output.
//
// Scenario:
//   - One unmined child transaction is the only spender of one wallet-owned
//     parent output.
//
// Setup:
//   - Create one wallet-owned parent credit and one unmined child spender.
//
// Action:
//   - Delete the child through DeleteTx.
//
// Assertions:
//   - The child row is removed.
//   - The parent output becomes spendable again.
//   - The deleted child no longer claims the parent output.
func TestDeleteTxRemovesLeafUnminedTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-delete-leaf")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710001000, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: []byte{0x51}}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710001010, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     childTx.TxHash(),
	})
	require.NoError(t, err)
	require.Empty(t, childSpendingTxIDs(t, store, walletID, parentTx.TxHash()))
	_, ok := txIDByHash(t, store, walletID, childTx.TxHash())
	require.False(t, ok)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: parentTx.TxHash(), Index: 0,
	}))
}

// TestDeleteTxRejectsNonLeafTx verifies that DeleteTx refuses to erase an
// unmined transaction that still has direct child spenders.
//
// Scenario:
//   - One parent transaction still has one direct unmined child spender.
//
// Setup:
//   - Create one wallet-owned parent credit and one child that spends it.
//
// Action:
//   - Attempt to delete the parent through DeleteTx.
//
// Assertions:
//   - DeleteTx returns ErrDeleteRequiresLeaf.
//   - Both parent and child rows remain stored.
func TestDeleteTxRejectsNonLeafTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-delete-non-leaf")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710001100, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710001110, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     parentTx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrDeleteRequiresLeaf)
	_, ok := txIDByHash(t, store, walletID, parentTx.TxHash())
	require.True(t, ok)
	_, ok = txIDByHash(t, store, walletID, childTx.TxHash())
	require.True(t, ok)
}

// TestDeleteTxRemovesParentWithFailedChild verifies that DeleteTx only treats
// still-active unmined children as leaf blockers.
//
// Scenario:
//   - One parent transaction still has one direct child row, but that child has
//     already been marked failed.
//
// Setup:
//   - Create one wallet-owned parent credit and one child that spends it.
//   - Mark the child failed to simulate an already-invalid branch.
//
// Action:
//   - Delete the parent through DeleteTx.
//
// Assertions:
//   - DeleteTx succeeds because the failed child is no longer part of the
//     active unmined graph.
//   - The parent row is removed.
func TestDeleteTxRemovesParentWithFailedChild(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-delete-parent-failed-child")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       parentTx,
		Received: time.Unix(1710001115, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710001120, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)
	setTxStatus(t, store, walletID, childTx.TxHash(), db.TxStatusFailed)

	err = store.DeleteTx(t.Context(), db.DeleteTxParams{
		WalletID: walletID,
		Txid:     parentTx.TxHash(),
	})
	require.NoError(t, err)

	_, ok := txIDByHash(t, store, walletID, parentTx.TxHash())
	require.False(t, ok)
}

// TestDisconnectBlockFailsCoinbaseDescendants verifies that DisconnectBlock
// marks every unmined descendant of a disconnected coinbase root as failed and
// excludes their retained input claims from current eligibility.
//
// Scenario:
//   - One confirmed coinbase credit has one unmined child spender and one
//     unmined grandchild spender beneath it.
//
// Setup:
//   - Create one wallet-owned coinbase output and confirm it in one block.
//   - Insert one child transaction that spends that output and creates one new
//     wallet-owned credit.
//   - Insert one grandchild that spends the child's wallet-owned output.
//
// Action:
//   - Disconnect the block that confirmed the coinbase root.
//
// Assertions:
//   - The disconnected coinbase root becomes orphaned.
//   - Both unmined descendants become failed.
//   - Failed descendants no longer reserve their parent outputs.
func TestDisconnectBlockFailsCoinbaseDescendants(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-rollback-coinbase-descendants")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	queries := store.Queries()

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	coinbaseTx := newCoinbaseTx(addr.ScriptPubKey)

	block := CreateBlockFixture(t, queries, walletID, 300)
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       coinbaseTx,
		Received: time.Unix(1710001200, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: coinbaseTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       childTx,
		Received: time.Unix(1710001210, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	grandchildTx := newRegularTx(
		[]wire.OutPoint{{Hash: childTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 3000, PkScript: []byte{0x51}}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       grandchildTx,
		Received: time.Unix(1710001220, 0),
		Status:   db.TxStatusPending,
	})
	require.NoError(t, err)

	require.Len(t, childSpendingTxIDs(t, store, walletID, coinbaseTx.TxHash()),
		1)
	require.Len(t, childSpendingTxIDs(t, store, walletID, childTx.TxHash()), 1)

	err = store.DisconnectBlock(
		t.Context(), walletID, block, nil,
		map[uint32]*chainhash.Hash{block.Height: nil},
	)
	require.NoError(t, err)

	coinbaseInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     coinbaseTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusOrphaned, coinbaseInfo.Status)
	require.Nil(t, coinbaseInfo.Block)

	childInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     childTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, childInfo.Status)
	require.Nil(t, childInfo.Block)

	grandchildInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     grandchildTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, grandchildInfo.Status)
	require.Nil(t, grandchildInfo.Block)

	require.Empty(
		t, childSpendingTxIDs(t, store, walletID, coinbaseTx.TxHash()),
	)
	require.Empty(t, childSpendingTxIDs(t, store, walletID, childTx.TxHash()))
}

// TestDisconnectBlockRewindsSyncToSuppliedSparseFork verifies DisconnectBlock
// rewinds wallet sync references to the caller-supplied sparse fork block
// instead of assuming height-1 exists in sparse block tables.
func TestDisconnectBlockRewindsSyncToSuppliedSparseFork(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletName := "wallet-rollback-sparse-sync"
	walletID := newWallet(t, store, walletName)

	forkBlock := CreateBlockFixture(t, queries, walletID, 5)
	rollbackBlock := CreateBlockFixture(t, queries, walletID, 10)

	err := store.UpdateWallet(t.Context(), db.UpdateWalletParams{
		WalletID: walletID,
		SyncedTo: &forkBlock,
	})
	require.NoError(t, err)

	err = store.UpdateWallet(t.Context(), db.UpdateWalletParams{
		WalletID: walletID,
		SyncedTo: &rollbackBlock,
	})
	require.NoError(t, err)

	err = store.DisconnectBlock(
		t.Context(), walletID, rollbackBlock, &forkBlock,
		map[uint32]*chainhash.Hash{rollbackBlock.Height: nil},
	)
	require.NoError(t, err)

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, forkBlock.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, forkBlock.Hash, walletInfo.SyncedTo.Hash)
}

// TestRewindWalletLeavesOtherWalletState verifies manual rescan rewind is
// wallet-scoped. It must detach only the selected wallet's confirmed
// transactions and sync tip, leaving another wallet that shares the same Store
// at the same block height untouched.
func TestRewindWalletLeavesOtherWalletState(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	const (
		walletAName = "wallet-rewind-scoped-a"
		walletBName = "wallet-rewind-scoped-b"
	)

	walletA := newWallet(t, store, walletAName)
	walletB := newWallet(t, store, walletBName)

	rewindBlock := db.Block{
		Hash:      chainhash.Hash{100},
		Height:    100,
		Timestamp: time.Unix(1710006100, 0),
	}
	tipBlock := db.Block{
		Hash:      chainhash.Hash{101},
		Height:    101,
		Timestamp: time.Unix(1710006110, 0),
	}

	// Pay wallet A's own address, so the rewind keeps txA as unmined
	// history. A rewound tx that neither creates nor spends a credit is
	// deleted instead, since the watch set cannot see it confirm again.
	createDerivedAccount(t, store, walletA, db.KeyScopeBIP0084, "default")
	addrA := newDerivedAddress(
		t, store, walletA, db.KeyScopeBIP0084, "default", false,
	)

	txA := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 1000, PkScript: addrA.ScriptPubKey}},
	)
	txB := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 2000}},
	)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletA,
		Transactions: []db.CreateTxParams{{
			WalletID: walletA,
			Tx:       txA,
			Received: time.Unix(1710006120, 0),
			Block:    &tipBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &tipBlock,
	})
	require.NoError(t, err)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletB,
		Transactions: []db.CreateTxParams{{
			WalletID: walletB,
			Tx:       txB,
			Received: time.Unix(1710006130, 0),
			Block:    &tipBlock,
			Status:   db.TxStatusPublished,
		}},
		SyncedTo: &tipBlock,
	})
	require.NoError(t, err)

	err = store.RewindWallet(t.Context(), db.RewindWalletParams{
		WalletID: walletA,
		Block:    rewindBlock,
	})
	require.NoError(t, err)

	infoA, err := store.GetWallet(t.Context(), walletAName)
	require.NoError(t, err)
	require.NotNil(t, infoA.SyncedTo)
	require.Equal(t, rewindBlock.Height, infoA.SyncedTo.Height)
	require.Equal(t, rewindBlock.Hash, infoA.SyncedTo.Hash)

	infoB, err := store.GetWallet(t.Context(), walletBName)
	require.NoError(t, err)
	require.NotNil(t, infoB.SyncedTo)
	require.Equal(t, tipBlock.Height, infoB.SyncedTo.Height)
	require.Equal(t, tipBlock.Hash, infoB.SyncedTo.Hash)

	confirmedA, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletA,
		StartHeight: tipBlock.Height,
		EndHeight:   tipBlock.Height,
	})
	require.NoError(t, err)
	require.Empty(t, confirmedA)

	unminedA, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletA,
		UnminedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, unminedA, 1)
	require.Equal(t, txA.TxHash(), unminedA[0].Hash)
	require.Nil(t, unminedA[0].Block)
	require.Equal(t, db.TxStatusPublished, unminedA[0].Status)

	confirmedB, err := store.ListTxns(t.Context(), db.ListTxnsQuery{
		WalletID:    walletB,
		StartHeight: tipBlock.Height,
		EndHeight:   tipBlock.Height,
	})
	require.NoError(t, err)
	require.Len(t, confirmedB, 1)
	require.Equal(t, txB.TxHash(), confirmedB[0].Hash)
	require.NotNil(t, confirmedB[0].Block)
	require.Equal(t, tipBlock.Height, confirmedB[0].Block.Height)
}

// TestRewindWalletKeepsCoinbaseSpends verifies a manual rewind below wallet
// coinbases keeps them confirmed and leaves their spends valid: an unmined
// spend stays as it is, and a confirmed spend becomes unmined like any other
// detached transaction. The rewind disconnects no block, so orphaning the
// coinbases would wrongly invalidate spends the network still accepts.
func TestRewindWalletKeepsCoinbaseSpends(t *testing.T) {
	t.Parallel()

	// Arrange: above the rewind point, confirm one wallet coinbase with an
	// unmined spend and another whose spend is confirmed in a later block.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-rewind-coinbase-spend")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	queries := store.Queries()
	rewindBlock := CreateBlockFixture(t, queries, walletID, 320)
	coinbaseBlock := CreateBlockFixture(t, queries, walletID, 321)
	minedCoinbaseBlock := CreateBlockFixture(t, queries, walletID, 322)
	minedSpendBlock := CreateBlockFixture(t, queries, walletID, 323)

	coinbaseTx := newCoinbaseTx(addr.ScriptPubKey)
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       coinbaseTx,
		Received: time.Unix(1710001600, 0),
		Block:    &coinbaseBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	coinbaseOutput := wire.OutPoint{Hash: coinbaseTx.TxHash(), Index: 0}
	spendTx := newRegularTx(
		[]wire.OutPoint{coinbaseOutput},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spendTx,
		Received: time.Unix(1710001610, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// A second address gives the second coinbase its own txid.
	minedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	minedCoinbaseTx := newCoinbaseTx(minedAddr.ScriptPubKey)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       minedCoinbaseTx,
		Received: time.Unix(1710001620, 0),
		Block:    &minedCoinbaseBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	minedCoinbaseOutput := wire.OutPoint{
		Hash: minedCoinbaseTx.TxHash(), Index: 0,
	}
	minedSpendTx := newRegularTx(
		[]wire.OutPoint{minedCoinbaseOutput},
		[]*wire.TxOut{{Value: 4500, PkScript: minedAddr.ScriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       minedSpendTx,
		Received: time.Unix(1710001630, 0),
		Block:    &minedSpendBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// Act: rewind the wallet below the coinbase blocks for a rescan.
	err = store.RewindWallet(t.Context(), db.RewindWalletParams{
		WalletID: walletID,
		Block:    rewindBlock,
	})
	require.NoError(t, err)

	// Assert: each coinbase keeps its block, each spend is published and
	// unmined, and each spend still owns its coinbase output.
	coinbaseInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     coinbaseTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, coinbaseInfo.Status)
	require.NotNil(t, coinbaseInfo.Block)
	require.Equal(t, coinbaseBlock.Height, coinbaseInfo.Block.Height)

	spendInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     spendTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, spendInfo.Status)
	require.Nil(t, spendInfo.Block)

	require.False(t, walletUtxoExists(t, store, walletID, coinbaseOutput))
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: spendTx.TxHash(), Index: 0,
	}))

	minedCoinbaseInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     minedCoinbaseTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, minedCoinbaseInfo.Status)
	require.NotNil(t, minedCoinbaseInfo.Block)
	require.Equal(
		t, minedCoinbaseBlock.Height, minedCoinbaseInfo.Block.Height,
	)

	minedSpendInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     minedSpendTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, minedSpendInfo.Status)
	require.Nil(t, minedSpendInfo.Block)

	require.False(
		t, walletUtxoExists(t, store, walletID, minedCoinbaseOutput),
	)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: minedSpendTx.TxHash(), Index: 0,
	}))
}

// TestCreateTxReconfirmsOrphanedCoinbase verifies that CreateTx can restore an
// orphaned coinbase row to confirmed history when the same coinbase hash later
// re-enters the best chain.
//
// Scenario:
//   - One wallet already stores one orphaned coinbase transaction after
//     rollback.
//
// Setup:
//   - Create and confirm one wallet-owned coinbase transaction.
//   - Roll back the confirming block so the coinbase becomes orphaned.
//   - Create one new confirming block for the same tx hash.
//
// Action:
//   - Call CreateTx again with the same coinbase transaction and new block.
//
// Assertions:
//   - The existing row becomes confirmed and published again.
//   - The wallet-owned coinbase output returns to the current UTXO set.
func TestCreateTxReconfirmsOrphanedCoinbase(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-reconfirm-orphaned-coinbase")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	queries := store.Queries()
	block := CreateBlockFixture(t, queries, walletID, 310)
	coinbaseTx := newCoinbaseTx(addr.ScriptPubKey)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       coinbaseTx,
		Received: time.Unix(1710001540, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.DisconnectBlock(
		t.Context(), walletID, block, nil,
		map[uint32]*chainhash.Hash{block.Height: nil},
	)
	require.NoError(t, err)

	orphanInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     coinbaseTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusOrphaned, orphanInfo.Status)
	require.Nil(t, orphanInfo.Block)

	newBlock := CreateBlockFixture(t, queries, walletID, 311)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       coinbaseTx,
		Received: time.Unix(1710001550, 0),
		Block:    &newBlock,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     coinbaseTx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, info.Status)
	require.NotNil(t, info.Block)
	require.Equal(t, newBlock.Height, info.Block.Height)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: coinbaseTx.TxHash(), Index: 0,
	}))
}

// TestGetUtxoReturnsCurrentWalletOutput verifies that GetUtxo returns a stored
// wallet-owned output created by an unmined transaction.
func TestGetUtxoReturnsCurrentWalletOutput(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-utxo")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 15000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710001400, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
	})

	require.NoError(t, err)
	require.Equal(t, tx.TxHash(), utxo.OutPoint.Hash)
	require.Equal(t, uint32(0), utxo.OutPoint.Index)
	require.Equal(t, btcutil.Amount(15000), utxo.Amount)
	require.Equal(t, db.UnminedHeight, utxo.Height)
}

// TestGetUtxoNotFound verifies that GetUtxo returns ErrUtxoNotFound when the
// requested outpoint is not part of the current wallet UTXO set.
func TestGetUtxoNotFound(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-utxo-missing")

	_, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: randomOutPoint(),
	})

	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestGetUtxoReflectsConfirmedAndPendingSpends verifies that both types
// of eligible spend remove the funding output and leave owned change visible.
func TestGetUtxoReflectsConfirmedAndPendingSpends(t *testing.T) {
	t.Parallel()

	// Arrange: Create two confirmed credits in block 100 while the wallet sync
	// tip is NULL so the initial point read observes SyncedHeight -1.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-utxo-spends")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	block100 := CreateBlockFixture(t, store.Queries(), walletID, 100)
	block101 := CreateBlockFixture(t, store.Queries(), walletID, 101)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 15000, PkScript: addr.ScriptPubKey},
			{Value: 25000, PkScript: addr.ScriptPubKey},
		},
	)
	err := store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: funding,
			Received: time.Unix(1710002000, 0), Block: &block100,
			Status:  db.TxStatusPublished,
			Credits: map[uint32]address.Address{0: nil, 1: nil},
		},
	)
	require.NoError(t, err)

	// Act: Read the confirmed credit before the wallet has synced any block.
	op0 := wire.OutPoint{Hash: funding.TxHash(), Index: 0}
	op1 := wire.OutPoint{Hash: funding.TxHash(), Index: 1}
	utxo, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{WalletID: walletID, OutPoint: op0},
	)

	// Assert: The point read reports the unsynced sentinel and mined height.
	require.NoError(t, err)
	require.Equal(t, int32(-1), utxo.SyncedHeight)
	require.Equal(t, uint32(100), utxo.Height)

	// Arrange: Advance the wallet synced tip to block 101.
	err = store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: walletID, SyncedTo: &block101,
		},
	)
	require.NoError(t, err)

	// Act: Re-read the confirmed credit after advancing the synced tip.
	utxo, err = store.GetUtxo(
		t.Context(), db.GetUtxoQuery{WalletID: walletID, OutPoint: op0},
	)

	// Assert: The point read now reports the synced tip height.
	require.NoError(t, err)
	require.Equal(t, int32(101), utxo.SyncedHeight)

	// Arrange: Spend op0 with an unconfirmed published transaction and
	// spend op1 in block 101.
	unconfSpend := newRegularTx(
		[]wire.OutPoint{op0},
		[]*wire.TxOut{{Value: 14000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: unconfSpend,
			Received: time.Unix(1710002010, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	confSpend := newRegularTx(
		[]wire.OutPoint{op1},
		[]*wire.TxOut{{Value: 24000, PkScript: []byte{txscript.OP_TRUE}}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: confSpend,
			Received: time.Unix(1710002020, 0), Block: &block101,
			Status: db.TxStatusPublished,
		},
	)
	require.NoError(t, err)

	// Act: Query the two spent outputs and the unconfirmed change.
	_, errUnconfSpent := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{WalletID: walletID, OutPoint: op0},
	)
	_, errConfSpent := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{WalletID: walletID, OutPoint: op1},
	)
	change, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: wire.OutPoint{Hash: unconfSpend.TxHash(), Index: 0},
		},
	)

	// Assert: Both spent outputs return ErrUtxoNotFound and the unconfirmed
	// change output returns the latest committed tip height.
	require.ErrorIs(t, errUnconfSpent, db.ErrUtxoNotFound)
	require.ErrorIs(t, errConfSpent, db.ErrUtxoNotFound)
	require.NoError(t, err)
	require.Equal(t, db.UnminedHeight, change.Height)
	require.Equal(t, int32(101), change.SyncedHeight)
}

// TestListUTXOsReturnsCurrentWalletOutputs verifies publication controls
// discovery while pending inputs reserve funding and permit explicit chaining.
func TestListUTXOsReturnsCurrentWalletOutputs(t *testing.T) {
	t.Parallel()

	// Arrange: Record two confirmed controls under one owned script so the
	// ordinary amount ordering and unrelated credit remain observable.
	store, reopen := newReopenableTestStore(t, mockDeriveFunc())
	walletID := newWallet(t, store, "wallet-list-utxos")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	txOne := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 15000, PkScript: addr.ScriptPubKey}},
	)

	txTwo := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 12000, PkScript: addr.ScriptPubKey}},
	)

	block := CreateBlockFixture(t, store.Queries(), walletID, 100)
	for _, tx := range []*wire.MsgTx{txOne, txTwo} {
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710001500, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		})
		require.NoError(t, err)
	}

	// Act: Discover the published controls before creating a local branch.
	// Assert: Listing preserves its existing amount order for visible credits.
	query := db.ListUtxosQuery{WalletID: walletID}
	utxos, err := store.ListUTXOs(t.Context(), query)
	require.NoError(t, err)
	require.Len(t, utxos, 2)
	require.Equal(t, txTwo.TxHash(), utxos[0].OutPoint.Hash)
	require.Equal(t, txOne.TxHash(), utxos[1].OutPoint.Hash)

	// Act: Modify the first result and append a byte that would corrupt
	// the adjacent script if the two slices shared writable capacity.
	utxos[0].PkScript[0] ^= 0xff
	utxos[0].PkScript = append(utxos[0].PkScript, ^addr.ScriptPubKey[0])
	original, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: utxos[0].OutPoint,
	})

	// Assert: The sibling and the Store still expose the owned script
	// recorded for both outputs, independent of the caller's edits.
	require.NoError(t, err)
	require.Equal(t, addr.ScriptPubKey, utxos[1].PkScript)
	require.Equal(t, addr.ScriptPubKey, original.PkScript)

	// Arrange: A pending parent spends the first control; its child names
	// that unpublished credit directly, without relying on discovery.
	funding := wire.OutPoint{Hash: txOne.TxHash()}
	parent := newRegularTx(
		[]wire.OutPoint{funding},
		[]*wire.TxOut{{Value: 14000, PkScript: addr.ScriptPubKey}},
	)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: parent.TxHash()}},
		[]*wire.TxOut{{Value: 13000, PkScript: addr.ScriptPubKey}},
	)

	// Act: Explicit recording accepts the pending ancestry, and point reads
	// expose each local credit before its child claims it.
	for _, tx := range []*wire.MsgTx{parent, child} {
		err = store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710001510, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		})
		require.NoError(t, err)
		_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
			WalletID: walletID,
			OutPoint: wire.OutPoint{Hash: tx.TxHash()},
		})
		require.NoError(t, err)
	}

	// Reopen before reading the prepared view. The new owner's first point
	// reads cover pending, confirmed and spent outputs before any listing.
	require.NoError(t, store.Close())
	store = reopen()
	pending, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: child.TxHash()},
	})
	require.NoError(t, err)
	require.Equal(t, db.UnminedHeight, pending.Height)
	confirmed, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: txTwo.TxHash()},
	})
	require.NoError(t, err)
	require.Equal(t, block.Height, confirmed.Height)
	_, fundingErr := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID, OutPoint: funding,
	})

	utxos, err = store.ListUTXOs(t.Context(), query)
	require.NoError(t, err)

	// Assert: Pending credits are hidden, but their recorded inputs still
	// reserve funding. The unrelated published control remains discoverable.
	require.ErrorIs(t, fundingErr, db.ErrUtxoNotFound)
	require.Len(t, utxos, 1)
	require.Equal(t, txTwo.TxHash(), utxos[0].OutPoint.Hash)

	// Act: Apply the same status patch used by wallet publication for an
	// existing Pending row, preserving its retained facts and credit IDs.
	for _, tx := range []*wire.MsgTx{parent, child} {
		err = store.UpdateTx(t.Context(), db.UpdateTxParams{
			WalletID: walletID,
			Txid:     tx.TxHash(),
			State: &db.UpdateTxState{
				Status: db.TxStatusPublished,
			},
		})
		require.NoError(t, err)
	}

	utxos, err = store.ListUTXOs(t.Context(), query)

	// Assert: Publication makes the unspent leaf visible without reviving
	// its already claimed parent or changing the unrelated credit's order.
	require.NoError(t, err)
	require.Len(t, utxos, 2)
	require.Equal(t, txTwo.TxHash(), utxos[0].OutPoint.Hash)
	require.Equal(t, child.TxHash(), utxos[1].OutPoint.Hash)
}

// TestUTXOEnrichmentFields verifies that ListUTXOs and GetUtxo populate the
// UtxoInfo enrichment fields (AccountName, AddrType, HasScript, IsLocked,
// KeyScope) from the backing account/address/lease joins. It pairs a positive
// case (an imported script address with an active lease) against a negative
// case (a derived address with neither a script nor a lease) so a regression in
// any join or row-to-UtxoInfo conversion fails the assertions.
func TestUTXOEnrichmentFields(t *testing.T) {
	t.Parallel()

	// Arrange: the signing parent hosts a raw script with no private key
	// and the existing local HD output, isolating per-output custody.
	store := NewTestStore(t)

	walletID := newWallet(t, store, "wallet-utxo-enrichment")

	const derivedName = "derived"

	scope := db.KeyScopeBIP0084

	// Imported script address: the encrypted script secret drives HasScript,
	// while the raw import stays accountless.
	importedScript := RandomBytes(32)
	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:        walletID,
			AddressType:     db.WitnessScript,
			PubKey:          RandomBytes(33),
			ScriptPubKey:    importedScript,
			EncryptedScript: RandomBytes(48),
		},
	)
	require.NoError(t, err)

	// Derived address: no script secret, so HasScript stays false.
	createDerivedAccount(t, store, walletID, scope, derivedName)
	derivedAddr := newDerivedAddress(
		t, store, walletID, scope, derivedName, false,
	)

	// Record one UTXO under each address.
	importedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 20000, PkScript: importedScript}},
	)
	derivedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 30000, PkScript: derivedAddr.ScriptPubKey}},
	)

	for _, tx := range []*wire.MsgTx{importedTx, derivedTx} {
		err = store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710002000, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		})
		require.NoError(t, err)
	}

	importedOutPoint := wire.OutPoint{Hash: importedTx.TxHash(), Index: 0}
	derivedOutPoint := wire.OutPoint{Hash: derivedTx.TxHash(), Index: 0}

	// Lease only the imported UTXO so IsLocked distinguishes the two rows.
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: importedOutPoint,
		ID:       db.LockID{1},
		Duration: 30 * time.Minute,
	})
	require.NoError(t, err)

	// Act: read enriched outputs using the existing wallet-wide UTXO query;
	// index by outpoint so custody checks do not depend on result ordering.
	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
	})
	require.NoError(t, err)
	require.Len(t, utxos, 2)

	byOutPoint := make(map[wire.OutPoint]db.UtxoInfo, len(utxos))
	for _, u := range utxos {
		byOutPoint[u.OutPoint] = u
	}

	// Assert: the accountless raw script has an explicit false override;
	// the local HD control keeps the parent's signing-mode default.
	imported, ok := byOutPoint[importedOutPoint]
	require.True(t, ok, "imported UTXO missing from ListUTXOs")
	require.Empty(t, imported.AccountName)
	require.Equal(t, db.WitnessScript, imported.AddrType)
	require.True(t, imported.HasScript)
	require.True(t, imported.IsLocked)
	require.Equal(t, db.KeyScope{}, imported.KeyScope)
	require.NotNil(t, imported.Spendable)
	require.False(t, *imported.Spendable)

	importedName := db.DefaultImportedAccountName
	filteredImported, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID:    walletID,
			Scope:       &scope,
			AccountName: &importedName,
		},
	)
	require.NoError(t, err)
	require.Empty(t, filteredImported)

	derived, ok := byOutPoint[derivedOutPoint]
	require.True(t, ok, "derived UTXO missing from ListUTXOs")
	require.Equal(t, derivedName, derived.AccountName)
	require.Equal(t, db.WitnessPubKey, derived.AddrType)
	require.False(t, derived.HasScript)
	require.False(t, derived.IsLocked)
	require.Equal(t, scope, derived.KeyScope)
	require.Nil(t, derived.Spendable)

	// Act: resolve the same raw output through the point query.
	// Assert: point enrichment must preserve the identical custody override.
	got, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: importedOutPoint,
	})
	require.NoError(t, err)
	require.Equal(t, db.WitnessScript, got.AddrType)
	require.True(t, got.HasScript)
	require.True(t, got.IsLocked)
	require.Equal(t, db.KeyScope{}, got.KeyScope)
	require.NotNil(t, got.Spendable)
	require.False(t, *got.Spendable)
}

// TestListUTXOsSyncedHeightAndFilters verifies that the Store returns the
// committed tip, excludes outputs claimed by confirmed or unconfirmed live
// spenders, and applies the requested confirmation range.
func TestListUTXOsSyncedHeightAndFilters(t *testing.T) {
	t.Parallel()

	// Arrange: Create three confirmed credits in block 100 and one unconfirmed
	// published credit before the wallet syncs any block.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-utxos-synced-filters")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	block100 := CreateBlockFixture(t, store.Queries(), walletID, 100)
	block101 := CreateBlockFixture(t, store.Queries(), walletID, 101)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 10000, PkScript: addr.ScriptPubKey},
			{Value: 20000, PkScript: addr.ScriptPubKey},
			{Value: 30000, PkScript: addr.ScriptPubKey},
		},
	)
	err := store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: funding,
			Received: time.Unix(1710002100, 0), Block: &block100,
			Status:  db.TxStatusPublished,
			Credits: map[uint32]address.Address{0: nil, 1: nil, 2: nil},
		},
	)
	require.NoError(t, err)

	unconf := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: unconf,
			Received: time.Unix(1710002105, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	// Act: List outputs while wallet_sync_states.synced_height is NULL.
	unsynced, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{WalletID: walletID},
	)

	// Assert: Every row carries the -1 unsynced height sentinel.
	require.NoError(t, err)
	require.Len(t, unsynced, 4)

	for _, u := range unsynced {
		require.Equal(t, int32(-1), u.SyncedHeight)
	}

	// Arrange: Advance the synced tip to block 101, spend output 1 via a
	// confirmed tx, and spend output 2 via an unconfirmed published tx.
	err = store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: walletID, SyncedTo: &block101,
		},
	)
	require.NoError(t, err)

	confSpend := newRegularTx(
		[]wire.OutPoint{{Hash: funding.TxHash(), Index: 1}},
		[]*wire.TxOut{{Value: 19000, PkScript: []byte{txscript.OP_TRUE}}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: confSpend,
			Received: time.Unix(1710002110, 0), Block: &block101,
			Status: db.TxStatusPublished,
		},
	)
	require.NoError(t, err)

	unconfSpend := newRegularTx(
		[]wire.OutPoint{{Hash: funding.TxHash(), Index: 2}},
		[]*wire.TxOut{{Value: 29000, PkScript: []byte{txscript.OP_TRUE}}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: unconfSpend,
			Received: time.Unix(1710002115, 0),
			Status:   db.TxStatusPublished,
		},
	)
	require.NoError(t, err)

	// Act: Query unfiltered, confirmed-only (2 confs), and zero-conf slices.
	all, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{WalletID: walletID},
	)
	require.NoError(t, err)

	twoConfs := int32(2)
	confOnly, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: walletID, MinConfs: &twoConfs, MaxConfs: &twoConfs,
		},
	)
	require.NoError(t, err)

	zeroConfs := int32(0)
	unconfOnly, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: walletID, MaxConfs: &zeroConfs,
		},
	)
	require.NoError(t, err)

	// Assert: Both spent outputs are excluded, synced tip height is populated,
	// amount ordering holds, and confirmation filters select exact subsets.
	require.Len(t, all, 2)
	require.Equal(t, unconf.TxHash(), all[0].OutPoint.Hash)
	require.Equal(t, funding.TxHash(), all[1].OutPoint.Hash)
	require.Equal(t, uint32(0), all[1].OutPoint.Index)
	require.Equal(t, int32(101), all[0].SyncedHeight)
	require.Equal(t, int32(101), all[1].SyncedHeight)

	require.Len(t, confOnly, 1)
	require.Equal(t, funding.TxHash(), confOnly[0].OutPoint.Hash)
	require.Equal(t, int32(101), confOnly[0].SyncedHeight)

	require.Len(t, unconfOnly, 1)
	require.Equal(t, unconf.TxHash(), unconfOnly[0].OutPoint.Hash)
	require.Equal(t, int32(101), unconfOnly[0].SyncedHeight)
}

// TestListUTXOsFiltersByAccount verifies that ListUTXOs applies the optional
// account filter without affecting the underlying wallet ownership checks.
func TestListUTXOsFiltersByAccount(t *testing.T) {
	t.Parallel()

	// Arrange: Fund derived default account zero and imported account one so
	// numeric filters prove only derived UTXOs are matched. Also fund a
	// coexisting imported account sharing slot zero.
	store := NewTestStore(t)
	walletID := newWatchOnlyWallet(t, store, "wallet-list-utxos-account")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	account := uint32(1)
	_, err := store.CreateImportedAccount(t.Context(),
		db.CreateImportedAccountParams{
			WalletID:      walletID,
			Scope:         db.KeyScopeBIP0084,
			Name:          "savings",
			AccountNumber: &account,
			PublicKey:     RandomBytes(33),
		},
	)
	require.NoError(t, err)

	zero := uint32(0)
	_, err = store.CreateImportedAccount(t.Context(),
		db.CreateImportedAccountParams{
			WalletID:      walletID,
			Scope:         db.KeyScopeBIP0084,
			Name:          "coexisting-zero",
			AccountNumber: &zero,
			PublicKey:     RandomBytes(33),
		},
	)
	require.NoError(t, err)

	defaultAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	savingsAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "savings", false,
	)
	coexistingAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "coexisting-zero", false,
	)

	txDefault := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 16000, PkScript: defaultAddr.ScriptPubKey}},
	)
	txSavings := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 17000, PkScript: savingsAddr.ScriptPubKey}},
	)
	txCoexisting := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 18000, PkScript: coexistingAddr.ScriptPubKey}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txDefault,
		Received: time.Unix(1710001600, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txSavings,
		Received: time.Unix(1710001610, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txCoexisting,
		Received: time.Unix(1710001620, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	scope := db.KeyScopeBIP0084
	savingsName := "savings"

	// Act: Query UTXOs by imported-only number one, by shared number zero, and
	// by imported account name.
	importedOnlyUtxos, errNumImported := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: walletID,
			Scope:    &scope,
			Account:  &account,
		},
	)
	sharedZeroUtxos, errNumShared := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: walletID,
			Scope:    &scope,
			Account:  &zero,
		},
	)
	savingsUtxos, errNameSavings := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID:    walletID,
			Scope:       &scope,
			AccountName: &savingsName,
		},
	)

	// Assert: Numeric UTXO filters ignore imported outputs in both isolated
	// and coexisting slots, whereas name queries select the imported account.
	require.NoError(t, errNumImported)
	require.Empty(t, importedOnlyUtxos)
	require.NoError(t, errNumShared)
	require.Len(t, sharedZeroUtxos, 1)
	require.Equal(t, txDefault.TxHash(), sharedZeroUtxos[0].OutPoint.Hash)
	require.Equal(t, "default", sharedZeroUtxos[0].AccountName)
	require.NoError(t, errNameSavings)
	require.Len(t, savingsUtxos, 1)
	require.Equal(t, txSavings.TxHash(), savingsUtxos[0].OutPoint.Hash)
	require.Equal(t, account, *savingsAddr.AccountNumber)
	require.True(t, savingsAddr.IsImported)
}

// TestAccountNumberFiltersExcludeImportedAccounts verifies that numeric account
// filters do not match numberless imports or permit assigning them a number
// after creation.
func TestAccountNumberFiltersExcludeImportedAccounts(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	dbConn := store.DB()
	walletID := newWatchOnlyWallet(
		t, store, "wallet-utxo-imported-account-number",
	)

	accountName := hardwareAccountName
	CreateImportedAccount(
		t, store, walletID, db.KeyScopeBIP0084, accountName, true,
	)

	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	accountID := GetAccountID(t, queries, scopeID, accountName)
	scriptPubKey := RandomBytes(22)
	err := createDerivedAddressRaw(
		t, queries, walletID, accountID, 0, 0, scriptPubKey,
	)
	require.NoError(t, err)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 19000, PkScript: scriptPubKey}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710001650, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	accountNumber := uint32(7)
	err = updateAccountNumberRaw(t, dbConn, accountID, accountNumber)
	require.Error(t, err)
	requireDriverConstraintError(t, err)

	unfiltered, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
	})
	require.NoError(t, err)
	require.Len(t, unfiltered, 1)
	require.Equal(t, tx.TxHash(), unfiltered[0].OutPoint.Hash)

	scope := db.KeyScopeBIP0084
	filtered, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
		Scope:    &scope,
		Account:  &accountNumber,
	})
	require.NoError(t, err)
	require.Empty(t, filtered)

	balance, err := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
		Scope:    &scope,
		Account:  &accountNumber,
	})
	require.NoError(t, err)
	require.Zero(t, balance.Total)
}

// TestUtxoRefreshRejectsMalformedDerivedAddress verifies that a malformed
// credit cannot enter a rebuilt view. Balance still excludes that stored row.
func TestUtxoRefreshRejectsMalformedDerivedAddress(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-utxo-malformed-address")
	accountName := defaultAccountName
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, accountName)

	goodAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, accountName, false,
	)
	// Arrange valid credits before using raw SQL to simulate stored damage.
	badAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, accountName, false,
	)
	badScript := badAddr.ScriptPubKey

	goodTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 41000, PkScript: goodAddr.ScriptPubKey}},
	)
	badTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 42000, PkScript: badScript}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       goodTx,
		Received: time.Unix(1710001660, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       badTx,
		Received: time.Unix(1710001670, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// Remove the subtype fixture row after committing its credit. Use an
	// unrelated incoming transaction to trigger the next complete reload.
	_, err = store.DB().ExecContext(t.Context(),
		"DELETE FROM derived_addresses WHERE address_id = $1",
		int64(badAddr.ID),
	)
	require.NoError(t, err)

	incoming := newRegularTx(
		[]wire.OutPoint{randomOutPoint()}, goodTx.TxOut,
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       incoming,
		Received: time.Unix(1710001680, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})

	// The failed refresh must roll back the unrelated incoming transaction.
	// Balance still excludes the malformed credit that was already stored.
	require.ErrorContains(t, err, "address subtype invariant violated")
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     incoming.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)

	balance, err := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
	})
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(41000), balance.Total)
	require.Zero(t, balance.Locked)
}

// TestListUTXOsFiltersByAccountName verifies that ListUTXOs filters by the
// paired (Scope, AccountName) combination. Account names are unique only
// within a scope, so the Scope is required alongside AccountName.
func TestListUTXOsFiltersByAccountName(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(
		t, store, "wallet-list-utxos-account-name",
	)
	createDerivedAccount(
		t, store, walletID, db.KeyScopeBIP0084, "default",
	)
	createDerivedAccount(
		t, store, walletID, db.KeyScopeBIP0084, "savings",
	)

	defaultAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	savingsAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "savings", false,
	)

	txDefault := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 22000, PkScript: defaultAddr.ScriptPubKey},
		},
	)
	txSavings := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 23000, PkScript: savingsAddr.ScriptPubKey},
		},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txDefault,
		Received: time.Unix(1710001700, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txSavings,
		Received: time.Unix(1710001710, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	scope := db.KeyScopeBIP0084
	name := "savings"
	utxos, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    walletID,
		Scope:       &scope,
		AccountName: &name,
	})

	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, txSavings.TxHash(), utxos[0].OutPoint.Hash)

	// Rename the credited account through the Store, then use the new name
	// in the scoped listing, which reads the updated account metadata.
	newName := "renamed savings"
	require.NoError(t, store.RenameAccount(t.Context(), db.RenameAccountParams{
		WalletID: walletID,
		Scope:    scope,
		OldName:  name,
		NewName:  newName,
	}))
	utxos, err = store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    walletID,
		Scope:       &scope,
		AccountName: &newName,
	})
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, txSavings.TxHash(), utxos[0].OutPoint.Hash)
}

// TestListUTXOsRejectsAccountWithoutScope verifies that the
// ListUtxosQuery validator rejects a numeric account filter that arrives
// without the matching key scope. Account numbers are allocated per scope,
// so a number-only filter would silently mix outputs across scopes.
func TestListUTXOsRejectsAccountWithoutScope(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(
		t, store, "wallet-list-utxos-account-without-scope",
	)

	account := uint32(0)
	_, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID: walletID,
		Account:  &account,
	})

	require.ErrorIs(
		t, err, db.ErrListUtxosQueryAccountWithoutScope,
	)
}

// TestListUTXOsRejectsNameWithoutScope verifies that AccountName-only
// filters are rejected for the same scope-uniqueness reason that
// BalanceParams enforces.
func TestListUTXOsRejectsNameWithoutScope(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(
		t, store, "wallet-list-utxos-name-without-scope",
	)

	name := defaultAccountName
	_, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    walletID,
		AccountName: &name,
	})

	require.ErrorIs(
		t, err, db.ErrListUtxosQueryNameWithoutScope,
	)
}

// TestListUTXOsRejectsAccountAndName verifies that callers cannot pass
// both Account and AccountName: those fields are mutually exclusive
// disambiguation handles.
func TestListUTXOsRejectsAccountAndName(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(
		t, store, "wallet-list-utxos-account-and-name",
	)

	scope := db.KeyScopeBIP0084
	account := uint32(0)
	name := defaultAccountName
	_, err := store.ListUTXOs(t.Context(), db.ListUtxosQuery{
		WalletID:    walletID,
		Scope:       &scope,
		Account:     &account,
		AccountName: &name,
	})

	require.ErrorIs(
		t, err, db.ErrListUtxosQueryAccountAndName,
	)
}

// TestLeaseOutputLocksCurrentUtxo verifies that LeaseOutput returns the active
// lease metadata for a current wallet-owned output.
func TestLeaseOutputLocksCurrentUtxo(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-lease-output")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 18000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710001700, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	lease, err := store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		ID:       db.LockID{1},
		Duration: 30 * time.Minute,
	})

	require.NoError(t, err)
	require.Equal(t, tx.TxHash(), lease.OutPoint.Hash)
	require.Equal(t, uint32(0), lease.OutPoint.Index)
	require.Equal(t, db.LockID{1}, lease.LockID)
	require.True(t, lease.Expiration.After(time.Now().UTC()))
}

// TestLeaseOutputRejectsAlreadyLeasedUtxo verifies that LeaseOutput reports
// ErrOutputAlreadyLeased when another active lock already owns the same output.
func TestLeaseOutputRejectsAlreadyLeasedUtxo(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-lease-output-conflict")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 19000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710001710, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		ID:       db.LockID{1},
		Duration: 30 * time.Minute,
	})
	require.NoError(t, err)

	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		ID:       db.LockID{2},
		Duration: 30 * time.Minute,
	})
	require.ErrorIs(t, err, db.ErrOutputAlreadyLeased)
}

// TestLeaseOutputRejectsNonPositiveDuration verifies that LeaseOutput rejects a
// non-positive duration before it attempts any lease write.
func TestLeaseOutputRejectsNonPositiveDuration(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-lease-output-duration")

	_, err := store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		OutPoint: randomOutPoint(),
		ID:       db.LockID{3},
		Duration: 0,
	})

	require.ErrorIs(t, err, db.ErrInvalidParam)
}

// TestReleaseOutputUnlocksMatchingLease verifies that ReleaseOutput removes the
// active lease when the caller presents the matching lock ID.
func TestReleaseOutputUnlocksMatchingLease(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-release-output")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 20000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710001900, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	leaseID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)

	err = store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
	})

	require.NoError(t, err)

	otherID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       otherID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)
}

// TestReleaseOutputRejectsWrongLockID verifies that ReleaseOutput reports the
// public unlock error when another active lock still owns the output.
func TestReleaseOutputRejectsWrongLockID(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-release-conflict")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 21000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710002000, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	leaseID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)

	wrongID := RandomHash()
	err = store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		WalletID: walletID,
		ID:       wrongID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
	})

	require.ErrorIs(t, err, db.ErrOutputUnlockNotAllowed)
}

// TestListLeasedOutputsReturnsActiveLeases verifies that ListLeasedOutputs
// returns the currently active wallet lease set.
func TestListLeasedOutputsReturnsActiveLeases(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-leases")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 22000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710002100, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	leaseID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)

	leases, err := store.ListLeasedOutputs(t.Context(), walletID)

	require.NoError(t, err)
	require.Len(t, leases, 1)
	require.Equal(t, tx.TxHash(), leases[0].OutPoint.Hash)
	require.Equal(t, db.LockID(leaseID), leases[0].LockID)
}

// TestListLeasedOutputsExcludesReleasedLease verifies that ListLeasedOutputs
// reflects a successful release immediately.
func TestListLeasedOutputsExcludesReleasedLease(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-leases-after-release")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 23000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710002200, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	leaseID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)

	err = store.ReleaseOutput(t.Context(), db.ReleaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: tx.TxHash(), Index: 0},
	})
	require.NoError(t, err)

	leases, err := store.ListLeasedOutputs(t.Context(), walletID)

	require.NoError(t, err)
	require.Empty(t, leases)
}

// TestBalanceReturnsTotalAndLocked verifies that Balance returns the filtered
// total UTXO value together with the locked subset covered by active leases.
func TestBalanceReturnsTotalAndLocked(t *testing.T) {
	t.Parallel()

	// Arrange: Keep ordinary unconfirmed funds and a lease, then add two
	// incompatible change branches and a child whose values cannot be summed.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-balance")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	txOne := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 24000, PkScript: addr.ScriptPubKey}},
	)
	txTwo := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 26000, PkScript: addr.ScriptPubKey}},
	)

	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txOne,
		Received: time.Unix(1710002300, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       txTwo,
		Received: time.Unix(1710002310, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	shared := randomOutPoint()
	a := newRegularTx(
		[]wire.OutPoint{shared}, []*wire.TxOut{
			{Value: 6000, PkScript: addr.ScriptPubKey},
		},
	)
	b := a.Copy()
	b.TxOut[0].Value = 5000

	child := newRegularTx(
		[]wire.OutPoint{{Hash: a.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: addr.ScriptPubKey}},
	)
	for _, tx := range []*wire.MsgTx{a, b, child} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status:  db.TxStatusPending,
					Credits: map[uint32]address.Address{0: nil},
				},
			),
		)
	}

	leaseID := RandomHash()
	_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
		WalletID: walletID,
		ID:       leaseID,
		OutPoint: wire.OutPoint{Hash: txOne.TxHash(), Index: 0},
		Duration: time.Minute,
	})
	require.NoError(t, err)

	// Act: Read wallet and both account aggregate paths over the same history.
	balance, err := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
	})
	require.NoError(t, err)

	// Assert: Ordinary funds and their locked subset survive, while the
	// incompatible 9,000 sats of child/sibling change never enter safe sums.
	require.Equal(t, btcutil.Amount(50000), balance.Total)
	require.Equal(t, btcutil.Amount(24000), balance.Locked)

	account, err := store.GetAccount(
		t.Context(), db.GetAccountQuery{
			WalletID: walletID, Scope: db.KeyScopeBIP0084,
			AccountNumber: addr.AccountNumber,
		},
	)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(50000), account.UnconfirmedBalance)
	accounts, err := store.ListAccounts(
		t.Context(), db.ListAccountsQuery{
			WalletID: walletID,
		},
	)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	require.Equal(t, btcutil.Amount(50000), accounts[0].UnconfirmedBalance)
}

// TestBalanceNameFilterDisambiguatesImportedXpub verifies that the account-name
// balance filter isolates imported-xpub child rows even though the imported
// account does not expose a wallet-derived account number.
func TestBalanceNameFilterDisambiguatesImportedXpub(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWatchOnlyWallet(
		t, store, "wallet-balance-name-filter",
	)

	const (
		derivedName  = defaultAccountName
		importedName = hardwareAccountName
	)

	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, derivedName)

	zero := uint32(0)
	_, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:      walletID,
			Name:          importedName,
			Scope:         db.KeyScopeBIP0084,
			AccountNumber: &zero,
			PublicKey:     RandomBytes(33),
		},
	)
	require.NoError(t, err)

	derivedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, derivedName, false,
	)
	importedScript := RandomBytes(22)
	scopeID := GetKeyScopeID(t, queries, walletID, db.KeyScopeBIP0084)
	importedAccountID := GetAccountID(t, queries, scopeID, importedName)
	err = createDerivedAddressRaw(
		t, queries, walletID, importedAccountID, 0, 0,
		importedScript,
	)
	require.NoError(t, err)

	block := CreateBlockFixture(t, queries, walletID, 280)
	derivedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 11000, PkScript: derivedAddr.ScriptPubKey}},
	)
	importedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 22000, PkScript: importedScript}},
	)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       derivedTx,
		Received: time.Unix(1710002320, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       importedTx,
		Received: time.Unix(1710002330, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	scope := db.KeyScopeBIP0084
	importedBalanceName := importedName
	derivedBalanceName := derivedName

	// Act: Query balance by imported account name, by derived account name, and
	// by shared numeric account slot zero.
	importedBalance, errImp := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
		Scope:    &scope,
		Name:     &importedBalanceName,
	})
	derivedBalance, errDer := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
		Scope:    &scope,
		Name:     &derivedBalanceName,
	})
	numericZeroBalance, errNum := store.Balance(t.Context(), db.BalanceParams{
		WalletID: walletID,
		Scope:    &scope,
		Account:  &zero,
	})

	// Assert: Name filters disambiguate coexisting accounts, while the numeric
	// filter on shared slot zero returns only the derived account's balance.
	require.NoError(t, errImp)
	require.Equal(t, btcutil.Amount(22000), importedBalance.Total)
	require.NoError(t, errDer)
	require.Equal(t, btcutil.Amount(11000), derivedBalance.Total)
	require.NoError(t, errNum)
	require.Equal(t, btcutil.Amount(11000), numericZeroBalance.Total)
}

// newCoinbaseTx builds a simple coinbase fixture transaction.
func newCoinbaseTx(pkScript []byte) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)}})
	tx.AddTxOut(&wire.TxOut{Value: 5000, PkScript: pkScript})

	return tx
}

// newRegularTx builds a simple fixture transaction with the provided inputs and
// outputs.
func newRegularTx(inputs []wire.OutPoint, outputs []*wire.TxOut) *wire.MsgTx {
	tx := wire.NewMsgTx(2)

	for _, prevOut := range inputs {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: prevOut})
	}

	for _, txOut := range outputs {
		tx.AddTxOut(txOut)
	}

	return tx
}

// randomOutPoint returns one fixture outpoint backed by a random hash.
func randomOutPoint() wire.OutPoint {
	return wire.OutPoint{Hash: RandomHash(), Index: 0}
}

// newMultisigScript builds a 1-of-2 bare-multisig output script and returns the
// first member's pubkey address, that member's own P2PK script, and the full
// multisig output script. The member script is what PayToAddrScript(memberAddr)
// yields and is what a wallet would register as an address; the multisig script
// is the on-chain output script, which is never a wallet address by itself.
func newMultisigScript(t *testing.T) (*address.AddressPubKey, []byte, []byte) {
	t.Helper()

	firstKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	secondKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	memberAddr, err := address.NewAddressPubKey(
		firstKey.PubKey().SerializeCompressed(),
		&chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	memberScript, err := txscript.PayToAddrScript(memberAddr)
	require.NoError(t, err)

	builder := txscript.NewScriptBuilder()
	builder.AddInt64(1)
	builder.AddData(firstKey.PubKey().SerializeCompressed())
	builder.AddData(secondKey.PubKey().SerializeCompressed())
	builder.AddInt64(2)
	builder.AddOp(txscript.OP_CHECKMULTISIG)

	multiSigScript, err := builder.Script()
	require.NoError(t, err)

	return memberAddr, memberScript, multiSigScript
}

// txHashes returns transaction hashes in result order.
func txHashes(infos []db.TxInfo) []chainhash.Hash {
	hashes := make([]chainhash.Hash, 0, len(infos))
	for _, info := range infos {
		hashes = append(hashes, info.Hash)
	}

	return hashes
}

// txDetailHashes returns transaction-detail hashes in result order.
func txDetailHashes(infos []db.TxDetailInfo) []chainhash.Hash {
	hashes := make([]chainhash.Hash, 0, len(infos))
	for _, info := range infos {
		hashes = append(hashes, info.Hash)
	}

	return hashes
}

// TestListOutputsToWatchBareMultisigUsesOutputScript verifies that the recovery
// watch set reports the actual on-chain output script for a bare-multisig
// output the wallet partly owns, rather than the member address's own script.
//
// A bare-multisig output is credited to one of its member pubkey addresses, so
// the stored UTXO resolves to that member address. The member's own script
// (PayToAddrScript) differs from the full multisig output script. A rescan must
// watch the output script the chain actually carries, so ListOutputsToWatch
// must derive the watch script from the funding transaction's
// TxOut[output_index].PkScript, not from the credited address row. This locks
// in parity with the kvdb backend, whose credit walk records the on-chain
// output script.
//
// Without the fix, the query returns addresses.script_pub_key (the member's
// P2PK script), so the rescan would watch a script the multisig output never
// pays, and a recovered spend would be missed.
func TestListOutputsToWatchBareMultisigUsesOutputScript(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	// A script-only import (no private key) requires a watch-only wallet per
	// the ADR 0012 spendable-wallet invariant.
	walletID := newWatchOnlyWallet(t, store, "wallet-watch-bare-multisig")

	// memberScript is the member's own P2PK script (registered as the wallet
	// address); multiSigScript is the full on-chain output script, which is
	// never registered as an address.
	memberAddr, memberScript, multiSigScript := newMultisigScript(t)
	require.NotEqual(t, memberScript, multiSigScript)

	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:        walletID,
			AddressType:     db.RawPubKey,
			PubKey:          memberAddr.ScriptAddress(),
			ScriptPubKey:    memberScript,
			EncryptedScript: RandomBytes(48),
		},
	)
	require.NoError(t, err)

	// The funding transaction pays the bare-multisig output; Credits[0]
	// carries the resolved member address exactly as the publisher supplies
	// it after filtering ownership by the member script.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: multiSigScript}},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004500, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: memberAddr},
	})
	require.NoError(t, err)

	utxos, err := store.ListOutputsToWatch(t.Context(), walletID)
	require.NoError(t, err)

	// The unmined funding transaction's foreign input is watched beside
	// the credit, so index the result by outpoint.
	scripts := make(map[wire.OutPoint][]byte, len(utxos))
	for _, utxo := range utxos {
		scripts[utxo.OutPoint] = utxo.PkScript
	}

	require.Len(t, scripts, 2)

	outPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
	require.Contains(t, scripts, tx.TxIn[0].PreviousOutPoint)
	require.Contains(t, scripts, outPoint)

	// The watch script must be the on-chain multisig output script, not the
	// member address's own script that the UTXO row resolves to.
	require.Equal(t, multiSigScript, scripts[outPoint])
	require.NotEqual(t, memberScript, scripts[outPoint])

	// LoadWatchSet must return the same on-chain multisig output script so
	// live Neutrino spend watches match compact block filters, beside the
	// unmined transaction's scriptless foreign input.
	watches, err := store.LoadWatchSet(t.Context(), walletID)
	require.NoError(t, err)
	require.ElementsMatch(t, []db.WatchedOutput{
		{OutPoint: outPoint, PkScript: multiSigScript},
		{OutPoint: tx.TxIn[0].PreviousOutPoint},
	}, watches.Outputs)
}

// TestListOutputsToWatchExcludesNoChainSync verifies recovery keeps eligible
// credits while omitting outputs owned by accounts that opt out of chain sync.
// LoadWatchSet must also exclude those accounts' receiving addresses.
func TestListOutputsToWatchExcludesNoChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: Persist one credit for each flag value in the existing SQL
	// harness, so the watch read must select by the credited account's policy.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-watch-no-chain-sync")

	outputs := make([]*wire.TxOut, 0, 2)
	for _, account := range []struct {
		name        string
		noChainSync bool
	}{
		{
			name:        "eligible",
			noChainSync: false,
		},
		{
			name:        "excluded",
			noChainSync: true,
		},
	} {
		_, err := store.CreateDerivedAccount(
			t.Context(), db.CreateDerivedAccountParams{
				WalletID:    walletID,
				Scope:       db.KeyScopeBIP0084,
				Name:        account.name,
				NoChainSync: account.noChainSync,
			}, SpendableDeriveFn(),
		)
		require.NoError(t, err)

		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, account.name, false,
		)
		outputs = append(outputs, wire.NewTxOut(5000, addr.ScriptPubKey))
	}

	// Explicit transaction ingestion records both credits; the recovery query
	// must exclude the opted-out credit even though it exists in the wallet.
	tx := newRegularTx([]wire.OutPoint{randomOutPoint()}, outputs)
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004500, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil, 1: nil},
	})
	require.NoError(t, err)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 1,
	}))

	// Both reads should retain only the first credit, beside the unmined
	// transaction's foreign input. The combined read also returns that
	// credit's address script.
	expectedPoint := wire.OutPoint{
		Hash:  tx.TxHash(),
		Index: 0,
	}
	expectedPoints := []wire.OutPoint{
		expectedPoint, tx.TxIn[0].PreviousOutPoint,
	}

	t.Run("ListOutputsToWatch", func(t *testing.T) {
		// Act: Read recovery outputs after both account credits are stored.
		utxos, err := store.ListOutputsToWatch(t.Context(), walletID)
		require.NoError(t, err)

		// Assert: The recovery list retains only the eligible credit
		// and the foreign input.
		points := make([]wire.OutPoint, 0, len(utxos))
		for _, utxo := range utxos {
			points = append(points, utxo.OutPoint)
		}

		require.ElementsMatch(t, expectedPoints, points)
	})

	t.Run("LoadWatchSet", func(t *testing.T) {
		// Act: Read the combined set to observe account opt-out
		// in both receiving scripts and spend watches.
		watches, err := store.LoadWatchSet(t.Context(), walletID)
		require.NoError(t, err)

		// Assert: Only the eligible account's script and outpoint
		// survive the combined read, and the outpoint carries the
		// script it pays so Neutrino can watch its spend.
		require.Equal(t, [][]byte{outputs[0].PkScript}, watches.AddressScripts)
		require.ElementsMatch(t, []db.WatchedOutput{
			{OutPoint: expectedPoint, PkScript: outputs[0].PkScript},
			{OutPoint: tx.TxIn[0].PreviousOutPoint},
		}, watches.Outputs)
	})
}

// TestWatchReadsExcludeNoChainSyncOnlyForeignInput verifies that an unmined tx
// credited exclusively to a NoChainSync account does not seed the owned branch
// or leak its foreign inputs into LoadWatchSet or ListOutputsToWatch.
func TestWatchReadsExcludeNoChainSyncOnlyForeignInput(t *testing.T) {
	t.Parallel()

	// Arrange: Create only a NoChainSync account and record an unmined tx
	// spending a foreign outpoint and crediting that excluded account.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-watch-no-chain-sync-only")

	_, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID:    walletID,
			Scope:       db.KeyScopeBIP0084,
			Name:        "excluded",
			NoChainSync: true,
		}, SpendableDeriveFn(),
	)
	require.NoError(t, err)

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "excluded", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{wire.NewTxOut(5000, addr.ScriptPubKey)},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710004500, 0),
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	// Act: Read both the live watch set and the recovery outputs list.
	watches, err := store.LoadWatchSet(t.Context(), walletID)
	require.NoError(t, err)

	utxos, err := store.ListOutputsToWatch(t.Context(), walletID)
	require.NoError(t, err)

	// Assert: Neither watch read includes the opted-out credit or its
	// foreign input.
	require.Empty(t, watches.AddressScripts)
	require.Empty(t, watches.Outputs)
	require.Empty(t, utxos)
}

// TestLoadWatchSetExcludesIneligibleOutputs verifies that a confirmed
// input claim and failed funding ancestry each end an outpoint watch.
func TestLoadWatchSetExcludesIneligibleOutputs(t *testing.T) {
	t.Parallel()

	// Arrange: Use two credits in the same funding transaction. Save the
	// credited script so a separate branch can pay the same wallet.
	store := NewTestStore(t)
	walletID, funding := newLeaseSetFixture(
		t, store, "wallet-watch-exclusions", 2,
	)
	credit, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: funding[0],
	})
	require.NoError(t, err)

	// Only the second credit has a confirmed claim. Keep the first as the
	// eligible outpoint that the read must still return.
	block := CreateBlockFixture(t, store.Queries(), walletID, 300)
	spend := newRegularTx(
		[]wire.OutPoint{funding[1]},
		[]*wire.TxOut{wire.NewTxOut(5_000, []byte{txscript.OP_TRUE})},
	)
	received := time.Unix(1710004500, 0)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spend,
		Received: received,
		Block:    &block,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)

	// Give the descendant a wallet credit before marking its ancestor
	// failed. Changing only the ancestor isolates persisted eligibility
	// from the cascading invalidation performed by transaction writes.
	// The store deletes unanchored foreign unmined rows, so the owned
	// child is recorded first to keep the credit-less ancestor anchored.
	ancestor := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{wire.NewTxOut(7_000, []byte{txscript.OP_TRUE})},
	)
	child := newRegularTx(
		[]wire.OutPoint{{Hash: ancestor.TxHash(), Index: 0}},
		[]*wire.TxOut{wire.NewTxOut(6_000, credit.PkScript)},
	)
	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       child,
		Received: received,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       ancestor,
		Received: received,
		Status:   db.TxStatusPublished,
	})
	require.NoError(t, err)
	setTxStatus(t, store, walletID, ancestor.TxHash(), db.TxStatusFailed)

	// The fixture's funding transaction is still unmined, so its foreign
	// input stays watched. The failed ancestor and its ineligible child are
	// not live claimants, so neither of their inputs is watched.
	fundingInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     funding[0].Hash,
	})
	require.NoError(t, err)

	var fundingTx wire.MsgTx

	err = fundingTx.Deserialize(bytes.NewReader(fundingInfo.SerializedTx))
	require.NoError(t, err)

	// Act: Read the combined watch set after both exclusions are persisted.
	watches, err := store.LoadWatchSet(t.Context(), walletID)
	require.NoError(t, err)

	// Assert: The exact result detects either unexpected outpoint and also
	// ensures that the eligible sibling credit stays watched.
	require.ElementsMatch(t, []db.WatchedOutput{
		{OutPoint: funding[0], PkScript: credit.PkScript},
		{OutPoint: fundingTx.TxIn[0].PreviousOutPoint},
	}, watches.Outputs)

	// Assert: The recovery read applies the same credit eligibility. Its
	// credit arm filters unmined creators separately from LoadWatchSet, so
	// check it directly for the ineligible child and the eligible sibling.
	utxos, err := store.ListOutputsToWatch(t.Context(), walletID)
	require.NoError(t, err)

	recoveryPoints := make([]wire.OutPoint, 0, len(utxos))
	for _, utxo := range utxos {
		recoveryPoints = append(recoveryPoints, utxo.OutPoint)
	}

	childPoint := wire.OutPoint{Hash: child.TxHash(), Index: 0}
	require.NotContains(t, recoveryPoints, childPoint)
	require.Contains(t, recoveryPoints, funding[0])
}

// TestApplyTxBatchChildBeforeParent checks that caller order does not change
// recorded input relationships: after a child-first batch, its parent output
// is spent and the child's owned output is available. Retained input lookup
// must find the spend even though the parent and child arrived in one batch.
func TestApplyTxBatchChildBeforeParent(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-tx-batch-child-first")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	parentAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	childAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	// The parent spends an external input and credits the wallet at output 0.
	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: parentAddr.ScriptPubKey}},
	)

	// The child spends the parent's wallet-owned output and credits the wallet
	// at its own output 0.
	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 6000, PkScript: childAddr.ScriptPubKey}},
	)

	// Act: Submit the child before its parent so the batch records both
	// transactions and derives the claimed credit from retained inputs.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       childTx,
				Received: time.Unix(1710000180, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
			{
				WalletID: walletID,
				Tx:       parentTx,
				Received: time.Unix(1710000181, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
		},
	})
	require.NoError(t, err)

	// Both transactions are recorded.
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     parentTx.TxHash(),
	})
	require.NoError(t, err)
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     childTx.TxHash(),
	})
	require.NoError(t, err)

	// The child's own credit is recorded as a wallet UTXO.
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: childTx.TxHash(), Index: 0,
	}))

	// The retained child input reserves the parent credit after a child-first
	// submission, independently of when the wallet discovers that credit.
	require.True(t, walletUtxoSpent(t, store, walletID, wire.OutPoint{
		Hash: parentTx.TxHash(), Index: 0,
	}))

	// Verify the point read reflects both changes in the committed batch.
	childOutput, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: childTx.TxHash()},
	})
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(childTx.TxOut[0].Value), childOutput.Amount)
	_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: parentTx.TxHash()},
	})
	require.ErrorIs(t, err, db.ErrUtxoNotFound)
}

// TestApplyTxBatchResolvesCreditCandidates verifies ApplyTxBatch resolves
// notification credit candidates inside the batch write transaction before it
// records transaction credits.
func TestApplyTxBatchResolvesCreditCandidates(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWatchOnlyWallet(
		t, store, "wallet-apply-tx-batch-candidates",
	)

	memberAddr, memberScript, multiSigScript := newMultisigScript(t)
	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:        walletID,
			AddressType:     db.RawPubKey,
			PubKey:          memberAddr.ScriptAddress(),
			ScriptPubKey:    memberScript,
			EncryptedScript: RandomBytes(48),
		},
	)
	require.NoError(t, err)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: multiSigScript}},
	)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000190, 0),
			Status:   db.TxStatusPending,
			CreditCandidates: map[uint32][]address.Address{
				0: {memberAddr},
			},
		}},
	})
	require.NoError(t, err)

	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))
}

// TestApplyScanBatchChildBeforeParent verifies that ApplyScanBatch records the
// parent->child spend edge even when the child transaction is listed before the
// in-batch parent whose output it spends.
func TestApplyScanBatchChildBeforeParent(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-scan-batch-child-first")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	parentAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	childAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	parentTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: parentAddr.ScriptPubKey}},
	)
	childTx := newRegularTx(
		[]wire.OutPoint{{Hash: parentTx.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 6000, PkScript: childAddr.ScriptPubKey}},
	)
	block := NewBlockFixture(211)

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       childTx,
				Received: time.Unix(1710000180, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			},
			{
				WalletID: walletID,
				Tx:       parentTx,
				Received: time.Unix(1710000181, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
				Credits:  map[uint32]address.Address{0: nil},
			},
		},
		SyncedBlocks: []db.Block{block},
	})
	require.NoError(t, err)

	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: childTx.TxHash(), Index: 0,
	}))
	require.True(t, walletUtxoSpent(t, store, walletID, wire.OutPoint{
		Hash: parentTx.TxHash(), Index: 0,
	}))
}

// TestApplyTxBatchStoresTxAndSyncTip verifies that a runtime batch can persist
// transaction history and advance the wallet sync tip atomically.
func TestApplyTxBatchStoresTxAndSyncTip(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	syncedTo := NewBlockFixture(212)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000150, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &syncedTo,
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPending, txInfo.Status)
	require.Nil(t, txInfo.Block)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, syncedTo.Hash, walletInfo.SyncedTo.Hash)
	require.Equal(t, syncedTo.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, syncedTo.Timestamp.Unix(),
		walletInfo.SyncedTo.Timestamp.Unix())
}

// TestApplyTxBatchIgnoresTerminalEcho verifies that a delayed unmined echo
// succeeds without reviving terminal transaction history.
func TestApplyTxBatchIgnoresTerminalEcho(t *testing.T) {
	t.Parallel()

	// Arrange: Keep an existing failed row and replay its former unmined
	// observation, which carries no authority to revive the transaction.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-tx-batch-stale")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	params := db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000155, 0),
		Status:   db.TxStatusPending,
	}

	// The store deletes unanchored foreign unmined rows, so an owned
	// child, recorded first, spends the credit-less row to keep it on the
	// owned branch until it is marked Failed.
	anchor := newRegularTx(
		[]wire.OutPoint{{Hash: tx.TxHash(), Index: 0}},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 6000)},
	)
	err := store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       anchor,
		Received: time.Unix(1710000155, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil},
	})
	require.NoError(t, err)

	err = store.CreateTx(t.Context(), params)
	require.NoError(t, err)
	setTxStatus(t, store, walletID, tx.TxHash(), db.TxStatusFailed)

	params.Credits = map[uint32]address.Address{0: nil}

	// Act: Apply the delayed observation through the normal batch API.
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID:     walletID,
		Transactions: []db.CreateTxParams{params},
	})
	// Assert: A successful no-op preserves the terminal state and block view.
	require.NoError(t, err)
	stored, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID,
			Txid:     tx.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, stored.Status)
	require.Nil(t, stored.Block)
	require.False(
		t, walletUtxoExists(
			t, store, walletID,
			wire.OutPoint{Hash: tx.TxHash(), Index: 0},
		),
	)
}

// TestApplyTxBatchConfirmsTxInSameBlock verifies that a batch can record a
// transaction confirmed in the very block the same batch introduces as the new
// sync tip. The confirming block row does not exist before the batch, so the
// batch must create the sync-tip block before recording the confirmed
// transaction; otherwise the confirmed insert fails with ErrBlockNotFound.
func TestApplyTxBatchConfirmsTxInSameBlock(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-confirmed"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	// The confirming block is also the batch's new sync tip. It is not
	// inserted ahead of time, so the batch itself must create it before the
	// confirmed transaction is recorded.
	block := NewBlockFixture(213)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000160, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &block,
	})
	require.NoError(t, err)

	// The transaction is recorded as confirmed in the batch's block and its
	// credited output is in the wallet UTXO set.
	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, block.Hash, txInfo.Block.Hash)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))

	// The sync tip advanced to the same block.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, block.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, block.Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyTxBatchConfirmsTxBeforeSyncTip verifies that a batch can record a
// transaction confirmed before the same batch's final synced block. The
// transaction's confirming block row does not exist before the batch, so the
// batch must create it independently of the synced-to block.
func TestApplyTxBatchConfirmsTxBeforeSyncTip(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-confirm-before-tip"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	block := NewBlockFixture(212)
	syncedTo := NewBlockFixture(213)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000160, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &syncedTo,
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, block.Hash, txInfo.Block.Hash)

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, syncedTo.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, syncedTo.Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyTxBatchConfirmsExistingTx verifies that ApplyTxBatch reconciles a
// pending transaction when the same transaction is later observed confirmed.
func TestApplyTxBatchConfirmsExistingTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-confirm-existing"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000161, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	block := NewBlockFixture(216)
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000162, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &block,
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, block.Hash, txInfo.Block.Hash)

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, block.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, block.Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyTxBatchDuplicateUnminedKeepsConfirmed verifies that an unmined batch
// notification for an already-confirmed transaction is a no-op, matching the
// legacy kvdb behavior for rescan observations.
func TestApplyTxBatchDuplicateUnminedKeepsConfirmed(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-tx-batch-unmined-dupe")

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: RandomBytes(22)}},
	)
	block := NewBlockFixture(217)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000163, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
		}},
		SyncedTo: &block,
	})
	require.NoError(t, err)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000164, 0),
			Status:   db.TxStatusPending,
		}},
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, block.Hash, txInfo.Block.Hash)
}

// TestApplyTxBatchPromotesPendingDuplicate verifies that an unmined mempool
// notification can promote a locally-created pending transaction to published
// without replacing the existing label.
func TestApplyTxBatchPromotesPendingDuplicate(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-tx-batch-publish-dupe")

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 7000)},
	)

	const originalLabel = "original"

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000165, 0),
			Status:   db.TxStatusPending,
			Label:    originalLabel,
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000166, 0),
			Status:   db.TxStatusPublished,
			Label:    "ignored",
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Nil(t, txInfo.Block)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.Equal(t, originalLabel, txInfo.Label)
}

// TestApplyTxBatchDuplicateConfirmedChecksTimestamp verifies that an otherwise
// idempotent confirmed duplicate still validates the caller's block timestamp.
func TestApplyTxBatchDuplicateConfirmedChecksTimestamp(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-apply-tx-batch-ts-dupe")

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: RandomBytes(22)}},
	)
	block := NewBlockFixture(218)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000165, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
		}},
		SyncedTo: &block,
	})
	require.NoError(t, err)

	mismatchedBlock := block
	mismatchedBlock.Timestamp = block.Timestamp.Add(time.Second)
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000166, 0),
			Block:    &mismatchedBlock,
			Status:   db.TxStatusPublished,
		}},
	})
	require.ErrorIs(t, err, db.ErrBlockMismatch)
}

// TestApplyTxBatchRejectsDuplicateStateMismatch verifies that a non-idempotent
// duplicate does not let the batch advance the sync tip.
func TestApplyTxBatchRejectsDuplicateStateMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-duplicate-mismatch"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	firstBlock := NewBlockFixture(217)
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000163, 0),
			Block:    &firstBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &firstBlock,
	})
	require.NoError(t, err)

	secondBlock := NewBlockFixture(218)
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000164, 0),
			Block:    &secondBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &secondBlock,
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, firstBlock.Height, txInfo.Block.Height)
	require.Equal(t, firstBlock.Hash, txInfo.Block.Hash)

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, firstBlock.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, firstBlock.Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyTxBatchRejectsDuplicateLabelMismatch verifies that a duplicate batch
// transaction must match the stored label before it can be treated as an
// idempotent replay. The rejected duplicate must not advance the batch sync
// tip.
func TestApplyTxBatchRejectsDuplicateLabelMismatch(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-duplicate-label"
	walletID := newWallet(t, store, walletName)

	// The store deletes unanchored foreign unmined rows, so the
	// transaction pays an owned output.
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{ownedOutput(t, store, walletID, 7000)},
	)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000165, 0),
			Status:   db.TxStatusPending,
			Label:    "original",
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	block := NewBlockFixture(219)
	err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000166, 0),
			Status:   db.TxStatusPending,
			Label:    "mutated",
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &block,
	})
	require.ErrorIs(t, err, db.ErrTxAlreadyExists)

	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, "original", txInfo.Label)
	require.Equal(t, db.TxStatusPending, txInfo.Status)
	require.Nil(t, txInfo.Block)

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, walletInfo.SyncedTo)
}

// TestApplyTxBatchRejectsMismatchedWalletID verifies that a batch is rejected
// when any transaction is owned by a wallet other than the batch wallet, and
// that the rejection commits nothing: the sync tip is not advanced and no
// transaction row is written.
func TestApplyTxBatchRejectsMismatchedWalletID(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-mismatch"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	syncedTo := NewBlockFixture(214)

	// The batch targets walletID, but the lone transaction claims a different
	// wallet. The whole batch must be rejected before any write.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID + 99,
			Tx:       tx,
			Received: time.Unix(1710000170, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedTo: &syncedTo,
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The sync tip was not advanced: the wallet is still unsynced.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, walletInfo.SyncedTo)

	// No transaction row was written for either wallet.
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestApplyTxBatchRejectsNilTx verifies that a multi-transaction batch with one
// nil Tx is rejected with ErrInvalidParam rather than panicking. ApplyTxBatch
// reorders the batch parents-first before applying it, and that sort
// dereferences each transaction's Tx, so a nil member must be caught up front;
// the rejection must also commit nothing.
func TestApplyTxBatchRejectsNilTx(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-nil-tx"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	syncedTo := NewBlockFixture(215)

	// The batch carries a valid transaction and a second one with a nil Tx.
	// The parents-first sort runs before per-tx request validation, so the nil
	// member must be rejected by the up-front guard rather than panicking.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710000210, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			},
			{
				WalletID: walletID,
				Tx:       nil,
				Received: time.Unix(1710000211, 0),
				Status:   db.TxStatusPending,
			},
		},
		SyncedTo: &syncedTo,
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The sync tip was not advanced and the valid transaction was not written:
	// the whole batch is rejected before any write.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, walletInfo.SyncedTo)

	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestApplyScanBatchConfirmsTxInNewBlock verifies that a scan batch can record
// relevant transactions confirmed in blocks the same batch newly connects. The
// confirming block rows do not exist before the batch, so the batch must
// connect the synced blocks before recording the confirmed transactions;
// otherwise the confirmed inserts fail with ErrBlockNotFound.
func TestApplyScanBatchConfirmsTxInNewBlock(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-scan-batch-confirmed"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addrEarly := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	addrLate := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)

	// Two newly discovered synced blocks, neither inserted ahead of time.
	earlyBlock := NewBlockFixture(220)
	lateBlock := NewBlockFixture(221)

	// One relevant transaction confirmed in each newly synced block.
	earlyTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 6000, PkScript: addrEarly.ScriptPubKey}},
	)
	lateTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 9000, PkScript: addrLate.ScriptPubKey}},
	)

	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       earlyTx,
			Received: time.Unix(1710000400, 0),
			Block:    &earlyBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}, {
			WalletID: walletID,
			Tx:       lateTx,
			Received: time.Unix(1710000500, 0),
			Block:    &lateBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedBlocks: []db.Block{earlyBlock, lateBlock},
	})
	require.NoError(t, err)

	// Both transactions are recorded as confirmed in their respective newly
	// connected blocks, with their credited outputs in the UTXO set.
	earlyInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     earlyTx.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, earlyInfo.Block)
	require.Equal(t, earlyBlock.Height, earlyInfo.Block.Height)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: earlyTx.TxHash(), Index: 0,
	}))

	lateInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     lateTx.TxHash(),
	})
	require.NoError(t, err)
	require.NotNil(t, lateInfo.Block)
	require.Equal(t, lateBlock.Height, lateInfo.Block.Height)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: lateTx.TxHash(), Index: 0,
	}))

	// The sync tip advanced to the final synced block.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, lateBlock.Height, walletInfo.SyncedTo.Height)
	require.Equal(t, lateBlock.Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyScanBatchChecksSyncedBlocks verifies that a scan batch inserts its
// new synced blocks alongside already stored ones, and rejects a synced block
// that conflicts with a stored row without moving the sync tip.
func TestApplyScanBatchChecksSyncedBlocks(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	// Every case's wallet starts synced to the same stored block. Block
	// rows belong to their wallet, so the cases share no rows.
	stored := NewBlockFixture(300)
	newTip := NewBlockFixture(302)
	moved := stored
	moved.Height = 305

	tests := []struct {
		name    string
		synced  []db.Block
		wantErr error
		wantTip db.Block
	}{{
		name:    "stored and new blocks",
		synced:  []db.Block{stored, NewBlockFixture(301), newTip},
		wantTip: newTip,
	}, {
		name:    "other hash at stored height",
		synced:  []db.Block{NewBlockFixture(299), NewBlockFixture(300)},
		wantErr: db.ErrBlockMismatch,
		wantTip: stored,
	}, {
		// The stored hash makes the insert skip this block, so no row
		// exists at its own height.
		name:    "stored hash at other height",
		synced:  []db.Block{NewBlockFixture(301), moved},
		wantErr: db.ErrBlockNotFound,
		wantTip: stored,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: A wallet synced to the stored block.
			walletName := "wallet-synced-" + tc.name
			walletID := newWallet(t, store, walletName)
			err := store.UpdateWallet(t.Context(), db.UpdateWalletParams{
				WalletID: walletID,
				SyncedTo: &stored,
			})
			require.NoError(t, err)

			// Act: Apply a batch carrying only the synced blocks.
			err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
				WalletID:     walletID,
				SyncedBlocks: tc.synced,
			})

			// Assert: The batch reports the case's outcome and the
			// sync tip is the case's expected block.
			require.ErrorIs(t, err, tc.wantErr)

			info, err := store.GetWallet(t.Context(), walletName)
			require.NoError(t, err)
			require.NotNil(t, info.SyncedTo)
			require.Equal(t, tc.wantTip.Height, info.SyncedTo.Height)
			require.Equal(t, tc.wantTip.Hash, info.SyncedTo.Hash)
		})
	}
}

// TestApplyScanBatchGraphPresence verifies the lookups a scan batch skips
// for parts of the wallet's graph that were empty when it began: a repeated
// transaction must still find its own earlier row, an unmined transaction the
// batch inserts must still be replaced by a confirmed competitor, and a lease
// held when the batch began must still end when its output is spent.
func TestApplyScanBatchGraphPresence(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	t.Run("repeated tx", func(t *testing.T) {
		t.Parallel()

		// Arrange: An empty wallet and a batch observing one credited
		// transaction twice in the same block.
		walletID := newWallet(t, store, "wallet-empty-repeated")
		createDerivedAccount(
			t, store, walletID, db.KeyScopeBIP0084, "default",
		)
		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, "default", false,
		)
		block := NewBlockFixture(400)
		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{Value: 5000, PkScript: addr.ScriptPubKey}},
		)
		params := db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000600, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}

		// Act: Apply both observations in one batch.
		err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
			WalletID:     walletID,
			Transactions: []db.CreateTxParams{params, params},
			SyncedBlocks: []db.Block{block},
		})

		// Assert: The repeat replayed the stored row instead of
		// inserting it again.
		require.NoError(t, err)
		require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
			Hash: tx.TxHash(), Index: 0,
		}))
	})

	t.Run("unmined tx replaced in batch", func(t *testing.T) {
		t.Parallel()

		// Arrange: An empty wallet and a batch that first records an
		// unmined spend of an outpoint, then a confirmed competitor.
		walletID := newWallet(t, store, "wallet-empty-replaced")
		block := NewBlockFixture(400)
		spent := randomOutPoint()
		unmined := newRegularTx(
			[]wire.OutPoint{spent},
			[]*wire.TxOut{{Value: 4000, PkScript: []byte{0x51}}},
		)
		confirmed := newRegularTx(
			[]wire.OutPoint{spent},
			[]*wire.TxOut{{Value: 3000, PkScript: []byte{0x51}}},
		)

		// Act: Apply both in one batch.
		err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
			WalletID: walletID,
			Transactions: []db.CreateTxParams{{
				WalletID: walletID,
				Tx:       unmined,
				Received: time.Unix(1710000600, 0),
				Status:   db.TxStatusPublished,
			}, {
				WalletID: walletID,
				Tx:       confirmed,
				Received: time.Unix(1710000700, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
			}},
			SyncedBlocks: []db.Block{block},
		})

		// Assert: The confirmed spend replaced the unmined one.
		require.NoError(t, err)

		info, err := store.GetTx(t.Context(), db.GetTxQuery{
			WalletID: walletID,
			Txid:     unmined.TxHash(),
		})
		require.NoError(t, err)
		require.Equal(t, db.TxStatusReplaced, info.Status)
	})

	t.Run("lease on spent output", func(t *testing.T) {
		t.Parallel()

		// Arrange: A wallet holding one leased credit, and a batch that
		// confirms its spend.
		walletID := newWallet(t, store, "wallet-empty-leased")
		createDerivedAccount(
			t, store, walletID, db.KeyScopeBIP0084, "default",
		)
		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, "default", false,
		)
		funding := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{Value: 8000, PkScript: addr.ScriptPubKey}},
		)
		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       funding,
			Received: time.Unix(1710000500, 0),
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		})
		require.NoError(t, err)

		credit := wire.OutPoint{Hash: funding.TxHash(), Index: 0}
		_, err = store.LeaseOutput(t.Context(), db.LeaseOutputParams{
			WalletID: walletID,
			OutPoint: credit,
			ID:       db.LockID{1},
			Duration: time.Hour,
		})
		require.NoError(t, err)
		require.Equal(t, 1, leaseRows(t, store, walletID))

		block := NewBlockFixture(400)
		spend := newRegularTx(
			[]wire.OutPoint{credit},
			[]*wire.TxOut{{Value: 7000, PkScript: []byte{0x51}}},
		)

		// Act: Confirm the spend through a scan batch.
		err = store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
			WalletID: walletID,
			Transactions: []db.CreateTxParams{{
				WalletID: walletID,
				Tx:       spend,
				Received: time.Unix(1710000700, 0),
				Block:    &block,
				Status:   db.TxStatusPublished,
			}},
			SyncedBlocks: []db.Block{block},
		})

		// Assert: The confirmed spend deleted the lease row, which
		// ListLeasedOutputs would hide for a spent output anyway.
		require.NoError(t, err)
		require.Zero(t, leaseRows(t, store, walletID))
	})
}

// TestApplyScanBatchRecordsLargeBatch verifies that a catch-up-sized scan
// batch commits every transaction and credit. Its 600 transactions pass the
// point where PostgreSQL refreshes planner statistics inside the batch, and
// they repeat confirming blocks and an owner address, so later transactions
// reuse the block and owner checks the batch already made.
func TestApplyScanBatchRecordsLargeBatch(t *testing.T) {
	t.Parallel()

	// Arrange: 600 transactions paying one address, spread over three newly
	// synced blocks.
	const numTxns = 600

	store := NewTestStore(t)
	walletName := "wallet-apply-scan-batch-large"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	blocks := []db.Block{
		NewBlockFixture(230), NewBlockFixture(231), NewBlockFixture(232),
	}

	txns := make([]db.CreateTxParams, 0, numTxns)
	for i := range numTxns {
		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{
				Value: int64(1000 + i), PkScript: addr.ScriptPubKey,
			}},
		)
		txns = append(txns, db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710001000, 0),
			Block:    &blocks[i%len(blocks)],
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		})
	}

	// Act: Apply the whole batch in one write transaction.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     walletID,
		Transactions: txns,
		SyncedBlocks: blocks,
	})

	// Assert: Every transaction landed in its block with its credit, and the
	// sync tip advanced to the final block.
	require.NoError(t, err)

	for i, params := range txns {
		info, err := store.GetTx(t.Context(), db.GetTxQuery{
			WalletID: walletID,
			Txid:     params.Tx.TxHash(),
		})
		require.NoError(t, err)
		require.NotNil(t, info.Block)
		require.Equal(t, blocks[i%len(blocks)].Height, info.Block.Height)
		require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
			Hash: params.Tx.TxHash(), Index: 0,
		}))
	}

	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, walletInfo.SyncedTo)
	require.Equal(t, blocks[2].Height, walletInfo.SyncedTo.Height)
	require.Equal(t, blocks[2].Hash, walletInfo.SyncedTo.Hash)
}

// TestApplyScanBatchPublishesTipWithoutTransactions checks that a scan
// checkpoint updates the tip used to report existing credits.
func TestApplyScanBatchPublishesTipWithoutTransactions(t *testing.T) {
	t.Parallel()

	// Arrange a confirmed credit before advancing the scan. The credit
	// remains in the same block while the wallet's synced height changes.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-scan-batch-tip-only")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")
	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	block := CreateBlockFixture(t, store.Queries(), walletID, 230)
	funding := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{
				Value:    6000,
				PkScript: addr.ScriptPubKey,
			},
		},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       funding,
		Received: time.Unix(1710000400, 0),
		Block:    &block,
		Status:   db.TxStatusPublished,
		Credits:  map[uint32]address.Address{0: nil},
	}))

	// Act: Scan two blocks with no wallet transactions. The batch commits
	// a higher tip without replacing the wallet's credits.
	last := NewBlockFixture(232)
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		SyncedBlocks: []db.Block{
			NewBlockFixture(231),
			last,
		},
	})
	require.NoError(t, err)

	// Assert that a point read of the same credit uses the final synced
	// height, which is the tip callers use to compute confirmations.
	utxo, err := store.GetUtxo(t.Context(), db.GetUtxoQuery{
		WalletID: walletID,
		OutPoint: wire.OutPoint{Hash: funding.TxHash()},
	})
	require.NoError(t, err)
	require.Equal(t, int32(last.Height), utxo.SyncedHeight)
}

// TestApplyScanBatchReplaysLabeledTx verifies that absent chain labels preserve
// user metadata while replayed credits and the sync tip commit or fail
// together.
func TestApplyScanBatchReplaysLabeledTx(t *testing.T) {
	t.Parallel()

	// Arrange: Vary only the replay label and credited output; the same stored
	// labeled transaction exercises successful replay and atomic rejection.
	tests := []struct {
		name          string
		label         string
		creditIndex   uint32
		wantErr       error
		wantCreditErr error
		tipIndex      int
	}{
		{
			name:     "absent label records credit",
			tipIndex: 1,
		},
		{
			name:          "invalid credit rolls back tip",
			creditIndex:   1,
			wantErr:       db.ErrAddressNotFound,
			wantCreditErr: db.ErrUtxoNotFound,
		},
		{
			name:          "explicit label conflict rolls back tip",
			label:         "replacement",
			wantErr:       db.ErrTxAlreadyExists,
			wantCreditErr: db.ErrUtxoNotFound,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Confirm a labeled child spending a wallet parent but
			// omit its credit, which the subsequent scan must still discover.
			store := NewTestStore(t)
			walletName := "wallet-replay-label"
			walletID := newWallet(t, store, walletName)
			createDerivedAccount(
				t, store, walletID, db.KeyScopeBIP0084, "default",
			)
			addr := newDerivedAddress(
				t, store, walletID, db.KeyScopeBIP0084, "default", false,
			)
			blocks := []db.Block{NewBlockFixture(300), NewBlockFixture(301)}
			parent := newRegularTx(
				[]wire.OutPoint{randomOutPoint()},
				[]*wire.TxOut{
					{
						Value:    9000,
						PkScript: addr.ScriptPubKey,
					},
				},
			)
			parentOutput := wire.OutPoint{
				Hash:  parent.TxHash(),
				Index: 0,
			}
			child := newRegularTx(
				[]wire.OutPoint{parentOutput},
				[]*wire.TxOut{
					{
						Value:    6000,
						PkScript: addr.ScriptPubKey,
					},
					{
						Value:    1000,
						PkScript: []byte{txscript.OP_TRUE},
					},
				},
			)
			seed := db.ScanBatchParams{
				WalletID: walletID,
				Transactions: []db.CreateTxParams{
					{
						WalletID: walletID,
						Tx:       parent,
						Received: time.Unix(1710000800, 0),
						Block:    &blocks[0],
						Status:   db.TxStatusPublished,
						Credits:  map[uint32]address.Address{0: nil},
					},
					{
						WalletID: walletID,
						Tx:       child,
						Received: time.Unix(1710000801, 0),
						Block:    &blocks[0],
						Status:   db.TxStatusPublished,
						Label:    "external",
					},
				},
				SyncedBlocks: blocks[:1],
			}
			require.NoError(t, store.ApplyScanBatch(t.Context(), seed))
			replay := seed.Transactions[1]
			replay.Label = tc.label
			replay.Credits = map[uint32]address.Address{tc.creditIndex: nil}

			// Act: Replay the same confirmation while advancing the tip, so
			// a late credit failure must roll back that attempted advancement.
			err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
				WalletID:     walletID,
				Transactions: []db.CreateTxParams{replay},
				SyncedBlocks: blocks[1:],
			})

			// Assert: Replay preserves the stored label and existing spend;
			// the newly discovered credit and later tip appear only together.
			require.ErrorIs(t, err, tc.wantErr)
			info, err := store.GetTx(t.Context(), db.GetTxQuery{
				WalletID: walletID,
				Txid:     child.TxHash(),
			})
			require.NoError(t, err)
			require.Equal(t, "external", info.Label)
			require.Equal(t, db.TxStatusPublished, info.Status)
			require.NotNil(t, info.Block)
			require.Equal(t, blocks[0].Hash, info.Block.Hash)
			require.Equal(t, blocks[0].Height, info.Block.Height)
			require.True(t, walletUtxoSpent(t, store, walletID, parentOutput))
			_, err = store.GetUtxo(t.Context(), db.GetUtxoQuery{
				WalletID: walletID,
				OutPoint: wire.OutPoint{
					Hash:  child.TxHash(),
					Index: 0,
				},
			})
			require.ErrorIs(t, err, tc.wantCreditErr)
			wallet, err := store.GetWallet(t.Context(), walletName)
			require.NoError(t, err)
			require.NotNil(t, wallet.SyncedTo)
			require.Equal(t, blocks[tc.tipIndex].Hash, wallet.SyncedTo.Hash)
			require.Equal(t, blocks[tc.tipIndex].Height, wallet.SyncedTo.Height)
		})
	}
}

// TestApplyScanBatchPreservesConcurrentLabel verifies that chain replay and a
// user label update both commit without losing the label or sync progress.
func TestApplyScanBatchPreservesConcurrentLabel(t *testing.T) {
	t.Parallel()

	// Arrange: Start with labeled confirmed history so replay cannot succeed
	// by relying on an empty stored label, regardless of the write order.
	store := NewTestStore(t)
	walletName := "wallet-concurrent-replay-label"
	walletID := newWallet(t, store, walletName)
	blocks := []db.Block{NewBlockFixture(310), NewBlockFixture(311)}
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{
				Value:    6000,
				PkScript: []byte{txscript.OP_TRUE},
			},
		},
	)
	replay := db.CreateTxParams{
		WalletID: walletID,
		Tx:       tx,
		Received: time.Unix(1710000900, 0),
		Block:    &blocks[0],
		Status:   db.TxStatusPublished,
		Label:    "external",
	}
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID:     walletID,
		Transactions: []db.CreateTxParams{replay},
		SyncedBlocks: blocks[:1],
	})
	require.NoError(t, err)

	replay.Label = ""
	label := "edited"
	start := make(chan struct{})
	results := make(chan error, 2)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Act: Release both bounded writes together without imposing commit order.
	// Buffered results let both workers finish before the owner checks errors.
	go func() {
		<-start

		results <- store.ApplyScanBatch(ctx, db.ScanBatchParams{
			WalletID:     walletID,
			Transactions: []db.CreateTxParams{replay},
			SyncedBlocks: blocks[1:],
		})
	}()
	go func() {
		<-start

		results <- store.UpdateTx(ctx, db.UpdateTxParams{
			WalletID: walletID,
			Txid:     tx.TxHash(),
			Label:    &label,
		})
	}()

	close(start)

	firstErr, secondErr := <-results, <-results

	// Assert: Both writes succeed and their independent results survive: only
	// the user update owns the label, while replay advances the wallet tip.
	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
	info, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, label, info.Label)
	wallet, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.NotNil(t, wallet.SyncedTo)
	require.Equal(t, blocks[1].Hash, wallet.SyncedTo.Hash)
	require.Equal(t, blocks[1].Height, wallet.SyncedTo.Height)
}

// TestApplyScanBatchRejectsMismatchedWalletID verifies that a scan batch is
// rejected when any transaction is owned by a wallet other than the batch
// wallet, and that the rejection commits nothing: the synced block is not
// connected, the sync tip is not advanced, and no transaction row is written.
func TestApplyScanBatchRejectsMismatchedWalletID(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-scan-batch-mismatch"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)
	syncedBlock := NewBlockFixture(222)

	// The batch targets walletID and carries a synced block, but the lone
	// transaction claims a different wallet. The whole batch must be rejected
	// before any synced-block or transaction write.
	err := store.ApplyScanBatch(t.Context(), db.ScanBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID + 99,
			Tx:       tx,
			Received: time.Unix(1710000600, 0),
			Block:    &syncedBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
		SyncedBlocks: []db.Block{syncedBlock},
	})
	require.ErrorIs(t, err, db.ErrInvalidParam)

	// The synced block was not connected: the wallet sync tip is unchanged.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, walletInfo.SyncedTo)

	// No transaction row was written for either wallet.
	_, err = store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.ErrorIs(t, err, db.ErrTxNotFound)
}

// TestApplyTxBatchConfirmed verifies that a runtime batch can record a
// transaction confirmed in a block that did not exist before the batch, even
// when the batch carries no sync-tip update (SyncedTo is nil). This is the
// standalone relevant-tx notification path: applyBatchTransaction must ensure
// the confirming block row exists before CreateTxWithOps validates it,
// otherwise the confirmed insert fails with ErrBlockNotFound. The wallet sync
// tip must not advance, because only the sync-tip update path may move it.
func TestApplyTxBatchConfirmed(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletName := "wallet-apply-tx-batch-confirmed-no-tip"
	walletID := newWallet(t, store, walletName)
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "default")

	addr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "default", false,
	)
	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
	)

	// The confirming block does not exist before the batch and the batch
	// carries no sync-tip update, so the transaction path itself must create
	// the block row.
	block := NewBlockFixture(214)

	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000170, 0),
			Block:    &block,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		}},
	})
	require.NoError(t, err)

	// The transaction is recorded as confirmed in the batch's block with its
	// credited output in the wallet UTXO set.
	txInfo, err := store.GetTx(t.Context(), db.GetTxQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, txInfo.Status)
	require.NotNil(t, txInfo.Block)
	require.Equal(t, block.Height, txInfo.Block.Height)
	require.Equal(t, block.Hash, txInfo.Block.Hash)
	require.True(t, walletUtxoExists(t, store, walletID, wire.OutPoint{
		Hash: tx.TxHash(), Index: 0,
	}))

	// The wallet sync tip must not have advanced: a standalone confirmed
	// notification ensures only the tx's own block row, never the sync tip.
	walletInfo, err := store.GetWallet(t.Context(), walletName)
	require.NoError(t, err)
	require.Nil(t, walletInfo.SyncedTo)
}

// TestApplyTxBatchDuplicate verifies duplicate batch observations add newly
// discovered wallet credits without discarding existing outputs and that
// exact duplicate observations remain idempotent.
func TestApplyTxBatchDuplicate(t *testing.T) {
	t.Parallel()

	t.Run("later credit is recorded", func(t *testing.T) {
		t.Parallel()

		// Arrange: Insert the tx row first with no credits, so the wallet
		// owns no output for it yet.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "wallet-dup-later-credit")
		createDerivedAccount(
			t, store, walletID, db.KeyScopeBIP0084, "default",
		)

		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, "default", false,
		)
		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
		)

		err := store.CreateTx(t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000180, 0),
			Status:   db.TxStatusPending,
		})
		require.NoError(t, err)

		creditOutPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		require.False(
			t, walletUtxoExists(t, store, walletID, creditOutPoint),
		)

		// Act: Re-observe the same tx through a batch that now carries the
		// wallet credit. The stored row shape matches, so the old skip path
		// would drop the credit.
		err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
			WalletID: walletID,
			Transactions: []db.CreateTxParams{{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710000180, 0),
				Status:   db.TxStatusPending,
				Credits:  map[uint32]address.Address{0: nil},
			}},
		})
		require.NoError(t, err)

		// Assert: The duplicate batch recorded the previously missing credit.
		require.True(
			t, walletUtxoExists(t, store, walletID, creditOutPoint),
		)
	})

	t.Run("exact duplicate may skip", func(t *testing.T) {
		t.Parallel()

		// Arrange: Record the tx with its wallet credit already present.
		store := NewTestStore(t)
		walletID := newWallet(t, store, "wallet-dup-exact")
		createDerivedAccount(
			t, store, walletID, db.KeyScopeBIP0084, "default",
		)

		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, "default", false,
		)
		tx := newRegularTx(
			[]wire.OutPoint{randomOutPoint()},
			[]*wire.TxOut{{Value: 7000, PkScript: addr.ScriptPubKey}},
		)
		params := db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000200, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		}
		err := store.CreateTx(t.Context(), params)
		require.NoError(t, err)

		creditOutPoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		require.True(
			t, walletUtxoExists(t, store, walletID, creditOutPoint),
		)

		// Act: Re-observe the identical tx through a batch.
		err = store.ApplyTxBatch(t.Context(), db.TxBatchParams{
			WalletID:     walletID,
			Transactions: []db.CreateTxParams{params},
		})

		// Assert: The exact duplicate is accepted and the credit is still
		// present exactly once.
		require.NoError(t, err)
		require.True(
			t, walletUtxoExists(t, store, walletID, creditOutPoint),
		)
	})
}

// TestApplyTxBatchExcludesNoChainSync keeps key-only accounts out of automatic
// credits when a mixed transaction is observed through the batch API.
func TestApplyTxBatchExcludesNoChainSync(t *testing.T) {
	t.Parallel()

	// Arrange: Materialize ordinary and excluded account addresses in the
	// real SQL harness, with both scripts appearing in one observed tx.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "batch-key-only-output")
	outputs := make([]*wire.TxOut, 0, 2)
	candidates := make(map[uint32][]address.Address)

	for i, account := range []struct {
		name     string
		excluded bool
	}{
		{
			name: "ordinary",
		},
		{
			name:     "excluded",
			excluded: true,
		},
	} {
		_, err := store.CreateDerivedAccount(
			t.Context(), db.CreateDerivedAccountParams{
				WalletID:    walletID,
				Scope:       db.KeyScopeBIP0084,
				Name:        account.name,
				NoChainSync: account.excluded,
			}, SpendableDeriveFn(),
		)
		require.NoError(t, err)

		addr := newDerivedAddress(
			t, store, walletID, db.KeyScopeBIP0084, account.name, false,
		)
		outputs = append(outputs, wire.NewTxOut(5000, addr.ScriptPubKey))
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(
			addr.ScriptPubKey, &chaincfg.RegressionNetParams,
		)
		require.NoError(t, err)

		candidates[uint32(i)] = addrs
	}

	tx := newRegularTx([]wire.OutPoint{randomOutPoint()}, outputs)

	// Act: Admit chain-observed credit candidates through the transactional
	// batch API, letting it apply account synchronization policy atomically.
	err := store.ApplyTxBatch(t.Context(), db.TxBatchParams{
		WalletID: walletID,
		Transactions: []db.CreateTxParams{
			{
				WalletID:         walletID,
				Tx:               tx,
				Received:         time.Unix(1710009990, 0),
				Status:           db.TxStatusPublished,
				CreditCandidates: candidates,
			},
		},
	})

	// Assert: Only the ordinary output is credited even though the observed
	// transaction also pays an address in the key-only account.
	require.NoError(t, err)
	detail, err := store.GetTxDetail(t.Context(), db.GetTxDetailQuery{
		WalletID: walletID,
		Txid:     tx.TxHash(),
	})
	require.NoError(t, err)
	require.Len(t, detail.OwnedOutputs, 1)
	require.Zero(t, detail.OwnedOutputs[0].Index)
}

// TestUpdateTxRejectsCompetingConfirmation checks that UpdateTx refuses to
// confirm a transaction with a competing input claimant and preserves its
// original label and state when the request is refused.
func TestUpdateTxRejectsCompetingConfirmation(t *testing.T) {
	t.Parallel()

	// Arrange: Two pending transactions share an external input. Their facts
	// precede credit discovery, so input facts identify the conflict.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "state-claim-guard")
	input := randomOutPoint()

	// The store deletes unanchored foreign unmined rows, so A pays an
	// owned output. B stays credit-less and is anchored as A's competitor.
	a := newRegularTx(
		[]wire.OutPoint{input}, []*wire.TxOut{
			ownedOutput(t, store, walletID, 6000),
		},
	)
	b := a.Copy()
	b.TxOut[0].Value = 5000
	b.TxOut[0].PkScript = []byte{0x51}

	credits := map[chainhash.Hash]map[uint32]address.Address{
		a.TxHash(): {0: nil},
	}
	for _, tx := range []*wire.MsgTx{a, b} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status: db.TxStatusPending, Label: "original",
					Credits: credits[tx.TxHash()],
				},
			),
		)
	}

	block := CreateBlockFixture(t, store.Queries(), walletID, 220)
	label := "changed"

	// Act: Try to confirm B and change its label through UpdateTx rather
	// than CreateTx, which also updates competing transactions.
	err := store.UpdateTx(
		t.Context(), db.UpdateTxParams{
			WalletID: walletID, Txid: b.TxHash(), Label: &label,
			State: &db.UpdateTxState{
				Block:  &block,
				Status: db.TxStatusPublished,
			},
		},
	)

	// Assert: Refusing this confirmation preserves the stored label and state;
	// CreateTx must handle confirmation together with competing transactions.
	require.ErrorIs(t, err, db.ErrInvalidParam)
	info, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: b.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, "original", info.Label)
	require.Equal(t, db.TxStatusPending, info.Status)
	require.Nil(t, info.Block)
}

// TestUpdateTxConfirmsSiblingOutputSpend checks that spends of different
// outputs of one parent are not competing claims.
func TestUpdateTxConfirmsSiblingOutputSpend(t *testing.T) {
	t.Parallel()

	// Arrange: Two pending transactions spend outputs 0 and 1 of one
	// external parent.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "state-sibling-output")
	parent := RandomHash()

	// The store deletes unanchored foreign unmined rows, so both spends
	// pay owned outputs.
	a := newRegularTx(
		[]wire.OutPoint{{Hash: parent, Index: 0}}, []*wire.TxOut{
			ownedOutput(t, store, walletID, 6000),
		},
	)
	b := newRegularTx(
		[]wire.OutPoint{{Hash: parent, Index: 1}}, []*wire.TxOut{
			ownedOutput(t, store, walletID, 5000),
		},
	)

	credit := map[uint32]address.Address{0: nil}
	for _, tx := range []*wire.MsgTx{a, b} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status: db.TxStatusPending, Credits: credit,
				},
			),
		)
	}

	block := CreateBlockFixture(t, store.Queries(), walletID, 221)

	// Act: Confirm B through UpdateTx, which refuses competing claims.
	err := store.UpdateTx(
		t.Context(), db.UpdateTxParams{
			WalletID: walletID, Txid: b.TxHash(),
			State: &db.UpdateTxState{
				Block:  &block,
				Status: db.TxStatusPublished,
			},
		},
	)

	// Assert: B is confirmed in the requested block.
	require.NoError(t, err)
	info, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: b.TxHash(),
		},
	)
	require.NoError(t, err)
	require.NotNil(t, info.Block)
	require.Equal(t, block.Hash, info.Block.Hash)
}

// TestUtxosExposeContingentChange verifies alternative change and descendants
// remain discoverable with derived conflict metadata on point and list reads.
func TestUtxosExposeContingentChange(t *testing.T) {
	t.Parallel()

	// Arrange: Reuse owned funding, then retain competing spends and a child
	// paying the same owned script so both available branches are discoverable.
	store := NewTestStore(t)
	walletID, funding := newLeaseSetFixture(t, store, "contingent-utxos", 1)
	credit, err := store.GetUtxo(
		t.Context(), db.GetUtxoQuery{
			WalletID: walletID, OutPoint: funding[0],
		},
	)
	require.NoError(t, err)

	a := newRegularTx(
		funding, []*wire.TxOut{
			{Value: 6000, PkScript: credit.PkScript},
		},
	)
	b := a.Copy()
	b.TxOut[0].Value = 5000

	child := newRegularTx(
		[]wire.OutPoint{{Hash: a.TxHash(), Index: 0}},
		[]*wire.TxOut{{Value: 4000, PkScript: credit.PkScript}},
	)
	for _, tx := range []*wire.MsgTx{a, b, child} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status:  db.TxStatusPublished,
					Credits: map[uint32]address.Address{0: nil},
				},
			),
		)
	}

	// Act: Discover the two available credits without imposing coin selection.
	outputs, err := store.ListUTXOs(
		t.Context(), db.ListUtxosQuery{
			WalletID: walletID,
		},
	)
	require.NoError(t, err)

	// Assert: Both discovery paths carry the derived flag through ancestry.
	require.Len(t, outputs, 2)

	for _, tx := range []*wire.MsgTx{b, child} {
		outpoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		output, err := store.GetUtxo(
			t.Context(), db.GetUtxoQuery{
				WalletID: walletID, OutPoint: outpoint,
			},
		)
		require.NoError(t, err)
		require.True(t, output.HasConflictingTx)
	}

	for _, output := range outputs {
		require.True(t, output.HasConflictingTx)
	}
}

// TestDeleteTxPreservesCompetingClaim verifies deleting one attempt cannot
// release funding still reserved by another retained unconfirmed transaction.
func TestDeleteTxPreservesCompetingClaim(t *testing.T) {
	t.Parallel()

	// Arrange: Two independent candidate rows reserve the same owned funding.
	store := NewTestStore(t)
	walletID, funding := newLeaseSetFixture(t, store, "delete-one-claim", 1)
	a := newRegularTx(
		funding, []*wire.TxOut{
			{Value: 6000, PkScript: []byte{0x51}},
		},
	)
	b := a.Copy()

	b.TxOut[0].Value = 5000
	for _, tx := range []*wire.MsgTx{a, b} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status: db.TxStatusPending,
				},
			),
		)
	}

	// Observe both claims first; the survivor alone could hide a lost claim.
	childIDs := childSpendingTxIDs(t, store, walletID, funding[0].Hash)
	require.Len(t, childIDs, 2)

	// Act: Physically delete only the first leaf and its cascading input facts.
	err := store.DeleteTx(
		t.Context(), db.DeleteTxParams{
			WalletID: walletID, Txid: a.TxHash(),
		},
	)

	// Assert: The surviving row keeps funding unavailable through its input.
	require.NoError(t, err)
	require.True(t, walletUtxoSpent(t, store, walletID, funding[0]))
	require.Equal(
		t, map[int64]wire.OutPoint{0: funding[0]},
		txInputOutPoints(t, store, walletID, b.TxHash()),
	)
	_, ok := txIDByHash(t, store, walletID, a.TxHash())
	require.False(t, ok)
}

// TestCreateTxConfirmsRetainedReplaced verifies a real new block can confirm a
// retained loser after its former winner disconnects, preserving input history.
func TestCreateTxConfirmsRetainedReplaced(t *testing.T) {
	t.Parallel()

	// Arrange: Confirm a competing spend, then disconnect its block. The prior
	// loser stays Replaced until the chain supplies new confirmation authority.
	store := NewTestStore(t)
	walletID, funding := newLeaseSetFixture(t, store, "confirm-replaced", 1)
	a := newRegularTx(
		funding, []*wire.TxOut{
			{Value: 6000, PkScript: []byte{0x51}},
		},
	)
	require.NoError(
		t, store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID, Tx: a, Received: time.Unix(1, 0),
				Status: db.TxStatusPending,
			},
		),
	)
	b := a.Copy()
	b.TxOut[0].Value = 5000
	oldBlock := CreateBlockFixture(t, store.Queries(), walletID, 330)
	require.NoError(
		t, store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID, Tx: b, Received: time.Unix(2, 0),
				Status: db.TxStatusPublished, Block: &oldBlock,
			},
		),
	)
	require.NoError(t, store.DisconnectBlock(
		t.Context(), walletID, oldBlock, nil,
		map[uint32]*chainhash.Hash{oldBlock.Height: nil},
	))
	old, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: a.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, old.Status)
	block := CreateBlockFixture(t, store.Queries(), walletID, 330)

	// Act: Record an actual current-chain confirmation of the retained loser.
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: a, Received: time.Unix(3, 0),
			Status: db.TxStatusPublished, Block: &block,
		},
	)

	// Assert: The retained history confirms and displaces the former winner.
	require.NoError(t, err)
	current, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: a.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, current.Status)
	require.NotNil(t, current.Block)
	require.Equal(t, block.Hash, current.Block.Hash)
	require.Equal(t, old.SerializedTx, current.SerializedTx)
	require.Equal(
		t, map[int64]wire.OutPoint{0: funding[0]},
		txInputOutPoints(t, store, walletID, a.TxHash()),
	)
	former, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: b.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, former.Status)
	require.True(t, walletUtxoSpent(t, store, walletID, funding[0]))
}

// TestCreateTxConfirmsRetainedFailed verifies a failed descendant's actual
// confirmation does not infer restoration of its still-terminal ancestor.
func TestCreateTxConfirmsRetainedFailed(t *testing.T) {
	t.Parallel()

	// Arrange: A confirmed competitor invalidates a root and its descendant;
	// disconnecting the winner leaves both terminal statuses unchanged.
	store := NewTestStore(t)
	walletID, funding := newLeaseSetFixture(t, store, "confirm-failed", 1)
	a := newRegularTx(
		funding, []*wire.TxOut{
			{Value: 6000, PkScript: []byte{0x51}},
		},
	)
	childInput := wire.OutPoint{Hash: a.TxHash(), Index: 0}

	// The store deletes unanchored foreign unmined rows, so the child of
	// the foreign output pays an owned output.
	child := newRegularTx(
		[]wire.OutPoint{childInput}, []*wire.TxOut{
			ownedOutput(t, store, walletID, 4000),
		},
	)
	credits := map[chainhash.Hash]map[uint32]address.Address{
		child.TxHash(): {0: nil},
	}

	for _, tx := range []*wire.MsgTx{a, child} {
		require.NoError(
			t, store.CreateTx(
				t.Context(), db.CreateTxParams{
					WalletID: walletID, Tx: tx, Received: time.Unix(1, 0),
					Status:  db.TxStatusPending,
					Credits: credits[tx.TxHash()],
				},
			),
		)
	}

	b := a.Copy()
	b.TxOut[0].Value = 5000
	oldBlock := CreateBlockFixture(t, store.Queries(), walletID, 340)
	require.NoError(
		t, store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID, Tx: b, Received: time.Unix(2, 0),
				Status: db.TxStatusPublished, Block: &oldBlock,
			},
		),
	)
	require.NoError(t, store.DisconnectBlock(
		t.Context(), walletID, oldBlock, nil,
		map[uint32]*chainhash.Hash{oldBlock.Height: nil},
	))
	old, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: child.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusFailed, old.Status)
	block := CreateBlockFixture(t, store.Queries(), walletID, 340)

	// Act: Confirm only the descendant using new current-chain block metadata.
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID, Tx: child, Received: time.Unix(3, 0),
			Status: db.TxStatusPublished, Block: &block,
		},
	)

	// Assert: Confirmation recovers this target's history and original inputs.
	require.NoError(t, err)
	current, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: child.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusPublished, current.Status)
	require.NotNil(t, current.Block)
	require.Equal(t, block.Hash, current.Block.Hash)
	require.Equal(t, old.SerializedTx, current.SerializedTx)
	require.Equal(
		t, map[int64]wire.OutPoint{0: childInput},
		txInputOutPoints(t, store, walletID, child.TxHash()),
	)
	ancestor, err := store.GetTx(
		t.Context(), db.GetTxQuery{
			WalletID: walletID, Txid: a.TxHash(),
		},
	)
	require.NoError(t, err)
	require.Equal(t, db.TxStatusReplaced, ancestor.Status)
}

// TestListTxDetailsOwnedEdgeAccountNames verifies that ListTxDetails populates
// AccountName on OwnedOutputs and OwnedInputs for derived accounts, raw
// imported addresses, and spend-only inputs.
func TestListTxDetailsOwnedEdgeAccountNames(t *testing.T) {
	t.Parallel()

	// Arrange: Create one derived "savings" address and one raw imported
	// address, then store a funding tx paying both and a spend-only tx.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-list-tx-details-edge-accounts")
	createDerivedAccount(t, store, walletID, db.KeyScopeBIP0084, "savings")

	derivedAddr := newDerivedAddress(
		t, store, walletID, db.KeyScopeBIP0084, "savings", false,
	)

	importedScript := RandomBytes(22)
	_, err := store.NewImportedAddress(
		t.Context(), db.NewImportedAddressParams{
			WalletID:            walletID,
			AddressType:         db.WitnessPubKey,
			PubKey:              RandomBytes(33),
			ScriptPubKey:        importedScript,
			EncryptedPrivateKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)

	// Record a funding tx paying both addresses and a spend-only tx.
	fundingTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 10000, PkScript: derivedAddr.ScriptPubKey},
			{Value: 20000, PkScript: importedScript},
		},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       fundingTx,
		Received: time.Unix(1710002000, 0),
		Status:   db.TxStatusPending,
		Credits:  map[uint32]address.Address{0: nil, 1: nil},
	}))

	spendTx := newRegularTx(
		[]wire.OutPoint{
			{Hash: fundingTx.TxHash(), Index: 0},
			{Hash: fundingTx.TxHash(), Index: 1},
		},
		[]*wire.TxOut{{Value: 29000, PkScript: []byte{0x51}}},
	)
	require.NoError(t, store.CreateTx(t.Context(), db.CreateTxParams{
		WalletID: walletID,
		Tx:       spendTx,
		Received: time.Unix(1710002010, 0),
		Status:   db.TxStatusPending,
	}))

	// Act: List unmined tx details through ListTxDetails.
	details, err := store.ListTxDetails(t.Context(), db.ListTxDetailsQuery{
		WalletID:    walletID,
		StartHeight: -1,
		EndHeight:   -1,
	})

	// Assert: Verify both rows return, index them by hash, and confirm
	// owned output and spend-only input edges carry expected account names.
	require.NoError(t, err)
	require.Len(t, details, 2)

	byHash := map[chainhash.Hash]db.TxDetailInfo{
		details[0].Hash: details[0],
		details[1].Hash: details[1],
	}

	require.Equal(t, []db.TxOwnedOutput{
		{Index: 0, Amount: 10000, AccountName: "savings"},
		{
			Index:       1,
			Amount:      20000,
			AccountName: db.DefaultImportedAccountName,
		},
	}, byHash[fundingTx.TxHash()].OwnedOutputs)
	require.Empty(t, byHash[fundingTx.TxHash()].OwnedInputs)
	require.Empty(t, byHash[spendTx.TxHash()].OwnedOutputs)
	require.Equal(t, []db.TxOwnedInput{
		{Index: 0, Amount: 10000, AccountName: "savings"},
		{
			Index:       1,
			Amount:      20000,
			AccountName: db.DefaultImportedAccountName,
		},
	}, byHash[spendTx.TxHash()].OwnedInputs)
}
