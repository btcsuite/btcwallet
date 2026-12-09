//go:build itest

package itest

import (
	"fmt"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
)

// TestGetAccount verifies that GetAccount correctly retrieves accounts
// by name or account number.
func TestGetAccount(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)

	walletID := newWallet(t, store, "wallet-get-account")

	createAllAccounts(t, store, walletID)

	for _, tc := range AllAccountCases {
		accNumber := uint32(0)

		t.Run(
			"by name-"+tc.Name, func(t *testing.T) {
				query := getAccountQueryByName(walletID, tc.Scope, tc.Name)
				info, err := store.GetAccount(t.Context(), query)
				require.NoError(t, err)
				require.NotNil(t, info)
				requireAccountMatches(t, info, tc)

				if info.AccountNumber != nil {
					accNumber = *info.AccountNumber
				}
			},
		)

		if tc.IsImported {
			continue
		}

		t.Run(fmt.Sprintf("by number-%d-%s", accNumber, tc.Name),
			func(t *testing.T) {
				query := getAccountQueryByNumber(walletID, tc.Scope, accNumber)
				info, err := store.GetAccount(t.Context(), query)
				require.NoError(t, err)
				require.NotNil(t, info)
				requireAccountMatches(t, info, tc)
			},
		)
	}
}

// TestDerivedOnlyNumericAccountSelectors verifies that GetAccount,
// GetAccountSecret, and RenameAccount numeric selectors ignore imported
// accounts on both isolated and coexisting derived slots while preserving
// named lookups.
func TestDerivedOnlyNumericAccountSelectors(t *testing.T) {
	t.Parallel()

	// Arrange: Seed one wallet with derived slot 0, an imported account sharing
	// slot 0, and an imported-only account at slot 1.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-derived-only-selectors")
	scope := db.KeyScopeBIP0084

	createDerivedAccount(t, store, walletID, scope, "derived-zero")

	slotZero, slotOne := uint32(0), uint32(1)
	coexistingName := "coexisting-imported-zero"

	for _, imp := range []struct {
		name   string
		num    uint32
		secret string
	}{
		{
			name:   coexistingName,
			num:    slotZero,
			secret: "imported-zero-secret",
		},
		{
			name:   "imported-only-one",
			num:    slotOne,
			secret: "imported-one-secret",
		},
	} {
		num := imp.num
		_, err := store.CreateImportedAccount(
			t.Context(), db.CreateImportedAccountParams{
				WalletID:            walletID,
				Name:                imp.name,
				Scope:               scope,
				AccountNumber:       &num,
				PublicKey:           RandomBytes(32),
				EncryptedPrivateKey: []byte(imp.secret),
			},
		)
		require.NoError(t, err)
	}

	// Act: Probe numeric GetAccount, GetAccountSecret, and RenameAccount on
	// isolated slot 1 and shared slot 0.
	_, errGetIso := store.GetAccount(
		t.Context(), getAccountQueryByNumber(walletID, scope, slotOne),
	)
	gotZero, errGetZero := store.GetAccount(
		t.Context(), getAccountQueryByNumber(walletID, scope, slotZero),
	)
	_, errSecIso := store.GetAccountSecret(
		t.Context(), db.GetAccountSecretQuery{
			WalletID: walletID, Scope: scope,
			AccountNumber: slotOne,
		},
	)
	secZero, errSecZero := store.GetAccountSecret(
		t.Context(), db.GetAccountSecretQuery{
			WalletID: walletID, Scope: scope,
			AccountNumber: slotZero,
		},
	)
	errRenIso := store.RenameAccount(t.Context(), db.RenameAccountParams{
		WalletID: walletID, Scope: scope, AccountNumber: &slotOne,
		NewName: "should-not-rename-imported",
	})
	errRenZero := store.RenameAccount(t.Context(), db.RenameAccountParams{
		WalletID: walletID, Scope: scope, AccountNumber: &slotZero,
		NewName: "renamed-derived-zero",
	})
	namedImp, errNamed := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, scope, coexistingName,
		),
	)

	// Assert: Numeric lookups reject isolated slot 1, hit only derived slot 0,
	// and leave the coexisting import intact under its original name.
	require.ErrorIs(t, errGetIso, db.ErrAccountNotFound)
	require.NoError(t, errGetZero)
	require.False(t, gotZero.IsImported)
	require.Equal(t, "derived-zero", gotZero.AccountName)
	require.ErrorIs(t, errSecIso, db.ErrAccountNotFound)
	require.NoError(t, errSecZero)
	require.NotEqual(
		t, []byte("imported-zero-secret"), secZero.EncryptedPrivateKey,
	)
	require.ErrorIs(t, errRenIso, db.ErrAccountNotFound)
	require.NoError(t, errRenZero)
	require.NoError(t, errNamed)
	require.True(t, namedImp.IsImported)
	require.Equal(t, coexistingName, namedImp.AccountName)
}

// TestGetAccountWatchOnlyMapping verifies that GetAccount preserves
// representative watch-only flags on read.
func TestGetAccountWatchOnlyMapping(t *testing.T) {
	t.Parallel()

	// Arrange a signing wallet with both a local account and an external
	// public-only account so wallet mode cannot determine both custody flags.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-watch")
	scope := db.KeyScopeBIP0084

	createDerivedAccount(t, store, walletID, scope, "derived")

	_, err := store.CreateImportedAccount(
		t.Context(), db.CreateImportedAccountParams{
			WalletID:  walletID,
			Name:      "imported-xpub",
			Scope:     scope,
			PublicKey: RandomBytes(32),
		},
	)
	require.NoError(t, err)

	// Act by reading both accounts through the persisted account query.
	derived, err := store.GetAccount(
		t.Context(), getAccountQueryByName(walletID, scope, "derived"),
	)
	require.NoError(t, err)

	imported, err := store.GetAccount(
		t.Context(), getAccountQueryByName(
			walletID, scope, "imported-xpub",
		),
	)
	require.NoError(t, err)

	// Assert the external account remains watch-only while the same wallet's
	// locally derived account retains its signing custody.
	require.False(t, derived.IsWatchOnly)
	require.True(t, imported.IsWatchOnly)
}

// TestGetAccountReturnsPublicKeyAndFingerprint verifies that derived and
// imported accounts re-read through GetAccount carry the public key and
// master fingerprint that were persisted at creation. Regression test
// for the pre-fix gap where AccountRowToInfo passed `nil, 0` for both
// fields on the lightweight read path.
func TestGetAccountReturnsPublicKeyAndFingerprint(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-pubkey-roundtrip")
	scope := db.KeyScopeBIP0084

	derived, err := store.CreateDerivedAccount(
		t.Context(), db.CreateDerivedAccountParams{
			WalletID: walletID,
			Scope:    scope,
			Name:     "derived",
		}, SpendableDeriveFn(),
	)
	require.NoError(t, err)
	require.NotEmpty(t, derived.PublicKey)
	require.NotNil(t, derived.MasterKeyFingerprint)
	require.NotZero(t, *derived.MasterKeyFingerprint)

	derivedRead, err := store.GetAccount(
		t.Context(), getAccountQueryByName(walletID, scope, "derived"),
	)
	require.NoError(t, err)
	require.Equal(t, derived.PublicKey, derivedRead.PublicKey)
	require.Equal(t,
		derived.MasterKeyFingerprint, derivedRead.MasterKeyFingerprint,
	)

	// Arrange: The existing imported-key readback also distinguishes an
	// omitted origin from an explicitly supplied all-zero fingerprint.
	zero := uint32(0)

	cases := []struct {
		name        string
		fingerprint *uint32
	}{
		{
			name: "omitted fingerprint",
		},
		{
			name:        "supplied zero fingerprint",
			fingerprint: &zero,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange: Isolate each nullable write with distinct names
			// and keys while reusing the existing wallet and import path.
			// Known distinct numbers also give the test deriver distinct
			// child scripts, so each read observes its own account metadata.
			accountNumber := uint32(i + 1)
			importedPubKey := RandomBytes(32)
			params := db.CreateImportedAccountParams{
				WalletID:            walletID,
				Name:                tc.name,
				Scope:               scope,
				AccountNumber:       &accountNumber,
				PublicKey:           importedPubKey,
				MasterFingerprint:   tc.fingerprint,
				EncryptedPrivateKey: RandomBytes(32),
			}

			// Act: Create the account and independently read its row;
			// allocate and re-read a child to exercise both address
			// projections of the same nullable account fingerprint.
			created, createErr := store.CreateImportedAccount(
				t.Context(), params,
			)
			importedRead, readErr := store.GetAccount(
				t.Context(), getAccountQueryByName(
					walletID, scope, tc.name,
				),
			)

			require.NoError(t, createErr)
			child := newDerivedAddress(
				t, store, walletID, scope, tc.name, false,
			)
			childRead, childReadErr := store.GetAddress(
				t.Context(), db.GetAddressQuery{
					WalletID:     walletID,
					ScriptPubKey: child.ScriptPubKey,
				},
			)

			// Assert: Account and child results preserve the supplied
			// presence and value; SQL NULL cannot invent a zero origin.
			require.NoError(t, readErr)
			require.NoError(t, childReadErr)
			require.Equal(t, importedPubKey, importedRead.PublicKey)
			require.Equal(t, tc.fingerprint,
				created.MasterKeyFingerprint)
			require.Equal(t, tc.fingerprint,
				importedRead.MasterKeyFingerprint)
			require.Equal(t, tc.fingerprint,
				child.MasterKeyFingerprint)
			require.Equal(t, tc.fingerprint,
				childRead.MasterKeyFingerprint)
		})
	}
}

// TestGetAccountPopulatesBalance verifies that GetAccount returns the
// confirmed and unconfirmed UTXO totals on the AccountInfo, sourced from
// the Store's committed UTXO view.
func TestGetAccountPopulatesBalance(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-balance")
	scope := db.KeyScopeBIP0084

	queries := store.Queries()
	syncBlock := CreateBlockFixture(t, queries, walletID, 200)
	confirmedBlock := CreateBlockFixture(t, queries, walletID, 100)

	err := store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: walletID,
			SyncedTo: &syncBlock,
		},
	)
	require.NoError(t, err)

	createDerivedAccount(t, store, walletID, scope, "funded")
	createDerivedAccount(t, store, walletID, scope, "empty")

	addr := newDerivedAddress(t, store, walletID, scope, "funded", false)

	confirmedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 24000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       confirmedTx,
			Received: time.Unix(1710000000, 0),
			Block:    &confirmedBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	unconfirmedTx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 26000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       unconfirmedTx,
			Received: time.Unix(1710000100, 0),
			Status:   db.TxStatusPending,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	funded, err := store.GetAccount(
		t.Context(), getAccountQueryByName(walletID, scope, "funded"),
	)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(24000), funded.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(26000), funded.UnconfirmedBalance)

	byNumber, err := store.GetAccount(
		t.Context(),
		getAccountQueryByNumber(
			walletID, scope,
			accountNumberNotNil(t, funded.AccountNumber),
		),
	)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(24000), byNumber.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(26000), byNumber.UnconfirmedBalance)

	empty, err := store.GetAccount(
		t.Context(), getAccountQueryByName(walletID, scope, "empty"),
	)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(0), empty.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(0), empty.UnconfirmedBalance)
}

// TestAccountReadsFollowCommittedWrites verifies that account reads served
// from the Store cache follow each committed account write, checked one
// write at a time: a new address advances the account's key count, and a
// rename moves the account to a name that was looked up while it did not
// exist.
func TestAccountReadsFollowCommittedWrites(t *testing.T) {
	t.Parallel()

	// Arrange: one account, read before the first write.
	store := NewTestStore(t)
	walletID := newWallet(t, store, "account-reads-follow-writes")
	scope := db.KeyScopeBIP0084

	const (
		oldName = "before-rename"
		newName = "after-rename"
	)

	createDerivedAccount(t, store, walletID, scope, oldName)

	byOldName := getAccountQueryByName(walletID, scope, oldName)
	byNewName := getAccountQueryByName(walletID, scope, newName)
	byNumber := getAccountQueryByNumber(walletID, scope, 0)
	listQuery := db.ListAccountsQuery{WalletID: walletID, Scope: &scope}

	warm, err := store.GetAccount(t.Context(), byOldName)
	require.NoError(t, err)
	require.Zero(t, warm.ExternalKeyCount)

	listed, err := store.ListAccounts(t.Context(), listQuery)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Zero(t, listed[0].ExternalKeyCount)

	// Act: allocate one external address.
	newDerivedAddress(t, store, walletID, scope, oldName, false)

	// Assert: single and list reads see the new key count.
	counted, err := store.GetAccount(t.Context(), byOldName)
	require.NoError(t, err)
	require.Equal(t, uint32(1), counted.ExternalKeyCount)

	numbered, err := store.GetAccount(t.Context(), byNumber)
	require.NoError(t, err)
	require.Equal(t, uint32(1), numbered.ExternalKeyCount)

	listed, err = store.ListAccounts(t.Context(), listQuery)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, uint32(1), listed[0].ExternalKeyCount)

	_, err = store.GetAccount(t.Context(), byNewName)
	require.ErrorIs(t, err, db.ErrAccountNotFound)

	// Act: rename the account.
	err = store.RenameAccount(
		t.Context(), db.RenameAccountParams{
			WalletID: walletID,
			Scope:    scope,
			OldName:  oldName,
			NewName:  newName,
		},
	)
	require.NoError(t, err)

	// Assert: every selector follows the rename.
	_, err = store.GetAccount(t.Context(), byOldName)
	require.ErrorIs(t, err, db.ErrAccountNotFound)

	renamed, err := store.GetAccount(t.Context(), byNewName)
	require.NoError(t, err)
	require.Equal(t, uint32(1), renamed.ExternalKeyCount)

	numbered, err = store.GetAccount(t.Context(), byNumber)
	require.NoError(t, err)
	require.Equal(t, newName, numbered.AccountName)

	listed, err = store.ListAccounts(t.Context(), listQuery)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, newName, listed[0].AccountName)
}

// TestAccountBalancesFollowSpendEligibility verifies that GetAccount and
// ListAccounts apply the same eligibility rules to each credit's creator and
// claimant. Credits spent by confirmed or pending transactions are excluded, a
// failed spender releases its credit, and a failed unconfirmed creator
// contributes nothing. This guards the committed UTXO view, which evaluates the
// recursive eligibility views over unconfirmed rows only. Conflicting branches
// are covered by TestBalanceReturnsTotalAndLocked, and empty accounts by
// TestGetAccountPopulatesBalance and TestListAccountsPopulatesBalance.
func TestAccountBalancesFollowSpendEligibility(t *testing.T) {
	t.Parallel()

	// Arrange: Record confirmed and unconfirmed credits for two accounts,
	// then claim or fail them in every way the views distinguish.
	store := NewTestStore(t)
	queries := store.Queries()
	walletID := newWallet(t, store, "wallet-account-balance-eligibility")
	scope := db.KeyScopeBIP0084

	fundBlock := CreateBlockFixture(t, queries, walletID, 100)
	spendBlock := CreateBlockFixture(t, queries, walletID, 200)
	syncBlock := CreateBlockFixture(t, queries, walletID, 300)

	err := store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: walletID,
			SyncedTo: &syncBlock,
		},
	)
	require.NoError(t, err)

	const (
		claimsName  = "claims"
		pendingName = "pending"
	)

	createDerivedAccount(t, store, walletID, scope, claimsName)
	createDerivedAccount(t, store, walletID, scope, pendingName)

	claimsScript := newDerivedAddress(
		t, store, walletID, scope, claimsName, false,
	).ScriptPubKey
	pendingScript := newDerivedAddress(
		t, store, walletID, scope, pendingName, false,
	).ScriptPubKey
	externalScript := []byte{0x51}

	record := func(tx *wire.MsgTx, block *db.Block, status db.TxStatus,
		credits map[uint32]address.Address) {

		t.Helper()

		err := store.CreateTx(
			t.Context(), db.CreateTxParams{
				WalletID: walletID,
				Tx:       tx,
				Received: time.Unix(1710000500, 0),
				Block:    block,
				Status:   status,
				Credits:  credits,
			},
		)
		require.NoError(t, err)
	}

	invalidate := func(tx *wire.MsgTx) {
		t.Helper()

		err := store.InvalidateUnminedTx(
			t.Context(), db.InvalidateUnminedTxParams{
				WalletID: walletID,
				Txid:     tx.TxHash(),
			},
		)
		require.NoError(t, err)
	}

	spend := func(outpoint wire.OutPoint, value int64) *wire.MsgTx {
		return newRegularTx(
			[]wire.OutPoint{outpoint},
			[]*wire.TxOut{{Value: value, PkScript: externalScript}},
		)
	}

	// The claims account holds four confirmed credits: one unspent, one
	// spent by a confirmed transaction, one reserved by a pending spender
	// and one whose pending spender later fails.
	fund := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{
			{Value: 10000, PkScript: claimsScript},
			{Value: 20000, PkScript: claimsScript},
			{Value: 40000, PkScript: claimsScript},
			{Value: 80000, PkScript: claimsScript},
		},
	)
	record(
		fund, &fundBlock, db.TxStatusPublished,
		map[uint32]address.Address{0: nil, 1: nil, 2: nil, 3: nil},
	)

	fundHash := fund.TxHash()
	record(
		spend(wire.OutPoint{Hash: fundHash, Index: 1}, 19000), &spendBlock,
		db.TxStatusPublished, nil,
	)
	record(
		spend(wire.OutPoint{Hash: fundHash, Index: 2}, 39000), nil,
		db.TxStatusPending, nil,
	)

	failedSpend := spend(wire.OutPoint{Hash: fundHash, Index: 3}, 79000)
	record(failedSpend, nil, db.TxStatusPending, nil)
	invalidate(failedSpend)

	// The pending account holds one eligible unconfirmed credit and one from
	// a failed creator.
	pendingCredits := map[uint32]address.Address{0: nil}
	eligible := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 1000, PkScript: pendingScript}},
	)
	record(eligible, nil, db.TxStatusPending, pendingCredits)

	failedCredit := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 2000, PkScript: pendingScript}},
	)
	record(failedCredit, nil, db.TxStatusPending, pendingCredits)
	invalidate(failedCredit)

	type balances struct {
		confirmed   btcutil.Amount
		unconfirmed btcutil.Amount
	}

	want := map[string]balances{
		claimsName:  {confirmed: 90000},
		pendingName: {unconfirmed: 1000},
	}

	// Act: Read every account through both point and list paths.
	got := make(map[string]balances, len(want))
	for name := range want {
		info, err := store.GetAccount(
			t.Context(), getAccountQueryByName(walletID, scope, name),
		)
		require.NoError(t, err)

		got[name] = balances{
			confirmed:   info.ConfirmedBalance,
			unconfirmed: info.UnconfirmedBalance,
		}
	}

	listQueries := map[string]db.ListAccountsQuery{
		"all":   {WalletID: walletID},
		"scope": {WalletID: walletID, Scope: &scope},
	}

	listed := make(map[string]map[string]balances, len(listQueries))
	for label, query := range listQueries {
		accounts, err := store.ListAccounts(t.Context(), query)
		require.NoError(t, err)

		listed[label] = make(map[string]balances, len(accounts))
		for _, account := range accounts {
			listed[label][account.AccountName] = balances{
				confirmed:   account.ConfirmedBalance,
				unconfirmed: account.UnconfirmedBalance,
			}
		}
	}

	// Assert: Both paths count exactly the unspent eligible credits.
	require.Equal(t, want, got)

	for label, byName := range listed {
		for name, wantBalance := range want {
			require.Contains(t, byName, name, label)
			require.Equal(t, wantBalance, byName[name], "%s: %s", label,
				name)
		}
	}
}

// TestGetAccountSkipBalanceZerosFields verifies that GetAccount with
// SkipBalance=true leaves the balance fields at zero on both the by-name
// and by-number selectors even when UTXOs exist on the account.
func TestGetAccountSkipBalanceZerosFields(t *testing.T) {
	t.Parallel()

	store := NewTestStore(t)
	walletID := newWallet(t, store, "wallet-get-balance-skip")
	scope := db.KeyScopeBIP0084

	queries := store.Queries()
	syncBlock := CreateBlockFixture(t, queries, walletID, 200)
	confirmedBlock := CreateBlockFixture(t, queries, walletID, 100)

	err := store.UpdateWallet(
		t.Context(), db.UpdateWalletParams{
			WalletID: walletID,
			SyncedTo: &syncBlock,
		},
	)
	require.NoError(t, err)

	createDerivedAccount(t, store, walletID, scope, "funded")

	addr := newDerivedAddress(t, store, walletID, scope, "funded", false)

	tx := newRegularTx(
		[]wire.OutPoint{randomOutPoint()},
		[]*wire.TxOut{{Value: 24000, PkScript: addr.ScriptPubKey}},
	)
	err = store.CreateTx(
		t.Context(), db.CreateTxParams{
			WalletID: walletID,
			Tx:       tx,
			Received: time.Unix(1710000200, 0),
			Block:    &confirmedBlock,
			Status:   db.TxStatusPublished,
			Credits:  map[uint32]address.Address{0: nil},
		},
	)
	require.NoError(t, err)

	byNameQuery := getAccountQueryByName(walletID, scope, "funded")
	byNameQuery.SkipBalance = true

	infoByName, err := store.GetAccount(t.Context(), byNameQuery)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(0), infoByName.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(0), infoByName.UnconfirmedBalance)

	byNumberQuery := getAccountQueryByNumber(
		walletID, scope, accountNumberNotNil(t, infoByName.AccountNumber),
	)
	byNumberQuery.SkipBalance = true

	infoByNumber, err := store.GetAccount(t.Context(), byNumberQuery)
	require.NoError(t, err)
	require.Equal(t, btcutil.Amount(0), infoByNumber.ConfirmedBalance)
	require.Equal(t, btcutil.Amount(0), infoByNumber.UnconfirmedBalance)
}

// TestGetAccountNotFound verifies that GetAccount returns ErrAccountNotFound
// when querying a non-existent account.
func TestGetAccountNotFound(t *testing.T) {
	t.Parallel()

	scope := db.KeyScopeBIP0084

	t.Run("by name", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)
		walletID := newWallet(t, store, "wallet-get-account-not-found-name")
		createAllAccounts(t, store, walletID)

		query := getAccountQueryByName(walletID, scope, "non-existent")
		info, err := store.GetAccount(t.Context(), query)
		require.ErrorIs(t, err, db.ErrAccountNotFound)
		require.Nil(t, info)
	})

	t.Run("by number", func(t *testing.T) {
		t.Parallel()

		store := NewTestStore(t)
		walletID := newWallet(t, store, "wallet-get-account-not-found-number")
		createAllAccounts(t, store, walletID)

		query := getAccountQueryByNumber(walletID, scope, 99999)
		info, err := store.GetAccount(t.Context(), query)
		require.ErrorIs(t, err, db.ErrAccountNotFound)
		require.Nil(t, info)
	})
}
