package db

import (
	"database/sql"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// newCacheRowFixture constructs an unpopulated UtxoCacheRow and its address
// shape for SetAddress tests.
func newCacheRowFixture(hashByte byte, name string,
	isDerived bool) (UtxoCacheRow, UtxoAddressShape) {

	row := UtxoCacheRow{
		Info: UtxoInfo{
			OutPoint:    wire.OutPoint{Hash: chainhash.Hash{hashByte}},
			AccountName: name,
		},
		Published: true,
	}
	shape := UtxoAddressShape{
		IsDerived:        true,
		DerivedAddressID: sqlNullInt64(int64(hashByte)),
		AccountID:        sqlNullInt64(10 + int64(hashByte)),
		AccountIsDerived: sql.NullBool{Bool: isDerived, Valid: true},
		AccountNumber:    sqlNullInt64(0),
	}

	return row, shape
}

// TestUtxoCacheRowSetAddressIsolatesNumericIndex verifies that SetAddress
// populates UtxoCacheRow.Account only for wallet-derived accounts, preventing
// numeric UTXO queries from matching coexisting imported accounts.
func TestUtxoCacheRowSetAddressIsolatesNumericIndex(t *testing.T) {
	t.Parallel()

	// Arrange: Build one derived account-0 row and one imported account-0 row
	// shape alongside an empty cache view.
	derivedRow, derivedShape := newCacheRowFixture(1, "default", true)
	importedRow, importedShape := newCacheRowFixture(2, "ext-zero", false)
	purpose := sqlNullInt64(int64(KeyScopeBIP0084.Purpose))
	coin := sqlNullInt64(int64(KeyScopeBIP0084.Coin))
	typeID := int64(WitnessPubKey)

	scope := KeyScopeBIP0084
	accountZero := uint32(0)
	importedName := "ext-zero"

	// Act: Populate both rows via SetAddress, load them into UtxoCache, and
	// query cached UTXOs by numeric account 0 and imported account name.
	errDerSet := derivedRow.SetAddress(
		derivedShape, typeID, purpose, coin, false,
	)
	errImpSet := importedRow.SetAddress(
		importedShape, typeID, purpose, coin, false,
	)

	update := UtxoUpdate{Rows: []UtxoCacheRow{derivedRow, importedRow}}
	update.prepareRows()

	cache := UtxoCache{wallets: map[uint32]*walletUtxoView{1: {}}}
	cache.wallets[1].apply(update)

	byNumber, errNum := cache.ListUTXOs(t.Context(), ListUtxosQuery{
		WalletID: 1,
		Scope:    &scope,
		Account:  &accountZero,
	}, time.Now())
	byName, errName := cache.ListUTXOs(t.Context(), ListUtxosQuery{
		WalletID:    1,
		Scope:       &scope,
		AccountName: &importedName,
	}, time.Now())

	// Assert: Both SetAddress calls succeed, imported rows leave Account
	// unset, numeric queries match only derived rows, and name queries match
	// imported rows.
	require.NoError(t, errDerSet)
	require.NoError(t, errImpSet)
	require.NoError(t, errNum)
	require.NoError(t, errName)
	require.False(t, importedRow.Account.Valid)
	require.Equal(t, sqlNullInt64(0), derivedRow.Account)
	require.Len(t, byNumber, 1)
	require.Equal(t, derivedRow.Info.OutPoint, byNumber[0].OutPoint)
	require.Len(t, byName, 1)
	require.Equal(t, importedRow.Info.OutPoint, byName[0].OutPoint)
}
