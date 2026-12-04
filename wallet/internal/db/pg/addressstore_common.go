package pg

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// Verify the PostgreSQL Store implements the full db.AddressStore interface.
var _ db.AddressStore = (*Store)(nil)

// errUnknownAddressRowType is returned when an address row has an
// unrecognized concrete type.
var errUnknownAddressRowType = errors.New("unknown address row type")

// addressSecretRowToSecret converts a PostgreSQL address secret row to an
// AddressSecret struct.
func addressSecretRowToSecret(
	row sqlc.GetAddressSecretRow) (*db.AddressSecret, error) {

	return db.AddressSecretRowToSecret(db.AddressSecretRow{
		AddressID:        row.AddressID,
		EncryptedPrivKey: row.EncryptedPrivKey,
		EncryptedScript:  row.EncryptedScript,

		// SQL script ciphertext is always encrypted under the script
		// key; only kvdb records a per-row choice.
		ScriptIsSecret: true,
	})
}

// addressSecretByIDRowToSecret converts a PostgreSQL ID-selected secret row to
// the shared database type.
func addressSecretByIDRowToSecret(
	row sqlc.GetAddressSecretByIDRow) (*db.AddressSecret, error) {

	return db.AddressSecretRowToSecret(db.AddressSecretRow{
		AddressID:        row.AddressID,
		EncryptedPrivKey: row.EncryptedPrivKey,
		EncryptedScript:  row.EncryptedScript,
		ScriptIsSecret:   true,
	})
}

// addressInfoRow is a type constraint that unifies all PostgreSQL address
// row types that share the same field structure. This enables a single
// generic conversion function to handle all address query result types.
type addressInfoRow interface {
	sqlc.GetAddressByScriptPubKeyRow |
		sqlc.GetAddressByScriptPubKeyWithBalanceRow |
		sqlc.ListAddressesByAccountRow |
		sqlc.GetOldestUnusedAddressRow |
		sqlc.ListAddressesByScriptPubKeysRow |
		sqlc.ListRawImportedAddressesRow
}

// addressRowToInfo converts a PostgreSQL address row to an AddressInfo struct.
func addressRowToInfo[T addressInfoRow](row T) (*db.AddressInfo, error) {
	// Raw-capable queries expose private-key custody without account identity;
	// the shared converter still supplies the existing HD account custody.
	switch base := any(row).(type) {
	case sqlc.GetAddressByScriptPubKeyRow:
		return addressFieldsToInfo(
			base.ID, base.DerivedAddressID, base.AccountID,
			base.AccountNumber, base.AccountName, base.MasterFingerprint,
			base.Purpose, base.CoinType, base.ScriptTypeID,
			base.AddressBranch, base.AddressIndex, base.IsDerived,
			base.AccountIsDerived, base.ScriptPubKey,
			base.PubKey, base.CreatedAt,
			base.IsWatchOnly, base.HasScript, base.IsUsed,
		)

	case sqlc.GetAddressByScriptPubKeyWithBalanceRow:
		// Keep the metadata projection identical to the point read.
		// The Store applies the separately requested balance.
		return addressFieldsToInfo(
			base.ID, base.DerivedAddressID, base.AccountID,
			base.AccountNumber, base.AccountName, base.MasterFingerprint,
			base.Purpose, base.CoinType, base.ScriptTypeID,
			base.AddressBranch, base.AddressIndex, base.IsDerived,
			base.AccountIsDerived, base.ScriptPubKey,
			base.PubKey, base.CreatedAt,
			base.IsWatchOnly, base.HasScript, base.IsUsed,
		)

	case sqlc.ListAddressesByScriptPubKeysRow:
		return addressFieldsToInfo(
			base.ID, base.DerivedAddressID, base.AccountID,
			base.AccountNumber, base.AccountName, base.MasterFingerprint,
			base.Purpose, base.CoinType, base.ScriptTypeID,
			base.AddressBranch, base.AddressIndex, base.IsDerived,
			base.AccountIsDerived, base.ScriptPubKey,
			base.PubKey, base.CreatedAt,
			base.IsWatchOnly, base.HasScript, base.IsUsed,
		)

	case sqlc.ListRawImportedAddressesRow:
		return addressFieldsToInfo(
			base.ID, base.DerivedAddressID, base.AccountID,
			base.AccountNumber, base.AccountName, base.MasterFingerprint,
			base.Purpose, base.CoinType, base.ScriptTypeID,
			base.AddressBranch, base.AddressIndex, base.IsDerived,
			base.AccountIsDerived, base.ScriptPubKey,
			base.PubKey, base.CreatedAt,
			base.IsWatchOnly, base.HasScript, base.IsUsed,
		)

	case sqlc.ListAddressesByAccountRow:
		info, err := addressFieldsToInfo(
			base.ID,
			sql.NullInt64{Int64: base.DerivedAddressID, Valid: true},
			sql.NullInt64{Int64: base.AccountID, Valid: true},
			base.AccountNumber,
			sql.NullString{String: base.AccountName, Valid: true},
			base.MasterFingerprint,
			sql.NullInt64{Int64: base.Purpose, Valid: true},
			sql.NullInt64{Int64: base.CoinType, Valid: true},
			base.ScriptTypeID,
			sql.NullInt16{Int16: base.AddressBranch, Valid: true},
			sql.NullInt64{Int64: base.AddressIndex, Valid: true},
			base.IsDerived,
			sql.NullBool{Bool: base.AccountIsDerived, Valid: true},
			base.ScriptPubKey, base.PubKey, base.CreatedAt,
			base.WalletIsWatchOnly, base.HasScript, base.IsUsed,
		)
		if err != nil {
			return nil, err
		}

		// The existing account join supplies receiving policy without a
		// separate lookup or hiding this child from ordinary address lists.
		info.NoChainSync = base.NoChainSync

		return info, nil

	case sqlc.GetOldestUnusedAddressRow:
		// The query only returns children without utxos, so the row is
		// unused by construction.
		info, err := addressFieldsToInfo(
			base.ID,
			sql.NullInt64{Int64: base.DerivedAddressID, Valid: true},
			sql.NullInt64{Int64: base.AccountID, Valid: true},
			base.AccountNumber,
			sql.NullString{String: base.AccountName, Valid: true},
			base.MasterFingerprint,
			sql.NullInt64{Int64: base.Purpose, Valid: true},
			sql.NullInt64{Int64: base.CoinType, Valid: true},
			base.ScriptTypeID,
			sql.NullInt16{Int16: base.AddressBranch, Valid: true},
			sql.NullInt64{Int64: base.AddressIndex, Valid: true},
			base.IsDerived,
			sql.NullBool{Bool: base.AccountIsDerived, Valid: true},
			base.ScriptPubKey, base.PubKey, base.CreatedAt,
			base.WalletIsWatchOnly, base.HasScript, false,
		)
		if err != nil {
			return nil, err
		}

		info.NoChainSync = base.NoChainSync

		return info, nil

	default:
		return nil, fmt.Errorf("%w: %T", errUnknownAddressRowType, row)
	}
}

// addressFieldsToInfo converts common PostgreSQL address query fields to
// AddressInfo.
func addressFieldsToInfo(id int64, derivedAddressID sql.NullInt64,
	accountID sql.NullInt64, accountNumber sql.NullInt64,
	accountName sql.NullString, masterFingerprint sql.NullInt64,
	purpose sql.NullInt64, coinType sql.NullInt64,
	scriptTypeID int16, addressBranch sql.NullInt16,
	addressIndex sql.NullInt64, isDerived bool,
	accountIsDerived sql.NullBool, scriptPubKey []byte, pubKey []byte,
	createdAt time.Time, isWatchOnly bool,
	hasScript bool, isUsed bool) (*db.AddressInfo, error) {

	branch := sql.NullInt64{
		Int64: int64(addressBranch.Int16),
		Valid: addressBranch.Valid,
	}

	return db.AddressRowToInfo(db.AddressInfoRow[int16]{
		ID:                id,
		DerivedAddressID:  derivedAddressID,
		AccountID:         accountID,
		AccountNumber:     accountNumber,
		AccountName:       accountName,
		MasterFingerprint: masterFingerprint,
		Purpose:           purpose,
		CoinType:          coinType,
		TypeID:            scriptTypeID,
		IsDerived:         isDerived,
		AccountIsDerived:  accountIsDerived,
		IsWatchOnly:       isWatchOnly,
		HasScript:         hasScript,
		CreatedAt:         createdAt,
		AddressBranch:     branch,
		AddressIndex:      addressIndex,
		ScriptPubKey:      scriptPubKey,
		PubKey:            pubKey,
		IsUsed:            isUsed,
		IDToAddrType:      db.IDToAddressType[int16],
	})
}
