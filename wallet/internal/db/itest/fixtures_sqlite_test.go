//go:build itest && !test_db_postgres

package itest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dberr "github.com/btcsuite/btcwallet/wallet/internal/db/err"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
	sqlitedriver "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	errUnexpectedDeletedRows = errors.New("unexpected deleted row count")
	errUnexpectedUpdatedRows = errors.New("unexpected updated row count")
)

// SQLite constraint constants expose exact extended codes to shared tests.
const (
	driverConstraintNotNull   = sqlite3.SQLITE_CONSTRAINT_NOTNULL
	driverConstraintCheck     = sqlite3.SQLITE_CONSTRAINT_CHECK
	driverConstraintImmutable = sqlite3.SQLITE_CONSTRAINT_TRIGGER
)

// insertWalletBlockParams lets the shared test use SQLite's native height type.
type insertWalletBlockParams = sqlc.InsertWalletBlockParams

// getWalletBlocksInRangeParams keeps SQLite's int64 bounds so the shared
// regression can check the stored block through the native query.
type getWalletBlocksInRangeParams = sqlc.GetWalletBlocksInRangeParams

// testBackend returns the SQL backend expected by SQLite itests.
func testBackend() dberr.Backend {
	return dberr.BackendSQLite
}

// requireConstraintSQLError verifies that a real SQLite constraint failure
// reaches callers as the shared SQL error wrapper.
func requireConstraintSQLError(t *testing.T, err error) {
	t.Helper()

	var sqlErr *dberr.SQLError
	require.ErrorAs(t, err, &sqlErr)
	require.Equal(t, testBackend(), sqlErr.Backend)
	require.Equal(t, dberr.ReasonConstraint, sqlErr.Reason)
	require.Equal(t, dberr.ClassPermanent, sqlErr.Class())
	require.ErrorIs(t, err, sqlErr)
}

// requireDriverConstraintError checks an exact or primary SQLite code.
func requireDriverConstraintError(t *testing.T, err error,
	expected ...int) {

	t.Helper()

	const mask = 0xff

	var sqliteErr *sqlitedriver.Error
	require.ErrorAs(t, err, &sqliteErr)
	require.LessOrEqual(t, len(expected), 1)

	if len(expected) == 0 {
		require.Equal(t, sqlite3.SQLITE_CONSTRAINT, sqliteErr.Code()&mask)
		return
	}

	require.Equal(t, expected[0], sqliteErr.Code())
}

// CreateBlockFixture inserts history owned by the given Wallet and returns it.
func CreateBlockFixture(t *testing.T, queries *sqlc.Queries,
	walletID, height uint32) db.Block {

	t.Helper()

	block := NewBlockFixture(height)
	err := queries.InsertWalletBlock(
		t.Context(), sqlc.InsertWalletBlockParams{
			WalletID:       int64(walletID),
			BlockHeight:    int64(block.Height),
			HeaderHash:     block.Hash[:],
			BlockTimestamp: block.Timestamp.Unix(),
		},
	)
	require.NoError(t, err, "failed to insert block")

	return block
}

// CreateAccountWithNumber creates an account with a specific account number.
// Used to test account number overflow without creating billions of accounts.
func CreateAccountWithNumber(t *testing.T, queries *sqlc.Queries,
	scopeID int64, accountNumber uint32, name string) {

	t.Helper()

	account, err := queries.CreateDerivedAccount(
		t.Context(), sqlc.CreateDerivedAccountParams{
			ScopeID:     scopeID,
			AccountName: name,
			AccountNumber: sql.NullInt64{
				Int64: int64(accountNumber),
				Valid: true,
			},
			PublicKey:         RandomBytes(32),
			MasterFingerprint: sql.NullInt64{},
		},
	)
	require.NoError(t, err)
	require.Equal(t, int64(accountNumber), account.AccountNumber.Int64)
}

// createDerivedAccountRaw inserts a derived account directly through the
// database so tests can validate wallet/scope ownership invariants.
func createDerivedAccountRaw(t *testing.T, dbConn *sql.DB, walletID uint32,
	scopeID int64, accountNumber uint32, name string) error {

	t.Helper()

	const stmt = `
		INSERT INTO accounts (
			wallet_id,
			scope_id,
			account_name,
			is_derived,
			account_number,
			public_key
		) VALUES (?, ?, ?, TRUE, ?, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), scopeID, name,
		int64(accountNumber), RandomBytes(32),
	)

	return err
}

// createImportedAccountRaw inserts an imported account directly through the
// database so tests can validate wallet/scope ownership invariants.
func createImportedAccountRaw(t *testing.T, dbConn *sql.DB, walletID uint32,
	scopeID int64, name string) error {

	t.Helper()

	const stmt = `
		INSERT INTO accounts (
			wallet_id,
			scope_id,
			account_name,
			is_derived,
			public_key
		) VALUES (?, ?, ?, FALSE, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), scopeID, name, RandomBytes(32),
	)

	return err
}

// createImportedAccountWithNullNoChainSyncRaw bypasses the typed Store bool so
// tests can verify SQLite rejects a missing account synchronization policy.
func createImportedAccountWithNullNoChainSyncRaw(t *testing.T,
	dbConn *sql.DB, walletID uint32, scopeID int64, name string) error {

	t.Helper()

	const stmt = `
		INSERT INTO accounts (
			wallet_id,
			scope_id,
			account_name,
			is_derived,
			no_chain_sync,
			public_key
		) VALUES (?, ?, ?, FALSE, NULL, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), scopeID, name, RandomBytes(32),
	)

	return err
}

// updateAccountNoChainSyncRaw bypasses the immutable Store API so tests can
// verify SQLite rejects changes to an account's synchronization policy.
func updateAccountNoChainSyncRaw(t *testing.T, dbConn *sql.DB,
	accountID int64, noChainSync bool) error {

	t.Helper()

	const stmt = `
		UPDATE accounts
		SET no_chain_sync = ?
		WHERE id = ?`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, noChainSync, accountID,
	)

	return err
}

// updateAccountNumberRaw updates an account number directly so tests can
// validate database-level account identity immutability.
func updateAccountNumberRaw(t *testing.T, dbConn *sql.DB,
	accountID int64, accountNumber uint32) error {

	t.Helper()

	const stmt = `
		UPDATE accounts
		SET account_number = ?
		WHERE id = ?`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, int64(accountNumber), accountID,
	)

	return err
}

// insertAccountSecretRaw inserts an account secret directly through the
// database so tests can validate watch-only triggers on account_secrets.
func insertAccountSecretRaw(t *testing.T, dbConn *sql.DB, accountID int64,
	encryptedPrivateKey []byte) error {

	t.Helper()

	const stmt = `
		INSERT INTO account_secrets (
			account_id,
			encrypted_private_key
		) VALUES (?, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, accountID, encryptedPrivateKey,
	)

	return err
}

// updateAccountSecretRaw updates an account secret directly through the
// database so tests can validate watch-only triggers on account_secrets.
func updateAccountSecretRaw(t *testing.T, dbConn *sql.DB, accountID int64,
	encryptedPrivateKey []byte) error {

	t.Helper()

	const stmt = `
		UPDATE account_secrets
		SET encrypted_private_key = ?
		WHERE account_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, encryptedPrivateKey, accountID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// deleteKeyScopeSecretRaw deletes a key-scope secret row directly through the
// database so tests can verify or reset absent-row state.
func deleteKeyScopeSecretRaw(t *testing.T, dbConn *sql.DB,
	scopeID int64) error {

	t.Helper()

	const stmt = `
		DELETE FROM key_scope_secrets
		WHERE scope_id = ?`

	result, err := dbConn.ExecContext(t.Context(), stmt, scopeID)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows > 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedDeletedRows, rows)
	}

	return nil
}

// insertKeyScopeSecretRaw inserts a key-scope secret directly through the
// database so tests can validate watch-only triggers on key_scope_secrets.
func insertKeyScopeSecretRaw(t *testing.T, dbConn *sql.DB, scopeID int64,
	encryptedCoinPrivKey []byte) error {

	t.Helper()

	const stmt = `
		INSERT INTO key_scope_secrets (
			scope_id,
			encrypted_coin_priv_key
		) VALUES (?, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, scopeID, encryptedCoinPrivKey,
	)

	return err
}

// updateKeyScopeSecretRaw updates a key-scope secret directly through the
// database so tests can validate watch-only triggers on key_scope_secrets.
func updateKeyScopeSecretRaw(t *testing.T, dbConn *sql.DB, scopeID int64,
	encryptedCoinPrivKey []byte) error {

	t.Helper()

	const stmt = `
		UPDATE key_scope_secrets
		SET encrypted_coin_priv_key = ?
		WHERE scope_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, encryptedCoinPrivKey, scopeID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// deleteWalletSecretRaw deletes a wallet secret row directly through the
// database so tests can re-exercise wallet_secrets insert triggers.
func deleteWalletSecretRaw(t *testing.T, dbConn *sql.DB,
	walletID uint32) error {

	t.Helper()

	const stmt = `
		DELETE FROM wallet_secrets
		WHERE wallet_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID),
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedDeletedRows, rows)
	}

	return nil
}

// insertWalletSecretRaw inserts a wallet secret directly through the database
// so tests can validate watch-only triggers on wallet_secrets.
func insertWalletSecretRaw(t *testing.T, dbConn *sql.DB, walletID uint32,
	masterPrivParams []byte, encryptedCryptoPrivKey []byte,
	encryptedCryptoScriptKey []byte, encryptedMasterHDPrivKey []byte) error {

	t.Helper()

	const stmt = `
		INSERT INTO wallet_secrets (
			wallet_id,
			master_priv_params,
			encrypted_crypto_priv_key,
			encrypted_crypto_script_key,
			encrypted_master_hd_priv_key
		) VALUES (?, ?, ?, ?, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), masterPrivParams,
		encryptedCryptoPrivKey, encryptedCryptoScriptKey,
		encryptedMasterHDPrivKey,
	)

	return err
}

// updateWalletSecretRaw updates a wallet secret directly through the database
// so tests can validate watch-only triggers on wallet_secrets.
func updateWalletSecretRaw(t *testing.T, dbConn *sql.DB, walletID uint32,
	masterPrivParams []byte, encryptedCryptoPrivKey []byte,
	encryptedCryptoScriptKey []byte, encryptedMasterHDPrivKey []byte) error {

	t.Helper()

	const stmt = `
		UPDATE wallet_secrets
		SET master_priv_params = ?,
			encrypted_crypto_priv_key = ?,
			encrypted_crypto_script_key = ?,
			encrypted_master_hd_priv_key = ?
		WHERE wallet_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, masterPrivParams, encryptedCryptoPrivKey,
		encryptedCryptoScriptKey, encryptedMasterHDPrivKey, int64(walletID),
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateWalletWatchOnlyRaw updates the watch-only flag directly through the
// database so tests can validate its immutability trigger.
func updateWalletWatchOnlyRaw(t *testing.T, dbConn *sql.DB, walletID uint32,
	isWatchOnly bool) error {

	t.Helper()

	const stmt = `
		UPDATE wallets
		SET is_watch_only = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, isWatchOnly, int64(walletID),
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateKeyScopeWalletIDRaw updates a key scope wallet_id directly through the
// database so tests can validate its immutability trigger.
func updateKeyScopeWalletIDRaw(t *testing.T, dbConn *sql.DB, scopeID int64,
	walletID uint32) error {

	t.Helper()

	const stmt = `
		UPDATE key_scopes
		SET wallet_id = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), scopeID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// reparentAccountRaw updates an account wallet/scope pair directly through the
// database so tests can validate wallet ownership immutability after insert.
func reparentAccountRaw(t *testing.T, dbConn *sql.DB, accountID int64,
	walletID uint32, scopeID int64) error {

	t.Helper()

	const stmt = `
		UPDATE accounts
		SET wallet_id = ?,
			scope_id = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), scopeID, accountID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateAccountIDRaw updates an account primary key directly through the
// database so tests can validate account identity immutability after insert.
func updateAccountIDRaw(t *testing.T, dbConn *sql.DB, accountID int64,
	nextAccountID int64) error {

	t.Helper()

	const stmt = `
		UPDATE accounts
		SET id = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, nextAccountID, accountID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateDerivedAccountNumberRaw updates a derived account number directly
// through the database so tests can validate identity immutability.
func updateDerivedAccountNumberRaw(t *testing.T, dbConn *sql.DB,
	accountID int64, accountNumber uint32) error {

	t.Helper()

	const stmt = `
		UPDATE accounts
		SET account_number = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(accountNumber), accountID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// reparentAddressRaw updates an address wallet directly through the database
// so tests can validate wallet ownership immutability after insert.
func reparentAddressRaw(t *testing.T, dbConn *sql.DB, addressID int64,
	walletID uint32) error {

	t.Helper()

	const stmt = `
		UPDATE addresses
		SET wallet_id = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(walletID), addressID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateAddressIDRaw updates an address primary key directly through the
// database so tests can validate address identity immutability after insert.
func updateAddressIDRaw(t *testing.T, dbConn *sql.DB, addressID int64,
	nextAddressID int64) error {

	t.Helper()

	const stmt = `
		UPDATE addresses
		SET id = ?
		WHERE id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, nextAddressID, addressID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// updateDerivedAddressIndexRaw updates a derived address child row directly
// through the database so tests can validate child identity immutability.
func updateDerivedAddressIndexRaw(t *testing.T, dbConn *sql.DB,
	addressID int64, index uint32) error {

	t.Helper()

	const stmt = `
		UPDATE derived_addresses
		SET address_index = ?
		WHERE address_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, int64(index), addressID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// CreateAddressWithIndex creates a derived address with a specific address
// index. Used to test address index overflow without creating billions of
// addresses.
func CreateAddressWithIndex(t *testing.T, queries *sqlc.Queries,
	walletID uint32, accountID int64, branch uint32, index uint32) {

	t.Helper()

	addr, err := queries.CreateDerivedAddress(
		t.Context(), sqlc.CreateDerivedAddressParams{
			WalletID:     int64(walletID),
			AccountID:    accountID,
			ScriptPubKey: RandomBytes(20),
			ScriptTypeID: int64(db.WitnessPubKey),
			PubKey:       nil,
		},
	)
	require.NoError(t, err)

	err = queries.CreateDerivedAddressPath(
		t.Context(), sqlc.CreateDerivedAddressPathParams{
			AccountID:     accountID,
			AddressBranch: int64(branch),
			AddressIndex:  int64(index),
			AddressID:     addr.ID,
		},
	)
	require.NoError(t, err)
}

// UpdateAccountNextExternalIndex updates the account's external index counter.
func UpdateAccountNextExternalIndex(t *testing.T, dbConn *sql.DB,
	accountID int64, nextIndex uint32) {

	t.Helper()

	_, err := dbConn.ExecContext(
		t.Context(),
		"UPDATE accounts SET next_external_index = ? WHERE id = ?",
		int64(nextIndex), accountID,
	)
	require.NoError(t, err)
}

// UpdateAccountNextInternalIndex updates the account's internal index counter.
func UpdateAccountNextInternalIndex(t *testing.T, dbConn *sql.DB,
	accountID int64, nextIndex uint32) {

	t.Helper()

	_, err := dbConn.ExecContext(
		t.Context(),
		"UPDATE accounts SET next_internal_index = ? WHERE id = ?",
		int64(nextIndex), accountID,
	)
	require.NoError(t, err)
}

// UpdateKeyScopeNextAccountNumber updates the key scope's next account number
// counter.
func UpdateKeyScopeNextAccountNumber(t *testing.T, dbConn *sql.DB,
	scopeID int64, nextAccountNumber uint32) {

	t.Helper()

	_, err := dbConn.ExecContext(
		t.Context(),
		"UPDATE key_scopes SET next_account_number = ? WHERE id = ?",
		int64(nextAccountNumber), scopeID,
	)
	require.NoError(t, err)
}

// GetKeyScopeID retrieves the scope ID for a given wallet and key scope.
func GetKeyScopeID(t *testing.T, queries *sqlc.Queries,
	walletID uint32, scope db.KeyScope) int64 {

	t.Helper()

	row, err := queries.GetKeyScopeByWalletAndScope(
		t.Context(), sqlc.GetKeyScopeByWalletAndScopeParams{
			WalletID: int64(walletID),
			Purpose:  int64(scope.Purpose),
			CoinType: int64(scope.Coin),
		},
	)
	require.NoError(t, err)

	return row.ID
}

// GetAccountID retrieves the account ID for a given scope and account name.
func GetAccountID(t *testing.T, queries *sqlc.Queries,
	scopeID int64, accountName string) int64 {

	t.Helper()

	row, err := queries.GetAccountByScopeAndName(
		t.Context(),
		sqlc.GetAccountByScopeAndNameParams{
			ScopeID:     scopeID,
			AccountName: accountName,
		},
	)
	require.NoError(t, err)

	return row.ID
}

// MustDeleteAddress deletes an address by ID for test scenarios.
func MustDeleteAddress(t *testing.T, dbConn *sql.DB, addressID uint32) {
	t.Helper()

	err := deleteAddress(t.Context(), dbConn, addressID)
	require.NoError(t, err)
}

// deleteAddress removes a single address row by ID and validates row count.
func deleteAddress(ctx context.Context, dbConn *sql.DB,
	addressID uint32) error {

	result, err := dbConn.ExecContext(
		ctx, "DELETE FROM addresses WHERE id = ?", int64(addressID),
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedDeletedRows, rows)
	}

	return nil
}

// createImportedAddressRaw inserts an imported address directly through the
// database so tests can validate raw imported address invariants.
func createImportedAddressRaw(ctx context.Context, queries *sqlc.Queries,
	walletID uint32, scriptPubKey []byte) error {

	_, err := queries.CreateImportedAddress(
		ctx, sqlc.CreateImportedAddressParams{
			WalletID:     int64(walletID),
			ScriptPubKey: scriptPubKey,
			ScriptTypeID: int64(db.WitnessPubKey),
			PubKey:       RandomBytes(33),
		},
	)

	return err
}

// createDerivedAddressParentRaw inserts only the addresses parent row for a
// derived address so tests can model a missing derived_addresses child row.
func createDerivedAddressParentRaw(t *testing.T, queries *sqlc.Queries,
	walletID uint32, accountID int64, scriptPubKey []byte) (int64, error) {

	t.Helper()

	addr, err := queries.CreateDerivedAddress(
		t.Context(), sqlc.CreateDerivedAddressParams{
			WalletID:     int64(walletID),
			AccountID:    accountID,
			ScriptPubKey: scriptPubKey,
			ScriptTypeID: int64(db.WitnessPubKey),
			PubKey:       nil,
		},
	)
	if err != nil {
		return 0, err
	}

	return addr.ID, nil
}

// insertCorruptDerivedAddressChildRaw inserts a derived_addresses child under
// an arbitrary address parent so tests can model manually corrupted address
// shape metadata.
func insertCorruptDerivedAddressChildRaw(t *testing.T, dbConn *sql.DB,
	walletID uint32, scopeID int64, accountID int64, addressID int64,
	branch uint32, index uint32) error {

	t.Helper()

	const dropStmt = `DROP TRIGGER trg_assert_derived_address_parent_insert`

	_, err := dbConn.ExecContext(t.Context(), dropStmt)
	if err != nil {
		return err
	}

	defer func() {
		const createStmt = `
			CREATE TRIGGER trg_assert_derived_address_parent_insert
			BEFORE INSERT ON derived_addresses
			FOR EACH ROW
			BEGIN
				SELECT raise(
					ABORT, 'derived address parent must be marked derived'
				)
				WHERE NOT EXISTS (
					SELECT 1
					FROM addresses AS addr
					WHERE
						addr.id = new.address_id
						AND addr.is_derived
						AND addr.wallet_id = new.wallet_id
				);
			END`

		_, createErr := dbConn.ExecContext(t.Context(), createStmt)
		require.NoError(t, createErr)
	}()

	const stmt = `
		INSERT INTO derived_addresses (
			address_id,
			wallet_id,
			account_id,
			address_branch,
			address_index
		) VALUES (?, ?, ?, ?, ?)`

	_, err = dbConn.ExecContext(
		t.Context(), stmt, addressID, int64(walletID), accountID,
		int64(branch), int64(index),
	)

	return err
}

// insertAddressSecretRaw inserts an address secret directly through the
// database so tests can validate watch-only triggers on address_secrets.
func insertAddressSecretRaw(t *testing.T, dbConn *sql.DB, addressID int64,
	encryptedPrivKey []byte, encryptedScript []byte) error {

	t.Helper()

	const stmt = `
		INSERT INTO address_secrets (
			address_id,
			encrypted_priv_key,
			encrypted_script
		) VALUES (?, ?, ?)`

	_, err := dbConn.ExecContext(
		t.Context(), stmt, addressID, encryptedPrivKey, encryptedScript,
	)

	return err
}

// updateAddressSecretRaw updates an address secret directly through the
// database so tests can validate watch-only triggers on address_secrets.
func updateAddressSecretRaw(t *testing.T, dbConn *sql.DB, addressID int64,
	encryptedPrivKey []byte, encryptedScript []byte) error {

	t.Helper()

	const stmt = `
		UPDATE address_secrets
		SET encrypted_priv_key = ?,
			encrypted_script = ?
		WHERE address_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, encryptedPrivKey, encryptedScript, addressID,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows != 1 {
		return fmt.Errorf("%w: got %d", errUnexpectedUpdatedRows, rows)
	}

	return nil
}

// createDerivedAddressRaw inserts a derived address directly through the
// database so tests can validate wallet/account ownership invariants.
func createDerivedAddressRaw(t *testing.T, queries *sqlc.Queries,
	walletID uint32, accountID int64, branch uint32, index uint32,
	scriptPubKey []byte) error {

	t.Helper()

	addr, err := queries.CreateDerivedAddress(
		t.Context(), sqlc.CreateDerivedAddressParams{
			WalletID:     int64(walletID),
			AccountID:    accountID,
			ScriptPubKey: scriptPubKey,
			ScriptTypeID: int64(db.WitnessPubKey),
			PubKey:       nil,
		},
	)
	if err != nil {
		return err
	}

	return queries.CreateDerivedAddressPath(
		t.Context(), sqlc.CreateDerivedAddressPathParams{
			AccountID:     accountID,
			AddressBranch: int64(branch),
			AddressIndex:  int64(index),
			AddressID:     addr.ID,
		},
	)
}

// expireLease moves the wallet's lease held by lockID into the past directly
// through the database, so tests can exercise expiry without sleeping.
func expireLease(t *testing.T, dbConn *sql.DB, walletID uint32,
	lockID [32]byte) {

	t.Helper()

	const stmt = `
		UPDATE utxo_leases
		SET expires_at = ?
		WHERE wallet_id = ? AND lock_id = ?`

	result, err := dbConn.ExecContext(
		t.Context(), stmt, time.Now().Add(-time.Hour).UTC(),
		int64(walletID), lockID[:],
	)
	require.NoError(t, err)

	rows, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), rows)
}

// requireScopeBatchState verifies exact accounts, secrets, and cursor values
// persisted for scopeID.
func requireScopeBatchState(t *testing.T, dbConn *sql.DB, scopeID int64,
	wantAccounts, wantSecrets, wantNext int) {

	t.Helper()

	var accounts, secrets, next int

	err := dbConn.QueryRowContext(
		t.Context(),
		`SELECT (SELECT count(*) FROM accounts WHERE scope_id = ?),
		        (SELECT count(*) FROM account_secrets s
		         JOIN accounts a ON s.account_id = a.id
		         WHERE a.scope_id = ?),
		        (SELECT next_account_number FROM key_scopes
		         WHERE id = ?)`,
		scopeID, scopeID, scopeID,
	).Scan(&accounts, &secrets, &next)
	require.NoError(t, err)
	require.Equal(t, wantAccounts, accounts)
	require.Equal(t, wantSecrets, secrets)
	require.Equal(t, wantNext, next)
}

// installFailAccountInsertTrigger installs a trigger rejecting targetAcctNum
// in scopeID so tests can prove mid-batch rollback atomicity.
func installFailAccountInsertTrigger(t *testing.T, dbConn *sql.DB,
	scopeID int64, targetAcctNum int64) {

	t.Helper()

	trigName := fmt.Sprintf("trg_fail_batch_insert_%d", scopeID)
	stmt := fmt.Sprintf(
		"CREATE TRIGGER %s BEFORE INSERT ON accounts "+
			"WHEN NEW.scope_id = %d AND NEW.account_number = %d "+
			"BEGIN SELECT RAISE(FAIL, 'forced batch insert fail'); END",
		trigName, scopeID, targetAcctNum,
	)

	_, err := dbConn.ExecContext(t.Context(), stmt)
	require.NoError(t, err)

	t.Cleanup(func() {
		_, _ = dbConn.ExecContext(
			context.Background(),
			"DROP TRIGGER IF EXISTS "+trigName,
		)
	})
}
