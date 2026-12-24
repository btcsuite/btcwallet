package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// CreateImportedAccount stores an imported account identified by an extended
// public key. If the key scope does not exist, it is created using the address
// schema provided by the caller with no coin public/private key material.
// Imported keys remain is_derived=false while optionally retaining a known
// BIP44 account number.
func (s *Store) CreateImportedAccount(ctx context.Context,
	params db.CreateImportedAccountParams) (*db.AccountInfo, error) {

	var info *db.AccountInfo

	err := s.execAccountRefresh(ctx, params.WalletID,
		func(qtx *sqlc.Queries) error {
			var err error

			info, err = db.CreateImportedAccountWithOps(
				ctx, params, createImportedAccountOps{q: qtx},
			)
			if err != nil {
				return err
			}

			// Check after insertion so occupied names retain precedence.
			err = checkAccountIdentity(ctx, qtx, params.WalletID, info)
			if err != nil {
				return err
			}

			if params.DryRun {
				return errDryRunRollback
			}

			return nil
		},
	)
	if err != nil {
		if params.DryRun && errors.Is(err, errDryRunRollback) {
			return info, nil
		}

		return nil, err
	}

	return info, nil
}

// CreateImportedAccounts atomically validates and inserts all imported
// accounts in a single PostgreSQL write tx.
func (s *Store) CreateImportedAccounts(ctx context.Context,
	params []db.CreateImportedAccountParams) ([]db.AccountInfo, error) {

	if len(params) == 0 {
		return nil, nil
	}

	err := db.ValidateImportedAccountsBatch(params)
	if err != nil {
		return nil, err
	}

	var results []db.AccountInfo

	err = s.execAccountRefresh(ctx, params[0].WalletID,
		func(qtx *sqlc.Queries) error {
			var txErr error

			results, txErr = db.CreateImportedAccountsWithOps(
				ctx, params, createImportedAccountOps{q: qtx},
			)

			return txErr
		},
	)
	if err != nil {
		return nil, err
	}

	return results, nil
}

// createImportedAccountOps adapts PostgreSQL sqlc queries to the shared
// CreateImportedAccount workflow.
type createImportedAccountOps struct {
	q *sqlc.Queries
}

// Verify createImportedAccountOps implements db.CreateImportedAccountOps.
var _ db.CreateImportedAccountOps = createImportedAccountOps{}

// PrepareWalletForAccountCreation implements db.CreateImportedAccountOps by
// taking the wallet-row lock within the current PostgreSQL write transaction.
func (o createImportedAccountOps) PrepareWalletForAccountCreation(
	ctx context.Context,
	walletID uint32) (bool, error) {

	return getWalletForAccountCreation(ctx, o.q, walletID)
}

// EnsureKeyScope implements db.CreateImportedAccountOps.
func (o createImportedAccountOps) EnsureKeyScope(ctx context.Context,
	walletID uint32, scope db.KeyScope,
	addrSchema *db.ScopeAddrSchema) (int64, error) {

	return db.EnsureKeyScopeWithOps(
		ctx, pgEnsureKeyScopeOps(o), walletID, scope, addrSchema,
	)
}

// CreateImportedAccount implements db.CreateImportedAccountOps. It binds the
// requested synchronization policy verbatim as immutable account metadata and
// deliberately performs no chain operation.
func (o createImportedAccountOps) CreateImportedAccount(ctx context.Context,
	req db.CreateImportedAccountInsertRequest) (int64, error) {

	// Nil overrides bind SQL NULL so reads inherit the scope via coalesce.
	// Explicit branch types survive scope reuse as account-local metadata.
	var internalType, externalType sql.NullInt16
	if req.AddrSchema != nil {
		internalType = sql.NullInt16{
			Int16: int16(req.AddrSchema.InternalAddrType),
			Valid: true,
		}
		externalType = sql.NullInt16{
			Int16: int16(req.AddrSchema.ExternalAddrType),
			Valid: true,
		}
	}

	row, err := o.q.CreateImportedAccount(
		ctx, sqlc.CreateImportedAccountParams{
			ScopeID:        req.ScopeID,
			AccountNumber:  db.NullableUint32ToSQLInt64(req.AccountNumber),
			AccountName:    req.Name,
			NoChainSync:    req.NoChainSync,
			PublicKey:      req.PublicKey,
			InternalTypeID: internalType,
			ExternalTypeID: externalType,
			MasterFingerprint: db.NullableUint32ToSQLInt64(
				req.MasterFingerprint,
			),
		},
	)
	if err != nil {
		return 0, err
	}

	return row.ID, nil
}

// CreateAccountSecret implements db.CreateImportedAccountOps.
func (o createImportedAccountOps) CreateAccountSecret(ctx context.Context,
	accountID int64, encryptedPrivateKey []byte) error {

	return o.q.CreateAccountSecret(
		ctx, sqlc.CreateAccountSecretParams{
			AccountID: accountID,
			EncryptedPrivateKey: db.NilIfEmptyBytes(
				encryptedPrivateKey,
			),
		},
	)
}

// GetAccountInfoByID implements db.CreateImportedAccountOps.
func (o createImportedAccountOps) GetAccountInfoByID(ctx context.Context,
	accountID int64) (*db.AccountInfo, error) {

	return getAccountProps(ctx, o.q, accountID)
}

// ListWalletAccounts implements db.CreateImportedAccountsOps.
func (o createImportedAccountOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]db.AccountInfo, error) {

	return accountListQueries(o).ListAll(ctx, walletID)
}

// getWalletWatchOnly returns the current watch-only mode for the wallet.
func getWalletWatchOnly(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32) (bool, error) {

	row, err := qtx.GetWalletByID(ctx, int64(walletID))
	if err == nil {
		return row.IsWatchOnly, nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("wallet %d: %w", walletID,
			db.ErrWalletNotFound)
	}

	return false, fmt.Errorf("get wallet: %w", err)
}

// getAccountProps fetches full account properties from the database and
// converts the row to AccountInfo.
func getAccountProps(ctx context.Context, qtx *sqlc.Queries,
	accountID int64) (*db.AccountInfo, error) {

	row, err := qtx.GetAccountPropsById(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("get account props: %w", err)
	}

	return db.AccountPropsRowToInfo(
		db.AccountPropsRow[int16]{
			RowID:             accountID,
			AccountNumber:     row.AccountNumber,
			AccountName:       row.AccountName,
			IsDerived:         row.IsDerived,
			NoChainSync:       row.NoChainSync,
			ExternalKeyCount:  row.ExternalKeyCount,
			InternalKeyCount:  row.InternalKeyCount,
			PublicKey:         row.PublicKey,
			MasterFingerprint: row.MasterFingerprint,
			IsWatchOnly:       row.WalletIsWatchOnly,
			CreatedAt:         row.CreatedAt,
			Purpose:           row.Purpose,
			CoinType:          row.CoinType,
			InternalTypeID:    row.InternalTypeID,
			ExternalTypeID:    row.ExternalTypeID,
		},
	)
}
