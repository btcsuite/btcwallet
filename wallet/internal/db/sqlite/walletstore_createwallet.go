package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// Ensure Store satisfies the WalletStore interface.
var _ db.WalletStore = (*Store)(nil)

// CreateWallet creates a new wallet in the database with the provided
// parameters. It returns the created wallet info or an error if the
// creation fails. An occupied name returns db.ErrWalletExists without changing
// the existing wallet; other failures retain their original classification.
func (s *Store) CreateWallet(ctx context.Context,
	params db.CreateWalletParams) (*db.WalletInfo, error) {

	err := params.Validate()
	if err != nil {
		return nil, err
	}

	var info *db.WalletInfo

	err = s.execUtxoWrite(ctx, nil,
		func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
			var err error

			info, err = db.CreateWalletWithOps(
				ctx, params, createWalletOps{q: qtx},
			)
			if err != nil {
				return db.CacheUpdate{}, err
			}

			// A new wallet has no outputs or synced tip. Publish its
			// view with its initial accounts when the creation
			// transaction commits.
			accounts, err := loadAccountView(ctx, qtx, info.ID)
			if err != nil {
				return db.CacheUpdate{}, err
			}

			return db.CacheUpdate{
				NewWalletID: info.ID,
				Accounts:    accounts,
			}, nil
		},
	)
	if err != nil {
		return nil, err
	}

	return info, nil
}

// createWalletOps adapts SQLite sqlc queries to the shared CreateWallet
// workflow.
type createWalletOps struct {
	q *sqlc.Queries
}

// Ensure createWalletOps implements db.CreateWalletOps at compile time.
var _ db.CreateWalletOps = (*createWalletOps)(nil)

// CreateWallet implements db.CreateWalletOps.
func (o createWalletOps) CreateWallet(ctx context.Context,
	params db.CreateWalletParams) (int64, error) {

	return o.q.CreateWallet(ctx, sqlc.CreateWalletParams{
		WalletName:     params.Name,
		IsImported:     params.IsImported,
		ManagerVersion: int64(params.ManagerVersion),
		IsWatchOnly:    params.IsWatchOnly,
		MasterHdPubKey: params.MasterPubKey,
	})
}

// InsertWalletSecrets implements db.CreateWalletOps.
func (o createWalletOps) InsertWalletSecrets(ctx context.Context,
	walletID int64, params db.CreateWalletParams) error {

	return o.q.InsertWalletSecrets(ctx, sqlc.InsertWalletSecretsParams{
		WalletID:         walletID,
		MasterPrivParams: params.MasterKeyPrivParams,
		EncryptedCryptoPrivKey: db.NilIfEmptyBytes(
			params.EncryptedCryptoPrivKey,
		),
		EncryptedCryptoScriptKey: params.EncryptedCryptoScriptKey,
		EncryptedMasterHdPrivKey: db.NilIfEmptyBytes(
			params.EncryptedMasterPrivKey,
		),
	})
}

// InsertWalletSyncState implements db.CreateWalletOps.
func (o createWalletOps) InsertWalletSyncState(ctx context.Context,
	walletID int64, birthday time.Time) error {

	birthdayTimestamp := sql.NullTime{}
	if !birthday.IsZero() {
		birthdayTimestamp = sql.NullTime{
			Time:  birthday,
			Valid: true,
		}
	}

	return o.q.InsertWalletSyncState(ctx, sqlc.InsertWalletSyncStateParams{
		WalletID:          walletID,
		SyncedHeight:      sql.NullInt64{},
		BirthdayHeight:    sql.NullInt64{},
		BirthdayTimestamp: birthdayTimestamp,
	})
}

// InsertInitialAccount implements db.CreateWalletOps by delegating directly to
// the shared derived-account creation workflow and ADR 0013 identity check
// within the same genesis transaction.
func (o createWalletOps) InsertInitialAccount(ctx context.Context,
	params db.CreateDerivedAccountParams,
	derive db.AccountDerivationFunc) error {

	info, err := db.CreateDerivedAccountWithOps(
		ctx, params, createDerivedAccountOps(o), derive,
	)
	if err != nil {
		return err
	}

	return checkAccountIdentity(ctx, o.q, params.WalletID, info)
}

// ListWalletAccounts implements db.CreateWalletOps.
func (o createWalletOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]db.AccountInfo, error) {

	return createDerivedAccountOps(o).ListWalletAccounts(ctx, walletID)
}

// InsertInitialImportedAccount implements db.CreateWalletOps with the shared
// imported-account workflow in the genesis transaction.
func (o createWalletOps) InsertInitialImportedAccount(ctx context.Context,
	params db.CreateImportedAccountParams) (*db.AccountInfo, error) {

	return db.CreateImportedAccountWithOps(
		ctx, params, createImportedAccountOps(o),
	)
}

// GetWalletByID implements db.CreateWalletOps.
func (o createWalletOps) GetWalletByID(ctx context.Context,
	walletID int64) (*db.WalletInfo, error) {

	row, err := o.q.GetWalletByID(ctx, walletID)
	if err != nil {
		return nil, err
	}

	return walletRowToInfo(row)
}
