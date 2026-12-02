package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/btcsuite/btcwallet/waddrmgr"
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

	err = s.execWrite(ctx, func(qtx *sqlc.Queries) error {
		var errCreate error

		info, errCreate = db.CreateWalletWithOps(
			ctx, params, createWalletOps{q: qtx},
		)

		return errCreate
	})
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
	walletID int64, acct db.InitialDerivedAccount) error {

	uid, err := db.Int64ToUint32(walletID)
	if err != nil {
		return err
	}

	accountZero := uint32(waddrmgr.DefaultAccountNum)

	info, err := db.CreateDerivedAccountWithOps(
		ctx, db.CreateDerivedAccountParams{
			WalletID:      uid,
			Scope:         acct.Scope,
			Name:          waddrmgr.DefaultAccountName,
			AccountNumber: &accountZero,
		},
		createDerivedAccountOps(o),
		func(_ context.Context, _ db.KeyScope, _ uint32,
			_ bool) (*db.DerivedAccountData, error) {

			return acct.Derived, nil
		},
	)
	if err != nil {
		return err
	}

	return checkAccountIdentity(ctx, o.q, uid, info)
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
