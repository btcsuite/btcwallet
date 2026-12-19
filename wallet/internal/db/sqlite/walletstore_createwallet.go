package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dberr "github.com/btcsuite/btcwallet/wallet/internal/db/err"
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

	ops := s.writeTxOps()
	if params.Admission != nil {
		var conn *sql.Conn

		ops = s.writeTxOpsWithBegin(
			func(ctx context.Context) (*sql.Tx, error) {
				var err error

				conn, err = s.db.Conn(ctx)
				if err != nil {
					return nil, err
				}

				return beginWalletCreate(ctx, conn)
			},
		)
		defer func() {
			if conn != nil {
				releaseWalletCreateConn(ctx, conn)
			}
		}()
	}

	err = db.WriteWithCache(ctx, &s.cache, nil, db.UtxoWrite, s, ops,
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

// walletCreateBusyDelay sets how often Create checks cancellation while an
// external SQLite connection holds the write lock.
const walletCreateBusyDelay = 25 * time.Millisecond

// beginWalletCreate polls only transaction admission. SQLite's native busy
// handler can outlive the caller deadline, so set it to zero while attempting
// BEGIN IMMEDIATE and restore it before any genesis statements run.
func beginWalletCreate(ctx context.Context, conn *sql.Conn) (*sql.Tx, error) {
	_, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0")
	if err != nil {
		return nil, fmt.Errorf("set wallet create busy timeout: %w", err)
	}

	tx, err := waitForWalletWriter(ctx, conn)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, normalBusyTimeoutPragma())
	if err != nil {
		_ = tx.Rollback()

		return nil, fmt.Errorf("restore wallet create busy timeout: %w", err)
	}

	return tx, nil
}

// waitForWalletWriter retries only BEGIN while an external writer is busy.
func waitForWalletWriter(ctx context.Context, conn *sql.Conn) (*sql.Tx, error) {
	deadline := time.Now().Add(busyTimeout)
	for {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		tx, err := conn.BeginTx(ctx, nil)
		if err == nil {
			return tx, nil
		}

		classified := mapErr(err)
		if classified == nil || classified.Reason != dberr.ReasonBusy ||
			!time.Now().Before(deadline) {

			return nil, err
		}

		timer := time.NewTimer(walletCreateBusyDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()

		case <-timer.C:
		}
	}
}

// releaseWalletCreateConn restores the connection's lock policy before
// returning it to the pool. Discard it if restoration fails.
func releaseWalletCreateConn(ctx context.Context, conn *sql.Conn) {
	// Restore the connection even when caller cancellation aborted BEGIN.
	cleanupCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), busyTimeout,
	)
	defer cancel()

	_, err := conn.ExecContext(cleanupCtx, normalBusyTimeoutPragma())
	if err != nil {
		_ = conn.Raw(func(any) error {
			return driver.ErrBadConn
		})
	}

	_ = conn.Close()
}

// normalBusyTimeoutPragma restores the Store's default SQLite lock wait.
func normalBusyTimeoutPragma() string {
	return fmt.Sprintf("PRAGMA busy_timeout=%d", busyTimeout.Milliseconds())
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
