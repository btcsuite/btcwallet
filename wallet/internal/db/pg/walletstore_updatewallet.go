package pg

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// UpdateWallet updates various properties of a wallet, such as its
// birthday, birthday block, or sync state. The specific fields to
// update are provided in the UpdateWalletParams struct. It returns an
// error if the update fails.
func (s *Store) UpdateWallet(ctx context.Context,
	params db.UpdateWalletParams) error {

	write := func(qtx *sqlc.Queries) error {
		return db.UpdateWalletWithOps(
			ctx, params, updateWalletOps{q: qtx},
		)
	}

	// Birthday metadata cannot change any cached output or confirmation.
	if params.SyncedTo == nil {
		return s.execWrite(ctx, write)
	}

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		err := write(qtx)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		// A valid sync update already carries the persisted tip.
		return db.CacheUpdate{Tip: sql.NullInt64{
			Int64: int64(params.SyncedTo.Height),
			Valid: true,
		}}, nil
	}

	return s.execUtxoWrite(ctx, &params.WalletID, prepare)
}

// updateWalletOps adapts PostgreSQL sqlc queries to the shared UpdateWallet
// workflow.
type updateWalletOps struct {
	q *sqlc.Queries
}

// Ensure updateWalletOps implements db.UpdateWalletOps at compile time.
var _ db.UpdateWalletOps = (*updateWalletOps)(nil)

// EnsureBlock implements db.UpdateWalletOps.
func (o updateWalletOps) EnsureBlock(ctx context.Context,
	walletID uint32, block *db.Block) error {

	return ensureBlockExists(ctx, o.q, walletID, block)
}

// UpdateWalletSyncState implements db.UpdateWalletOps.
func (o updateWalletOps) UpdateWalletSyncState(ctx context.Context,
	params db.UpdateWalletParams) error {

	syncParams, err := buildUpdateSyncParams(params)
	if err != nil {
		return err
	}

	rowsAffected, err := o.q.UpdateWalletSyncState(ctx, syncParams)
	if err != nil {
		return err
	}

	if rowsAffected == 0 {
		return fmt.Errorf("wallet sync state for wallet %d: %w",
			params.WalletID, db.ErrWalletNotFound)
	}

	return nil
}

// buildUpdateSyncParams constructs the UpdateWalletSyncStateParams from
// the given UpdateWalletParams.
func buildUpdateSyncParams(params db.UpdateWalletParams) (
	sqlc.UpdateWalletSyncStateParams, error) {

	syncParams := sqlc.UpdateWalletSyncStateParams{
		WalletID: int64(params.WalletID),
	}

	if params.SyncedTo != nil {
		syncedHeight, err := db.Uint32ToNullInt32(params.SyncedTo.Height)
		if err != nil {
			return syncParams, err
		}

		syncParams.SyncedHeight = syncedHeight
	}

	if params.Birthday != nil {
		syncParams.BirthdayTimestamp = sql.NullTime{
			Time:  *params.Birthday,
			Valid: true,
		}
	}

	if params.BirthdayBlock != nil {
		birthdayHeight, err := db.Uint32ToNullInt32(
			params.BirthdayBlock.Height,
		)
		if err != nil {
			return syncParams, err
		}

		syncParams.BirthdayHeight = birthdayHeight
	}

	return syncParams, nil
}
