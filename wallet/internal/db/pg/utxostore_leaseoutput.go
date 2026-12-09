package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// LeaseOutput atomically acquires or renews a lease for one current UTXO.
//
// The lease lookup and acquisition run in one transaction so competing calls
// cannot observe a partially-written lease. Expiration timestamps are
// normalized to UTC before Insert.
func (s *Store) LeaseOutput(ctx context.Context,
	params db.LeaseOutputParams) (*db.LeasedOutput, error) {

	var lease *db.LeasedOutput

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		// Take the wallet lock so this lease decision waits for concurrent
		// transaction recording, confirmation and lease cleanup.
		err := lockTxGraph(ctx, qtx, int64(params.WalletID))
		if err != nil {
			return db.CacheUpdate{}, err
		}

		acquiredLease, err := db.LeaseOutputWithOps(
			ctx, params, &leaseOutputOps{qtx: qtx},
		)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		lease = acquiredLease

		// The native lease result carries the persisted deadline.
		return db.CacheUpdate{Leases: []db.LeasedOutput{*lease}}, nil
	}

	err := s.execUtxoWrite(ctx, &params.WalletID, prepare)
	if err != nil {
		return nil, err
	}

	return lease, nil
}

// leaseOutputOps adapts postgres sqlc queries to the shared LeaseOutput
// workflow.
type leaseOutputOps struct {
	qtx *sqlc.Queries
}

var _ db.LeaseOutputOps = (*leaseOutputOps)(nil)

// Acquire attempts to write or renew one postgres lease row for the requested
// outpoint.
func (o *leaseOutputOps) Acquire(ctx context.Context,
	params db.LeaseOutputParams, nowUTC time.Time,
	expiresAt time.Time) (time.Time, error) {

	outputIndex, err := db.Uint32ToInt32(params.OutPoint.Index)
	if err != nil {
		return time.Time{}, fmt.Errorf("convert output index: %w", err)
	}

	expiration, err := o.qtx.AcquireUtxoLease(
		ctx, sqlc.AcquireUtxoLeaseParams{
			WalletID: int64(params.WalletID),
			LockID:   params.ID[:],
			ExpiresAt: sql.NullTime{
				Time:  expiresAt,
				Valid: !expiresAt.IsZero(),
			},
			TxHash:      params.OutPoint.Hash[:],
			OutputIndex: outputIndex,
			NowUtc:      nowUTC,
		},
	)
	if err == nil {
		// A NULL expiration scans as the zero time.
		return expiration.Time, nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, db.ErrLeaseOutputNoRow
	}

	return time.Time{}, fmt.Errorf("acquire lease row: %w", err)
}

// deleteSpentLeases deletes the leases on outputs spent by txHash if that
// transaction is confirmed.
func deleteSpentLeases(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, txHash chainhash.Hash) error {

	_, err := qtx.DeleteUtxoLeasesSpentByConfirmedTx(
		ctx, sqlc.DeleteUtxoLeasesSpentByConfirmedTxParams{
			WalletID: int64(walletID),
			TxHash:   txHash[:],
		},
	)
	if err != nil {
		return fmt.Errorf("delete spent utxo leases: %w", err)
	}

	return nil
}

// HasUtxo reports whether the requested outpoint still exists as a current
// wallet-owned UTXO.
func (o *leaseOutputOps) HasUtxo(ctx context.Context,
	params db.LeaseOutputParams) (bool, error) {

	outputIndex, err := db.Uint32ToInt32(params.OutPoint.Index)
	if err != nil {
		return false, fmt.Errorf("convert output index: %w", err)
	}

	_, err = o.qtx.GetUtxoIDByOutpoint(
		ctx, sqlc.GetUtxoIDByOutpointParams{
			WalletID:    int64(params.WalletID),
			TxHash:      params.OutPoint.Hash[:],
			OutputIndex: outputIndex,
		},
	)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	return false, fmt.Errorf("lookup utxo row: %w", err)
}
