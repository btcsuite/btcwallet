package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListLeasedOutputs lists all active leases for current wallet-owned UTXOs.
func (s *Store) ListLeasedOutputs(ctx context.Context,
	walletID uint32) ([]db.LeasedOutput, error) {

	nowUTC := time.Now().UTC()

	var leases []db.LeasedOutput

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		rows, err := q.ListActiveUtxoLeases(
			ctx, sqlc.ListActiveUtxoLeasesParams{
				WalletID: int64(walletID),
				NowUtc:   leaseNow(nowUTC),
			},
		)
		if err != nil {
			return fmt.Errorf("list active utxo leases: %w", err)
		}

		leases = make([]db.LeasedOutput, len(rows))
		for i, row := range rows {
			outputIndex, err := db.Int64ToUint32(row.OutputIndex)
			if err != nil {
				return fmt.Errorf("lease output index: %w", err)
			}

			// A NULL expiration scans as the zero time.
			lease, err := db.BuildLeasedOutput(
				row.TxHash, outputIndex, row.LockID,
				row.ExpiresAt.Time,
			)
			if err != nil {
				return err
			}

			leases[i] = *lease
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return leases, nil
}

// DeleteExpiredLeases removes expired lease records for one wallet.
func (s *Store) DeleteExpiredLeases(ctx context.Context,
	walletID uint32) error {

	nowUTC := time.Now().UTC()

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		rows, err := qtx.DeleteExpiredUtxoLeases(
			ctx, sqlc.DeleteExpiredUtxoLeasesParams{
				WalletID: int64(walletID),
				NowUtc:   leaseNow(nowUTC),
			},
		)
		if err != nil {
			return db.CacheUpdate{}, fmt.Errorf(
				"delete expired utxo leases: %w", err,
			)
		}

		if rows == 0 {
			return db.CacheUpdate{}, nil
		}

		// Reconcile only after the native deletion commits, using the
		// same reference time as the SQL expiry predicate.
		return db.CacheUpdate{ExpiredBy: nowUTC}, nil
	}

	return s.execUtxoWrite(ctx, &walletID, prepare)
}
