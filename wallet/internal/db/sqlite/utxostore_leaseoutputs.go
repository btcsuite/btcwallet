package sqlite

import (
	"context"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// LeaseOutputs atomically acquires or renews leases for a complete UTXO set.
//
// Every lease write runs inside one write transaction. The first failure
// aborts the callback, which rolls back any lease already written by this
// call, so callers observe either the whole set leased or none of it.
func (s *Store) LeaseOutputs(ctx context.Context,
	params db.LeaseOutputsParams) ([]db.LeasedOutput, error) {

	var leases []db.LeasedOutput

	prepare := func(qtx *sqlc.Queries) (db.CacheUpdate, error) {
		acquired, err := db.LeaseOutputsWithOps(
			ctx, params, &leaseOutputOps{qtx: qtx},
		)
		if err != nil {
			return db.CacheUpdate{}, err
		}

		leases = acquired

		// The native lease result carries the persisted deadline.
		return db.CacheUpdate{Leases: leases}, nil
	}

	err := s.execUtxoWrite(ctx, &params.WalletID, prepare)
	if err != nil {
		return nil, err
	}

	return leases, nil
}
