package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// GetUtxo retrieves one current wallet-owned UTXO by outpoint.
//
// The output must still be unspent and its creating transaction must still be
// in `pending` or `published` status.
func (s *Store) GetUtxo(ctx context.Context,
	query db.GetUtxoQuery) (*db.UtxoInfo, error) {

	err := s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.GetUtxo(ctx, query, time.Now().UTC())
}

// utxoInfoFromRow converts one normalized sqlite query row into the public
// UtxoInfo shape by value to avoid per-row heap allocations during slice scans.
func utxoInfoFromRow(hash []byte, outputIndex int64, amount int64,
	pkScript []byte, received time.Time, isCoinbase bool,
	blockHeight sql.NullInt64) (db.UtxoInfo, error) {

	index, err := db.Int64ToUint32(outputIndex)
	if err != nil {
		return db.UtxoInfo{}, fmt.Errorf("utxo output index: %w", err)
	}

	var height *uint32
	if blockHeight.Valid {
		heightValue, err := db.Int64ToUint32(blockHeight.Int64)
		if err != nil {
			return db.UtxoInfo{}, fmt.Errorf("utxo block height: %w", err)
		}

		height = &heightValue
	}

	return db.BuildUtxoInfo(
		hash, index, amount, pkScript, received, isCoinbase, height,
	)
}
