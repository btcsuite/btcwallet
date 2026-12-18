package pg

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

	// PostgreSQL stores output indexes in an INTEGER.
	_, err := db.Uint32ToInt32(query.OutPoint.Index)
	if err != nil {
		return nil, fmt.Errorf("convert output index: %w", err)
	}

	err = s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.GetUtxo(ctx, query, time.Now().UTC())
}

// GetUtxos retrieves several current wallet-owned UTXOs by outpoint from one
// view of the UTXO cache. An entry is nil where GetUtxo would report
// db.ErrUtxoNotFound.
func (s *Store) GetUtxos(ctx context.Context,
	query db.GetUtxosQuery) ([]*db.UtxoInfo, error) {

	err := s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.GetUtxos(ctx, query, time.Now().UTC())
}

// utxoInfoFromRow converts one normalized postgres query row into the public
// UtxoInfo shape by value to avoid per-row heap allocations during slice scans.
func utxoInfoFromRow(hash []byte, outputIndex int32, amount int64,
	pkScript []byte, received time.Time, isCoinbase bool,
	blockHeight sql.NullInt32) (db.UtxoInfo, error) {

	index, err := db.Int64ToUint32(int64(outputIndex))
	if err != nil {
		return db.UtxoInfo{}, fmt.Errorf("utxo output index: %w", err)
	}

	var height *uint32
	if blockHeight.Valid {
		heightValue, err := db.NullInt32ToUint32(blockHeight)
		if err != nil {
			return db.UtxoInfo{}, fmt.Errorf("utxo block height: %w", err)
		}

		height = &heightValue
	}

	return db.BuildUtxoInfo(
		hash, index, amount, pkScript, received, isCoinbase, height,
	)
}
