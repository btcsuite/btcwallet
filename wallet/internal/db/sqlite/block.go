package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// buildBlock constructs a Block from the given SQLite block
// fields.
func buildBlock(height sql.NullInt64, hash []byte,
	timestamp sql.NullInt64) (*db.Block, error) {

	if !height.Valid {
		return nil, fmt.Errorf("block height: %w", db.ErrInvalidNullInt)
	}

	height32, err := db.Int64ToUint32(height.Int64)
	if err != nil {
		return nil, fmt.Errorf("block height: %w", err)
	}

	return db.BuildBlock(hash, height32, timestamp.Int64)
}

// ensureBlockExists ensures that a block exists in the database. If it
// doesn't exist, it inserts it.
func ensureBlockExists(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, block *db.Block) error {

	height := int64(block.Height)

	blockParams := sqlc.InsertWalletBlockParams{
		WalletID:       int64(walletID),
		BlockHeight:    height,
		HeaderHash:     block.Hash[:],
		BlockTimestamp: block.Timestamp.Unix(),
	}

	err := qtx.InsertWalletBlock(ctx, blockParams)
	if err != nil {
		return blockInsertError(walletID, err)
	}

	_, err = requireBlockMatches(ctx, qtx, walletID, block)
	if err != nil {
		return err
	}

	return nil
}

// blockInsertError wraps a failed wallet_blocks insert. The table has a
// single foreign key on wallet_id, so a foreign-key failure maps back to
// ErrWalletNotFound, letting callers updating or writing checkpoints for a
// missing wallet keep the documented sentinel without inflating SQL
// constraint metrics.
func blockInsertError(walletID uint32, err error) error {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) &&
		sqliteErr.Code() == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {

		return fmt.Errorf("wallet %d: %w", walletID, db.ErrWalletNotFound)
	}

	return fmt.Errorf("insert block: %w", err)
}

// insertBlocks inserts each block, skipping blocks that conflict with an
// existing row. SQLite runs in process, so the prepared single-row insert
// costs no round trip per block.
func insertBlocks(ctx context.Context, qtx *sqlc.Queries, walletID uint32,
	blocks []db.Block) error {

	for i := range blocks {
		err := qtx.InsertWalletBlock(ctx, sqlc.InsertWalletBlockParams{
			WalletID:       int64(walletID),
			BlockHeight:    int64(blocks[i].Height),
			HeaderHash:     blocks[i].Hash[:],
			BlockTimestamp: blocks[i].Timestamp.Unix(),
		})
		if err != nil {
			return blockInsertError(walletID, err)
		}
	}

	return nil
}

// listBlocksInRange returns the wallet's stored blocks with heights from
// startHeight through endHeight inclusive.
func listBlocksInRange(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, startHeight, endHeight uint32) ([]db.Block, error) {

	rows, err := qtx.GetWalletBlocksInRange(
		ctx, sqlc.GetWalletBlocksInRangeParams{
			WalletID:    int64(walletID),
			StartHeight: int64(startHeight),
			EndHeight:   int64(endHeight),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("get blocks in range: %w", err)
	}

	blocks := make([]db.Block, 0, len(rows))
	for _, row := range rows {
		block, err := buildBlock(
			sql.NullInt64{Int64: row.BlockHeight, Valid: true},
			row.HeaderHash,
			sql.NullInt64{Int64: row.BlockTimestamp, Valid: true},
		)
		if err != nil {
			return nil, err
		}

		blocks = append(blocks, *block)
	}

	return blocks, nil
}

// requireBlockMatches loads the owning Wallet's block row and verifies its
// metadata against the supplied confirmation reference.
func requireBlockMatches(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, block *db.Block) (int64, error) {

	height := int64(block.Height)

	storedBlock, err := qtx.GetWalletBlockByHeight(
		ctx, sqlc.GetWalletBlockByHeightParams{
			WalletID: int64(walletID), BlockHeight: height,
		},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("block %d: %w", block.Height,
				db.ErrBlockNotFound)
		}

		return 0, fmt.Errorf("get block by height: %w", err)
	}

	err = db.CheckStoredBlock(
		block, storedBlock.HeaderHash, storedBlock.BlockTimestamp,
	)
	if err != nil {
		return 0, err
	}

	return height, nil
}
