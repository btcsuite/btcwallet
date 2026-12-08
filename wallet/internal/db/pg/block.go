package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/jackc/pgx/v5/pgconn"
)

// buildBlock constructs a Block from the given PostgreSQL block
// fields.
func buildBlock(height sql.NullInt32, hash []byte,
	timestamp sql.NullInt64) (*db.Block, error) {

	height32, err := db.NullInt32ToUint32(height)
	if err != nil {
		return nil, fmt.Errorf("block height: %w", err)
	}

	return db.BuildBlock(hash, height32, timestamp.Int64)
}

// ensureBlockExists ensures that a block exists in the database.
func ensureBlockExists(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, block *db.Block) error {

	height, err := db.Uint32ToInt32(block.Height)
	if err != nil {
		return fmt.Errorf("convert block height: %w", err)
	}

	blockParams := sqlc.InsertWalletBlockParams{
		WalletID:       int64(walletID),
		BlockHeight:    height,
		HeaderHash:     block.Hash[:],
		BlockTimestamp: block.Timestamp.Unix(),
	}

	err = qtx.InsertWalletBlock(ctx, blockParams)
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
// missing wallet keep the documented sentinel without querying an aborted
// transaction.
func blockInsertError(walletID uint32, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == codeForeignKeyViolation {
		return fmt.Errorf("wallet %d: %w", walletID, db.ErrWalletNotFound)
	}

	return fmt.Errorf("insert block: %w", err)
}

// insertBlocks inserts every block in one statement, skipping blocks that
// conflict with an existing row.
func insertBlocks(ctx context.Context, qtx *sqlc.Queries, walletID uint32,
	blocks []db.Block) error {

	heights := make([]int32, len(blocks))
	hashes := make([][]byte, len(blocks))
	timestamps := make([]int64, len(blocks))

	for i := range blocks {
		height, err := db.Uint32ToInt32(blocks[i].Height)
		if err != nil {
			return fmt.Errorf("convert block height: %w", err)
		}

		heights[i] = height
		hashes[i] = blocks[i].Hash[:]
		timestamps[i] = blocks[i].Timestamp.Unix()
	}

	err := qtx.InsertWalletBlocks(ctx, sqlc.InsertWalletBlocksParams{
		WalletID:        int64(walletID),
		BlockHeights:    heights,
		HeaderHashes:    hashes,
		BlockTimestamps: timestamps,
	})
	if err != nil {
		return blockInsertError(walletID, err)
	}

	return nil
}

// listBlocksInRange returns the wallet's stored blocks with heights from
// startHeight through endHeight inclusive.
func listBlocksInRange(ctx context.Context, qtx *sqlc.Queries,
	walletID uint32, startHeight, endHeight uint32) ([]db.Block, error) {

	start, err := db.Uint32ToInt32(startHeight)
	if err != nil {
		return nil, fmt.Errorf("convert start height: %w", err)
	}

	end, err := db.Uint32ToInt32(endHeight)
	if err != nil {
		return nil, fmt.Errorf("convert end height: %w", err)
	}

	rows, err := qtx.GetWalletBlocksInRange(
		ctx, sqlc.GetWalletBlocksInRangeParams{
			WalletID:    int64(walletID),
			StartHeight: start,
			EndHeight:   end,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("get blocks in range: %w", err)
	}

	blocks := make([]db.Block, 0, len(rows))
	for _, row := range rows {
		block, err := buildBlock(
			sql.NullInt32{Int32: row.BlockHeight, Valid: true},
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
	walletID uint32, block *db.Block) (int32, error) {

	height, err := db.Uint32ToInt32(block.Height)
	if err != nil {
		return 0, fmt.Errorf("convert block height: %w", err)
	}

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
