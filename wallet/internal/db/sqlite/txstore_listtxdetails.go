package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListTxDetails lists detailed wallet-scoped transaction views using wallet
// tx-reader range semantics.
func (s *Store) ListTxDetails(ctx context.Context,
	query db.ListTxDetailsQuery) ([]db.TxDetailInfo, error) {

	var details []db.TxDetailInfo

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		var err error

		details, err = db.ListTxDetailsWithOps(ctx, query, &listTxDetailsOps{
			txDetailEdgesOps: txDetailEdgesOps{q: q},
		})

		return err
	})
	if err != nil {
		return nil, err
	}

	return details, nil
}

// listTxDetailsOps adapts sqlite sqlc queries to the shared ListTxDetails flow.
type listTxDetailsOps struct {
	txDetailEdgesOps
}

var _ db.ListTxDetailsOps = (*listTxDetailsOps)(nil)

// ListUnmined loads every transaction row that currently has no confirming
// block. This includes the active unmined set together with any retained
// invalid history that rollback or invalidation flows left without a confirming
// block. A non-empty label keeps only rows whose label equals it exactly.
func (o *listTxDetailsOps) ListUnmined(ctx context.Context,
	query db.ListUnminedTxDetailsQuery) ([]db.TxDetailBase, error) {

	rows, err := o.unminedRows(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list tx details without block: %w", err)
	}

	bases := make([]db.TxDetailBase, len(rows))
	for i, row := range rows {
		bases[i] = db.TxDetailBase{
			ID:       row.ID,
			Hash:     row.TxHash,
			RawTx:    row.RawTx,
			Received: row.ReceivedTime,
			Status:   row.TxStatus,
			Label:    row.TxLabel,
		}
	}

	return bases, nil
}

// ListConfirmed loads the confirmed height-range view used by ListTxDetails
// when callers query mined history. A non-empty label keeps only rows whose
// label equals it exactly.
func (o *listTxDetailsOps) ListConfirmed(ctx context.Context,
	query db.ListConfirmedTxDetailsQuery) ([]db.TxDetailBase, error) {

	rows, err := o.confirmedRows(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list confirmed tx details: %w", err)
	}

	bases := make([]db.TxDetailBase, len(rows))
	for i, row := range rows {
		block, err := buildBlock(
			row.BlockHeight, row.BlockHash,
			sql.NullInt64{Int64: row.BlockTimestamp, Valid: true},
		)
		if err != nil {
			return nil, err
		}

		bases[i] = db.TxDetailBase{
			ID:       row.ID,
			Hash:     row.TxHash,
			RawTx:    row.RawTx,
			Received: row.ReceivedTime,
			Block:    block,
			Status:   row.TxStatus,
			Label:    row.TxLabel,
		}
	}

	if query.Reverse {
		db.ReverseTxDetailBasesByBlock(bases)
	}

	return bases, nil
}

// unminedRows reads the rows without a confirming block. A labeled query reads
// them through the label index and returns the same columns, so its rows
// convert to the unlabeled row type.
func (o *listTxDetailsOps) unminedRows(ctx context.Context,
	query db.ListUnminedTxDetailsQuery) (
	[]sqlc.ListTransactionsWithoutBlockRow, error) {

	if query.Label == "" {
		return o.q.ListTransactionsWithoutBlock(ctx, int64(query.WalletID))
	}

	labeled, err := o.q.ListLabeledTransactionsWithoutBlock(
		ctx, sqlc.ListLabeledTransactionsWithoutBlockParams{
			WalletID: int64(query.WalletID),
			Label:    query.Label,
		},
	)
	if err != nil {
		return nil, err
	}

	rows := make([]sqlc.ListTransactionsWithoutBlockRow, len(labeled))
	for i, row := range labeled {
		rows[i] = sqlc.ListTransactionsWithoutBlockRow(row)
	}

	return rows, nil
}

// confirmedRows reads the rows in the height range. A labeled query reads them
// through the label index and returns the same columns, so its rows convert to
// the unlabeled row type.
func (o *listTxDetailsOps) confirmedRows(ctx context.Context,
	query db.ListConfirmedTxDetailsQuery) (
	[]sqlc.ListTransactionsByHeightRangeRow, error) {

	if query.Label == "" {
		return o.q.ListTransactionsByHeightRange(
			ctx, sqlc.ListTransactionsByHeightRangeParams{
				WalletID:    int64(query.WalletID),
				StartHeight: int64(query.StartHeight),
				EndHeight:   int64(query.EndHeight),
			},
		)
	}

	labeled, err := o.q.ListLabeledTransactionsByHeightRange(
		ctx, sqlc.ListLabeledTransactionsByHeightRangeParams{
			WalletID:    int64(query.WalletID),
			Label:       query.Label,
			StartHeight: int64(query.StartHeight),
			EndHeight:   int64(query.EndHeight),
		},
	)
	if err != nil {
		return nil, err
	}

	rows := make([]sqlc.ListTransactionsByHeightRangeRow, len(labeled))
	for i, row := range labeled {
		rows[i] = sqlc.ListTransactionsByHeightRangeRow(row)
	}

	return rows, nil
}
