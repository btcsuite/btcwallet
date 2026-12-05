package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
	"github.com/jackc/pgx/v5"
)

// ListUTXOs lists all current wallet-owned UTXOs matching the caller filters.
//
// Only outputs from published transactions are listed. Unpublished outputs
// can be retrieved with GetUtxo for explicit transaction chaining.
func (s *Store) ListUTXOs(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, error) {

	err := query.Validate()
	if err != nil {
		return nil, err
	}

	return dbruntime.Read(ctx, s, s.queries, defaultReadConfig(),
		func(ctx context.Context, q *sqlc.Queries) ([]db.UtxoInfo, error) {
			return listUTXOs(ctx, q, query)
		})
}

// ListUTXOSnapshot reads a listing and its freshness proof in one native
// transaction, so different sessions cannot supply the rows and the proof.
func (s *Store) ListUTXOSnapshot(ctx context.Context,
	query db.ListUtxosQuery) ([]db.UtxoInfo, string, error) {

	err := query.Validate()
	if err != nil {
		return nil, "", err
	}

	err = s.CheckHealthy()
	if err != nil {
		return nil, "", fmt.Errorf("check PostgreSQL Store health: %w", err)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, "", fmt.Errorf("begin UTXO snapshot: %w", err)
	}

	// Caller cancellation must not leave a read transaction in the pool.
	defer func() { _ = rollbackTx(ctx, tx.Rollback) }()

	// The nonce is local to the session that produced these rows. Database
	// snapshots alone can have the same transaction IDs on different
	// servers. A lease or a standby can change results without proving
	// the same visibility, so neither can issue a cache token.
	var version string

	err = tx.QueryRow(ctx, `
		SELECT CASE WHEN pg_is_in_recovery()
			OR EXISTS (SELECT 1 FROM utxo_leases WHERE wallet_id = $1)
		THEN ''
		ELSE set_config('btcwallet.utxo_cache_snapshot',
			gen_random_uuid()::text, false)
			|| ':' || pg_current_snapshot()::text
		END
	`, int64(query.WalletID)).Scan(&version)
	if err != nil {
		return nil, "", fmt.Errorf("read UTXO snapshot revision: %w", err)
	}

	rows, err := listUTXOs(ctx, s.queries.WithTx(tx), query)
	if err != nil {
		return nil, "", err
	}

	// Publish the proof only after the session marker survives the
	// transaction. Rollback restores the previous session setting.
	err = tx.Commit(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("commit UTXO snapshot: %w", err)
	}

	return rows, version, nil
}

// listUTXOs uses the same query and result mapping for ordinary statements
// and proved reads. The Store entry point validates the supplied query.
func listUTXOs(ctx context.Context, q *sqlc.Queries,
	query db.ListUtxosQuery) ([]db.UtxoInfo, error) {

	rows, err := q.ListUtxos(ctx, buildListUtxosParams(query))
	if err != nil {
		return nil, fmt.Errorf("list utxos: %w", err)
	}

	utxos := make([]db.UtxoInfo, len(rows))
	for i, row := range rows {
		// Retain validated joins for the shared custody override.
		shape := db.UtxoAddressShape{
			IsDerived:        row.AddressIsDerived,
			DerivedAddressID: row.DerivedAddressID,
			AccountID:        row.AccountID,
			AccountIsDerived: row.AccountIsDerived,
			AccountNumber:    row.AccountNumber,
		}

		err = db.ValidateUtxoAddressShape(shape)
		if err != nil {
			return nil, err
		}

		// Decode directly into the output slice element to avoid a
		// per-row heap allocation for an intermediate *db.UtxoInfo.
		utxos[i], err = utxoInfoFromRow(
			row.TxHash, row.OutputIndex, row.Amount,
			row.ScriptPubKey, row.ReceivedTime, row.IsCoinbase,
			row.BlockHeight,
		)
		if err != nil {
			return nil, err
		}

		err = applyListRowEnrichment(&utxos[i], row)
		if err != nil {
			return nil, err
		}

		utxos[i].Spendable = shape.SpendabilityOverride()

		// Raw imports have no account provenance; the query's key-material
		// result supplies their custody without changing the HD override.
		if row.RawIsWatchOnly {
			spendable := false
			utxos[i].Spendable = &spendable
		}
	}

	return utxos, nil
}

// buildListUtxosParams prepares the typed nullable filters required by the
// postgres ListUtxos query. The NowUtc argument feeds the lease-expiration
// check the query performs in SQL, in line with the existing Balance /
// lease-query convention this repo follows.
func buildListUtxosParams(query db.ListUtxosQuery) sqlc.ListUtxosParams {
	purpose, coinType := db.ScopeFilter(query.Scope)

	return sqlc.ListUtxosParams{
		NowUtc:        time.Now().UTC(),
		WalletID:      int64(query.WalletID),
		Purpose:       purpose,
		CoinType:      coinType,
		AccountNumber: db.NullableUint32ToSQLInt64(query.Account),
		AccountName:   db.NullableStringToSQLNullString(query.AccountName),
		MinConfirms:   db.NullableInt32ToSQLInt32(query.MinConfs),
		MaxConfirms:   db.NullableInt32ToSQLInt32(query.MaxConfs),
	}
}

// applyListRowEnrichment derives and sets the per-row UTXO enrichment
// fields (account name, address type, has-script bit, lease status) on utxo
// from a ListUtxos result row.
func applyListRowEnrichment(utxo *db.UtxoInfo,
	row sqlc.ListUtxosRow) error {

	addrType, err := db.IDToAddressType(row.TypeID)
	if err != nil {
		return fmt.Errorf("addr type: %w", err)
	}

	keyScope, hasScope, err := db.KeyScopeFromNullIDs(
		row.Purpose, row.CoinType,
	)
	if err != nil {
		return fmt.Errorf("key scope: %w", err)
	}

	if row.AddressIsDerived && !hasScope {
		return fmt.Errorf("key scope: %w", db.ErrInvalidListAddressesQuery)
	}

	if row.AccountName.Valid {
		utxo.AccountName = row.AccountName.String
	}

	utxo.AddrType = addrType
	utxo.HasScript = row.HasScript
	utxo.IsLocked = row.IsLocked

	// Conflict metadata describes branch compatibility, not custody or leasing.
	utxo.HasConflictingTx = row.HasConflictingTx

	if hasScope {
		utxo.KeyScope = keyScope
	}

	// Carry the synced tip from the same query snapshot. PostgreSQL's
	// synced_height is a nonnegative INTEGER coalesced to -1 in SQL, so
	// every value fits in int32.
	utxo.SyncedHeight = int32(row.SyncedHeight)

	return nil
}
