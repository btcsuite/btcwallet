package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"iter"
	"slices"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
)

// ListAddresses returns a page of addresses matching the given query.
func (s *Store) ListAddresses(ctx context.Context,
	query db.ListAddressesQuery) (page.Result[db.AddressInfo, uint32], error) {

	var empty page.Result[db.AddressInfo, uint32]

	if query.Page.Limit() == 0 {
		return empty, db.ErrInvalidPageLimit
	}

	target, err := query.Target()
	if err != nil {
		return empty, err
	}

	var items []db.AddressInfo

	err = s.execRead(ctx, func(q *sqlc.Queries) error {
		var err error

		// The account query provides the requested projection in one read.
		if target == db.ListTargetByAccount {
			items, err = listAddressesByAccount(ctx, q, query)
			return err
		}

		items, err = listRawImportedAddresses(ctx, q, query)

		if err != nil || query.ScriptsOnly || len(items) == 0 {
			return err // Skip the optional metadata read.
		}

		items, err = listAddressDetails(ctx, q, query.WalletID, items)

		return err
	})
	if err != nil {
		return empty, err
	}

	return page.BuildResult(
		query.Page, items,
		func(item db.AddressInfo) uint32 {
			return item.ID
		},
	), nil
}

// IterAddresses returns an iterator over paginated address results.
func (s *Store) IterAddresses(ctx context.Context,
	query db.ListAddressesQuery) iter.Seq2[db.AddressInfo, error] {

	return page.Iter(
		ctx, query, s.ListAddresses, db.NextListAddressesQuery,
	)
}

// listAddressesByAccount selects the page for the named account in its scope.
func listAddressesByAccount(ctx context.Context, q *sqlc.Queries,
	query db.ListAddressesQuery) ([]db.AddressInfo, error) {

	params := buildAddressPageParams(query)

	// Fetch details for the selected account page in one query. Raw
	// imports load their details by ID after selecting their scripts.
	if !query.ScriptsOnly {
		rows, err := q.ListAccountAddressDetailsPage(
			ctx, sqlc.ListAccountAddressDetailsPageParams(params),
		)
		if err != nil {
			return nil, fmt.Errorf("list account address details: %w", err)
		}

		items := make([]db.AddressInfo, 0, len(rows))

		return appendAddressDetails(items, rows)
	}

	rows, err := q.ListAddressScriptsByAccount(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("list addresses by account: %w", err)
	}

	return db.AddressScriptRowsToInfo[int64](rows)
}

// listRawImportedAddresses selects the page for the wallet's raw imports.
func listRawImportedAddresses(ctx context.Context, q *sqlc.Queries,
	query db.ListAddressesQuery) ([]db.AddressInfo, error) {

	rows, err := q.ListRawImportedAddressScripts(
		ctx, sqlc.ListRawImportedAddressScriptsParams{
			WalletID:  int64(query.WalletID),
			PageLimit: int64(query.Page.Limit()) + 1,
			CursorID:  addressCursor(query),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("list raw imported addresses: %w", err)
	}

	return db.AddressScriptRowsToInfo[int64](rows)
}

// listAddressDetails enriches the selected page with current metadata.
// The query uses only its IDs, including the existing lookahead row.
func listAddressDetails(ctx context.Context, q *sqlc.Queries,
	walletID uint32, pageItems []db.AddressInfo) ([]db.AddressInfo, error) {

	ids := make([]int64, len(pageItems))
	for i, item := range pageItems {
		ids[i] = int64(item.ID)
	}

	params := sqlc.ListAddressDetailsByIDsParams{
		WalletID:   int64(walletID),
		AddressIds: rowIDsJSON(ids),
	}

	rows, err := q.ListAddressDetailsByIDs(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("list address details: %w", err)
	}

	// Raw imports can reuse the script page's storage for their metadata.
	items, err := appendAddressDetails(pageItems[:0], rows)
	if err != nil {
		return nil, err
	}

	// Ordering by the cursor here keeps SQLite's keyed lookup free of a
	// temporary SQL sort over the full metadata projection.
	slices.SortFunc(items, func(left, right db.AddressInfo) int {
		return cmp.Compare(left.ID, right.ID)
	})

	return items, nil
}

// appendAddressDetails maps both SQLite metadata projections through the same
// decoder so account listings and raw-import lookups preserve the sync policy.
func appendAddressDetails[T sqlc.ListAddressDetailsByIDsRow |
	sqlc.ListAccountAddressDetailsPageRow](items []db.AddressInfo,
	rows []T) ([]db.AddressInfo, error) {

	for _, raw := range rows {
		row := sqlc.ListAddressesByScriptPubKeysRow(raw)

		info, err := addressRowToInfo(row)
		if err != nil {
			return nil, fmt.Errorf("map address details: %w", err)
		}

		info.NoChainSync = row.NoChainSync.Bool
		items = append(items, *info)
	}

	return items, nil
}

// addressCursor converts an optional page cursor into a nullable sqlc value.
func addressCursor(q db.ListAddressesQuery) sql.NullInt64 {
	if q.Page.After == nil {
		return sql.NullInt64{}
	}

	return sql.NullInt64{
		Int64: int64(*q.Page.After),
		Valid: true,
	}
}

// buildAddressPageParams translates a ListAddresses query to
// ListAddressScriptsByAccount parameters, handling pagination cursors.
func buildAddressPageParams(
	q db.ListAddressesQuery) sqlc.ListAddressScriptsByAccountParams {

	return sqlc.ListAddressScriptsByAccountParams{
		WalletID:    int64(q.WalletID),
		Purpose:     int64(q.Scope.Purpose),
		CoinType:    int64(q.Scope.Coin),
		AccountName: *q.AccountName,
		CursorID:    addressCursor(q),
		PageLimit:   int64(q.Page.Limit()) + 1,
	}
}
