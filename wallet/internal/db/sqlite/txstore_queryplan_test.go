package sqlite

import (
	"strings"
	"testing"

	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// queryPlanDetails returns the EXPLAIN QUERY PLAN detail of each plan step
// for query, binding numArgs NULL parameters. It uses a migrated schema
// without planner statistics, which is how a new wallet starts.
func queryPlanDetails(t *testing.T, query string, numArgs int) []string {
	t.Helper()

	store, closeStore := newTestStore(t)
	t.Cleanup(closeStore)

	rows, err := store.db.QueryContext(
		t.Context(), "EXPLAIN QUERY PLAN "+query, make([]any, numArgs)...,
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rows.Close()) })

	var details []string
	for rows.Next() {
		var (
			id, parent, unused int
			detail             string
		)

		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
		details = append(details, detail)
	}

	require.NoError(t, rows.Err())

	return details
}

// TestInputCompetitorQueryPlansProbeFullPrevout guards against competitor
// lookups that read all of a wallet's inputs for each claimed prevout. That
// plan makes recording a confirmed transaction grow with wallet history.
func TestInputCompetitorQueryPlansProbeFullPrevout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		query   string
		numArgs int
		probes  int
	}{
		{
			// The eligible_transactions view adds a second probe.
			name:    "input validity",
			query:   sqlc.GetTxInputValidity,
			numArgs: 2,
			probes:  2,
		},
		{
			name:    "conflict listing",
			query:   sqlc.ListConflictingTransactions,
			numArgs: 2,
			probes:  1,
		},
		{
			name:    "graph state change",
			query:   sqlc.HasTxGraphStateChange,
			numArgs: 3,
			probes:  1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Explain the query on an unanalyzed schema.
			details := queryPlanDetails(t, test.query, test.numArgs)

			// Assert: No step scans the competitor inputs, and each
			// probe uses the whole prevout key. The exact count stops
			// another probe from standing in for a lost one.
			var probes int
			for _, detail := range details {
				otherScan := detail == "SCAN other" ||
					strings.HasPrefix(detail, "SCAN other ")
				require.False(t, otherScan, "competitor scan: %s",
					detail)

				if !strings.HasPrefix(detail, "SEARCH other ") {
					continue
				}

				probes++

				require.Contains(t, detail, "(wallet_id=? AND "+
					"prev_tx_hash=? AND prev_output_index=?)")
			}

			require.Equal(t, test.probes, probes)
		})
	}
}

// TestConfirmationWriteQueryPlansSeekBlockOrder guards against confirmation
// writes that scan every transaction to find the next confirmed_order.
func TestConfirmationWriteQueryPlansSeekBlockOrder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		query   string
		numArgs int
		alias   string
	}{
		{
			name:    "insert",
			query:   sqlc.InsertTransaction,
			numArgs: 8,
			alias:   "transactions",
		},
		{
			name:    "state update",
			query:   sqlc.UpdateTransactionStateByHash,
			numArgs: 4,
			alias:   "peer",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Explain the write on an unanalyzed schema.
			details := queryPlanDetails(t, test.query, test.numArgs)

			// Assert: max(confirmed_order) seeks the confirming
			// block in the confirmed-height index.
			require.Contains(t, details, "SEARCH "+test.alias+
				" USING COVERING INDEX "+
				"idx_transactions_by_confirmed_height "+
				"(block_height=? AND wallet_id=?)")
		})
	}
}

// TestWatchQueryPlansProbeBranchInputs guards against watch reads that drive
// the owned branch walk from a wallet-wide tx_inputs range. Without planner
// statistics, SQLite would otherwise read every input of the wallet once per
// branch row, so the watch reads would grow with wallet history instead of
// with the unmined branch.
func TestWatchQueryPlansProbeBranchInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		query string
	}{
		{name: "load watch set", query: sqlc.LoadWatchSet},
		{name: "outputs to watch", query: sqlc.ListOutputsToWatch},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: Explain the read on an unanalyzed schema.
			details := queryPlanDetails(t, test.query, 1)

			// Assert: Every input lookup binds more than the wallet,
			// so a branch row probes its own inputs by key.
			var branchWalks, ancestorWalks int
			for _, detail := range details {
				walletRange := strings.HasPrefix(
					detail, "SEARCH claim ",
				) && strings.HasSuffix(detail, "(wallet_id=?)")
				require.False(t, walletRange,
					"wallet-wide input range: %s", detail)

				switch detail {
				case "MATERIALIZE owned_branch":
					branchWalks++

				case "MATERIALIZE ancestors",
					"CO-ROUTINE ancestors":

					ancestorWalks++
				}
			}

			// Assert: Both arms read one materialized owned_branch,
			// so the eligibility ancestor walk appears once. A
			// second walk would double the cost of every refresh.
			require.Equal(t, 1, branchWalks)
			require.Equal(t, 1, ancestorWalks)
		})
	}
}
