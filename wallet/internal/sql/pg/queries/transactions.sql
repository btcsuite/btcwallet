-- name: InsertTransaction :one
-- Inserts a wallet-scoped transaction row and returns its database ID.
--
-- How:
-- - Writes only the transactions table.
-- - Expects the caller to have already resolved wallet scope and any optional
--   block reference.
-- - Expects the caller to supply the initial status explicitly so unmined rows
--   do not have to guess between `pending` and `published`.
-- Performance:
-- - Single-row insert. The cost is dominated by the wallet/hash uniqueness
--   checks and any optional block foreign-key validation.
INSERT INTO transactions (
    wallet_id,
    tx_hash,
    raw_tx,
    block_height,
    confirmed_order,
    tx_status,
    received_time,
    is_coinbase,
    tx_label
) VALUES (
    sqlc.arg('wallet_id'),
    sqlc.arg('tx_hash'),
    sqlc.arg('raw_tx'),
    sqlc.narg('block_height')::INTEGER,
    CASE
        WHEN sqlc.narg('block_height')::INTEGER IS NULL THEN NULL
        ELSE nextval('transactions_confirmed_order_seq')
    END,
    sqlc.arg('tx_status'),
    sqlc.arg('received_time'),
    sqlc.arg('is_coinbase'),
    sqlc.arg('tx_label')
)
RETURNING id;

-- name: GetTransactionMetaByHash :one
-- Retrieves the primary key and lightweight transaction metadata.
--
-- How:
-- - Reads only the transactions table because callers only need row identity
--   plus lightweight status/label fields.
-- Performance:
-- - Uses the wallet-scoped unique `(wallet_id, tx_hash)` lookup path.
SELECT
    id,
    block_height,
    is_coinbase,
    tx_status,
    tx_label
FROM transactions
WHERE wallet_id = $1 AND tx_hash = $2;

-- name: GetTransactionByHash :one
-- Retrieves the full transaction row along with optional block metadata.
--
-- How:
-- - Looks up the transaction by `(wallet_id, tx_hash)`.
-- - LEFT JOINs blocks on `block_height` so the same query handles mined and
--   unmined rows.
-- Performance:
-- - The unique transaction lookup limits the join fanout to at most one block
--   row.
SELECT
    t.id,
    t.tx_hash,
    t.raw_tx,
    t.received_time,
    t.block_height,
    b.header_hash AS block_hash,
    b.block_timestamp,
    t.is_coinbase,
    t.tx_status,
    t.tx_label
FROM transactions AS t
LEFT JOIN wallet_blocks AS b
    ON
        t.block_height = b.block_height
        AND t.wallet_id = b.wallet_id
WHERE t.wallet_id = $1 AND t.tx_hash = $2;

-- name: GetTxDetailByHash :one
-- Retrieves one transaction row for the detail read, with its optional block
-- metadata, wallet's synced height, and wallet-owned output and input edges.
--
-- How:
-- - Looks up the transaction by `(wallet_id, tx_hash)`.
-- - LEFT JOINs blocks on `block_height` so the same query handles mined and
--   unmined rows.
-- - LEFT JOINs the wallet's sync state so callers compute confirmations from
--   the same read. synced_height is NULL until the wallet syncs a block.
-- - Correlates JSON edge subqueries for owned outputs and (when not coinbase)
--   owned inputs so misses return without evaluating edge subqueries and hits
--   fetch everything in one round trip.
-- - Skips redundant `INNER JOIN addresses`: triggers keep each UTXO's address
--   and creating transaction in the same wallet.
SELECT
    t.id,
    t.tx_hash,
    t.raw_tx,
    t.received_time,
    t.block_height,
    b.header_hash AS block_hash,
    b.block_timestamp,
    t.tx_status,
    t.tx_label,
    s.synced_height,
    (
        coalesce(
            (
                SELECT
                    json_agg(
                        json_build_object(
                            'i', u.output_index,
                            'a', u.amount,
                            'n', coalesce(acc.account_name, '')
                        )
                    )
                FROM utxos AS u
                LEFT JOIN derived_addresses AS da
                    ON u.address_id = da.address_id
                LEFT JOIN accounts AS acc ON da.account_id = acc.id
                WHERE u.tx_id = t.id
            )::TEXT,
            '[]'
        )
    )::TEXT AS owned_outputs_json,
    (
        CASE
            WHEN t.is_coinbase THEN '[]'
            ELSE coalesce(
                (
                    SELECT
                        json_agg(
                            json_build_object(
                                'i', i.input_index,
                                'a', u.amount,
                                'n', coalesce(acc.account_name, '')
                            )
                        )
                    FROM tx_inputs AS i
                    INNER JOIN transactions AS p
                        ON
                            i.wallet_id = p.wallet_id
                            AND i.prev_tx_hash = p.tx_hash
                    INNER JOIN utxos AS u
                        ON
                            p.id = u.tx_id
                            AND i.prev_output_index = u.output_index
                    LEFT JOIN derived_addresses AS da
                        ON u.address_id = da.address_id
                    LEFT JOIN accounts AS acc ON da.account_id = acc.id
                    WHERE
                        i.wallet_id = t.wallet_id
                        AND i.tx_id = t.id
                )::TEXT,
                '[]'
            )
        END
    )::TEXT AS owned_inputs_json
FROM transactions AS t
LEFT JOIN wallet_blocks AS b
    ON
        t.block_height = b.block_height
        AND t.wallet_id = b.wallet_id
LEFT JOIN wallet_sync_states AS s ON t.wallet_id = s.wallet_id
WHERE t.wallet_id = $1 AND t.tx_hash = $2;

-- name: ListTransactionsWithoutBlock :many
-- Lists every wallet transaction row that currently has no confirming block.
--
-- How:
-- - Reads from transactions only and filters on rows with no confirming block.
-- - Includes the active unmined set (`pending` and `published`) together with
--   retained invalid history such as `failed`, `replaced`, or `orphaned`
--   rows.
-- - Returns typed NULL block metadata explicitly because unmined rows have no
--   block. `NULL::BYTEA AS block_hash` and `NULL::BIGINT AS block_timestamp`
--   keep the row shape aligned with the confirmed query below.
-- Performance:
-- - Matches the dedicated no-confirming-block history index.
SELECT
    t.id,
    t.tx_hash,
    t.raw_tx,
    t.received_time,
    t.block_height,
    NULL::BYTEA AS block_hash,
    NULL::BIGINT AS block_timestamp,
    t.is_coinbase,
    t.tx_status,
    t.tx_label
FROM transactions AS t
WHERE
    t.wallet_id = $1
    AND t.block_height IS NULL
ORDER BY t.received_time DESC, t.id DESC;

-- name: ListUnminedTransactions :many
-- Lists the wallet transactions that still belong to the active unmined set.
--
-- How:
-- - Reads from transactions only and filters on unmined rows that are still
--   in unmined `pending` or `published` status.
-- - Excludes orphaned/replaced/failed history so delete and rollback logic do
--   not treat retained invalid rows as active mempool spends.
-- - Returns typed NULL block metadata explicitly because unmined rows have no
--   block. `NULL::BYTEA AS block_hash` and `NULL::BIGINT AS block_timestamp`
--   keep the row shape aligned with other transaction queries.
-- Performance:
-- - Matches the dedicated unmined-history index while the more selective
--   live-only partial index stays available for conflict paths.
SELECT
    t.id,
    t.tx_hash,
    t.raw_tx,
    t.received_time,
    t.block_height,
    NULL::BYTEA AS block_hash,
    NULL::BIGINT AS block_timestamp,
    t.is_coinbase,
    t.tx_status,
    t.tx_label
FROM transactions AS t
WHERE
    t.wallet_id = $1
    AND t.block_height IS NULL
    AND t.tx_status IN (0, 1)
ORDER BY t.received_time DESC, t.id DESC;

-- name: ListTransactionsByHeightRange :many
-- Lists all confirmed transactions for a wallet in the provided height range.
--
-- How:
-- - Reads transactions in a wallet-scoped block-height range.
-- - INNER JOINs blocks on the natural `block_height` key to hydrate block hash
--   and timestamp for confirmed rows.
-- Performance:
-- - The `(wallet_id, block_height, confirmed_order)` index bounds the scan and
--   preserves wallet-observed order within each block before the single-row
--   block join.
SELECT
    t.id,
    t.tx_hash,
    t.raw_tx,
    t.received_time,
    t.block_height,
    b.header_hash AS block_hash,
    b.block_timestamp,
    t.is_coinbase,
    t.tx_status,
    t.tx_label
FROM transactions AS t
INNER JOIN wallet_blocks AS b
    ON
        t.block_height = b.block_height
        AND t.wallet_id = b.wallet_id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND t.block_height BETWEEN
    sqlc.arg('start_height')::INTEGER
    AND sqlc.arg('end_height')::INTEGER
ORDER BY t.block_height, t.confirmed_order, t.id;

-- name: ListOwnedOutputsByTxIDs :many
-- ListOwnedOutputsByTxIDs lists wallet-owned outputs created by the selected
-- transaction rows.
--
-- How:
-- - Reads directly from utxos by `tx_id` after the caller has already selected
--   the wallet-scoped transaction rows.
-- - Returns the output indexes, amounts, and owning account names needed by
--   the tx detail read model.
-- - LEFT JOINs derived_addresses and accounts so raw imported addresses return
--   NULL for account_name instead of being dropped.
-- - Has no wallet filter: the caller passes one wallet's tx IDs, BIGSERIAL
--   never reuses them, and a trigger keeps each UTXO's address in its
--   creating transaction's wallet.
-- Performance:
-- - Uses the provided tx-id array to bound the scan to the selected rows.
SELECT
    u.tx_id,
    u.output_index,
    u.amount,
    acc.account_name
FROM utxos AS u
LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE u.tx_id = any(sqlc.arg('tx_ids')::BIGINT [])
ORDER BY u.tx_id, u.output_index;

-- name: ListOwnedInputPrevOutputsByTxHashes :many
-- ListOwnedInputPrevOutputsByTxHashes lists wallet-owned previous outputs that
-- may be spent by selected transaction inputs.
--
-- How:
-- - Resolves previous transaction hashes to this wallet's tracked UTXO rows.
-- - Rejoins addresses so debit reconstruction does not depend only on
--   transaction wallet scope.
-- - Reconstructs debit ownership from recorded credits, including credits
--   whose spenders or creating transactions are no longer eligible.
-- - LEFT JOINs derived_addresses and accounts so raw imported addresses return
--   NULL for account_name instead of being dropped.
-- Performance:
-- - Uses one batched transaction-hash lookup, then the UTXO tx-id index for the
--   previous transactions' wallet-owned outputs.
SELECT
    t.tx_hash,
    u.output_index,
    u.amount,
    acc.account_name
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
    AND t.tx_hash = any(sqlc.arg('tx_hashes')::BYTEA [])
ORDER BY t.tx_hash, u.output_index;

-- name: ListTxOwnedOutputs :many
-- ListTxOwnedOutputs lists the wallet-owned outputs created by one
-- transaction row.
--
-- How:
-- - Reads utxos by `tx_id` after the caller has selected the wallet-scoped
--   transaction row.
-- - LEFT JOINs derived_addresses and accounts so raw imported addresses return
--   NULL for account_name instead of being dropped.
-- - Filters on the address wallet only: a trigger keeps each UTXO's address
--   and creating transaction in the same wallet.
-- Performance:
-- - Scalar parameters let the plan cache keep one generic plan. With an ID
--   array, the planner re-plans this join on every call.
SELECT
    u.output_index,
    u.amount,
    acc.account_name
FROM utxos AS u
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    u.tx_id = sqlc.arg('tx_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
ORDER BY u.output_index;

-- name: ListTxOwnedInputs :many
-- ListTxOwnedInputs lists the wallet-owned previous outputs spent by one
-- transaction row, in input order.
--
-- How:
-- - Reads the row's recorded prevouts from tx_inputs, resolves each previous
--   transaction hash in the same wallet, then the credit at that index.
-- - Reconstructs debit ownership from recorded credits, including credits
--   whose spenders or creating transactions are no longer eligible.
-- - LEFT JOINs derived_addresses and accounts so raw imported addresses return
--   NULL for account_name instead of being dropped.
-- Performance:
-- - Scalar parameters let the plan cache keep one generic plan. With a hash
--   array, the planner re-plans this join on every call.
SELECT
    i.input_index,
    u.amount,
    acc.account_name
FROM tx_inputs AS i
INNER JOIN transactions AS p
    ON
        i.wallet_id = p.wallet_id
        AND i.prev_tx_hash = p.tx_hash
INNER JOIN utxos AS u
    ON
        p.id = u.tx_id
        AND i.prev_output_index = u.output_index
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    i.wallet_id = sqlc.arg('wallet_id')
    AND i.tx_id = sqlc.arg('tx_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
ORDER BY i.input_index;

-- name: UpdateTransactionLabelByHash :execrows
-- Updates only the user-visible transaction label.
--
-- How:
-- - Leaves block assignment and status untouched.
-- - Exists for user-facing metadata edits only; wallet-internal state
--   transitions use dedicated helper queries.
-- Performance:
-- - Updates at most one row through the wallet-scoped unique tx-hash lookup.
UPDATE transactions
SET tx_label = sqlc.arg('label')
WHERE
    wallet_id = sqlc.arg('wallet_id')
    AND tx_hash = sqlc.arg('tx_hash');

-- name: UpdateTransactionStateByHash :execrows
-- Updates the stored block assignment and wallet-relative status for one
-- transaction row.
--
-- How:
-- - Leaves immutable transaction facts such as `raw_tx`, credits, and spent
--   inputs untouched.
-- - Leaves the user-visible label untouched so callers can patch label and
--   state independently or together inside one SQL transaction.
-- - Expects callers to validate any required block reference and state
--   invariants before issuing the update.
-- Performance:
-- - Updates at most one row through the wallet-scoped unique tx-hash lookup.
UPDATE transactions
SET
    confirmed_order = CASE
        WHEN sqlc.narg('block_height')::INTEGER IS NULL THEN NULL
        WHEN
            block_height = sqlc.narg('block_height')::INTEGER
            AND confirmed_order IS NOT NULL
            THEN confirmed_order
        ELSE nextval('transactions_confirmed_order_seq')
    END,
    block_height = sqlc.narg('block_height')::INTEGER,
    tx_status = sqlc.arg('status')
WHERE
    wallet_id = sqlc.arg('wallet_id')
    AND tx_hash = sqlc.arg('tx_hash');

-- name: UpdateTransactionStatusByIDs :execrows
-- Updates the wallet-relative status for a set of transaction row IDs.
--
-- How:
-- - Exists for wallet-internal replacement and invalidation flows after the
--   caller has already identified the affected rows.
-- - Leaves block assignment untouched; rollback/disconnect continues to use the
--   dedicated rewind helpers below.
-- Performance:
-- - Restricts by wallet scope first, then matches only the provided ID set.
UPDATE transactions
SET tx_status = sqlc.arg('status')
WHERE
    wallet_id = sqlc.arg('wallet_id')
    AND id = any(sqlc.arg('tx_ids')::BIGINT []);

-- name: DeleteUnminedTransactionByHash :execrows
-- Deletes an unconfirmed transaction row.
--
-- How:
-- - Deletes only rows whose `block_height` is still NULL and whose status is
--   still unmined `pending` or `published`.
-- - Preserves orphaned/replaced/failed history; those rows must remain visible
--   for audit/reorg handling instead of being treated as ordinary mempool data.
-- - The caller must delete or restore dependent UTXO rows first.
-- Performance:
-- - Targets at most one row by `(wallet_id, tx_hash)`.
DELETE FROM transactions
WHERE
    wallet_id = $1
    AND tx_hash = $2
    AND block_height IS NULL
    AND tx_status IN (0, 1);

-- name: DeleteUnminedTransactionByHashWithInvalid :execrows
-- Deletes an unmined transaction row whatever its wallet-relative status.
--
-- How:
-- - Matches DeleteUnminedTransactionByHash but drops the status predicate, so
--   a row an earlier event made `replaced`, `failed` or `orphaned` is removed
--   too. Confirmed rows stay protected by the block_height check.
-- - Used by branch deletion only, which takes a whole branch including
--   descendants already made terminal.
-- - Leaf DeleteTx must keep using DeleteUnminedTransactionByHash, whose status
--   predicate is what stops it erasing retained history.
-- Performance:
-- - Targets at most one row by `(wallet_id, tx_hash)`.
DELETE FROM transactions
WHERE
    wallet_id = $1
    AND tx_hash = $2
    AND block_height IS NULL;

-- name: GetWalletTxGraphPresence :one
-- Reports which parts of the wallet's transaction graph hold any rows, so a
-- scan batch can skip lookups that cannot match. Each check stops at the
-- first row of an existing index.
SELECT
    (EXISTS (
        SELECT 1 FROM transactions AS t
        WHERE t.wallet_id = sqlc.arg('wallet_id')
    ))::BOOLEAN AS has_transactions,
    (EXISTS (
        SELECT 1 FROM transactions AS t
        WHERE
            t.wallet_id = sqlc.arg('wallet_id')
            AND t.block_height IS NULL AND t.tx_status IN (0, 1)
    ))::BOOLEAN AS has_unmined,
    (EXISTS (
        SELECT 1 FROM utxo_leases AS l
        WHERE l.wallet_id = sqlc.arg('wallet_id')
    ))::BOOLEAN AS has_leases;
