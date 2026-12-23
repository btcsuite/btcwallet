-- name: InsertTransaction :one
-- Inserts a wallet-scoped transaction row and returns its database ID.
--
-- How:
-- - Writes only the transactions table.
-- - Expects the caller to have already resolved wallet scope and any optional
--   block reference.
-- - Expects the caller to supply the initial status explicitly so unmined rows
--   do not have to guess between `pending` and `published`.
-- - Assigns confirmed_order after the rows already in the same Wallet block.
--   Readers order confirmed rows by block first, so the token only needs to
--   be monotonic within a block.
-- Performance:
-- - Single-row insert. The cost is dominated by the wallet/hash uniqueness
--   checks and any optional block foreign-key validation.
-- - The block-scoped confirmed_order lookup uses the confirmed-height index
--   instead of scanning every transaction row.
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
    cast(sqlc.narg('block_height') AS INTEGER),
    CASE
        WHEN cast(sqlc.narg('block_height') AS INTEGER) IS NULL THEN NULL
        ELSE (
            SELECT coalesce(max(confirmed_order), 0) + 1
            FROM transactions
            WHERE
                wallet_id = sqlc.arg('wallet_id')
                AND block_height = cast(sqlc.narg('block_height') AS INTEGER)
        )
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
WHERE wallet_id = ? AND tx_hash = ?;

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
WHERE t.wallet_id = ? AND t.tx_hash = ?;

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
--   owned inputs so one prepared statement replaces three separate reads.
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
    cast(
        coalesce(
            (
                SELECT
                    json_group_array(
                        json_object(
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
            ),
            '[]'
        ) AS TEXT
    ) AS owned_outputs_json,
    cast(
        CASE
            WHEN t.is_coinbase THEN '[]'
            ELSE coalesce(
                (
                    SELECT
                        json_group_array(
                            json_object(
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
                ),
                '[]'
            )
        END AS TEXT
    ) AS owned_inputs_json
FROM transactions AS t
LEFT JOIN wallet_blocks AS b
    ON
        t.block_height = b.block_height
        AND t.wallet_id = b.wallet_id
LEFT JOIN wallet_sync_states AS s ON t.wallet_id = s.wallet_id
WHERE t.wallet_id = ? AND t.tx_hash = ?;

-- name: ListTransactionsWithoutBlock :many
-- Lists every wallet transaction row that currently has no confirming block.
--
-- How:
-- - Reads from transactions only and filters on rows with no confirming block.
-- - Includes the active unmined set (`pending` and `published`) together with
--   retained invalid history such as `failed`, `replaced`, or `orphaned`
--   rows.
-- - Projects typed NULL block metadata through a LEFT JOIN on the block key,
--   which never matches a NULL `block_height`, so sqlc preserves the nullable
--   block columns while the row shape stays aligned with the confirmed query
--   below.
-- Performance:
-- - Matches the dedicated no-confirming-block history index.
-- - The block-key join is one index probe per row; a constant-false join
--   condition makes SQLite scan every wallet block per row.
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
        t.wallet_id = b.wallet_id
        AND t.block_height = b.block_height
WHERE
    t.wallet_id = ?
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
-- - Projects typed NULL block metadata through a LEFT JOIN on the block key,
--   which never matches a NULL `block_height`, so sqlc preserves the nullable
--   block columns while the row shape stays aligned with other transaction
--   queries.
-- Performance:
-- - Matches the dedicated unmined-history index while the more selective
--   live-only partial index stays available for conflict paths.
-- - The block-key join is one index probe per row; a constant-false join
--   condition makes SQLite scan every wallet block per row.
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
        t.wallet_id = b.wallet_id
        AND t.block_height = b.block_height
WHERE
    t.wallet_id = ?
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
    AND t.block_height >= cast(sqlc.arg('start_height') AS INTEGER)
    AND t.block_height <= cast(sqlc.arg('end_height') AS INTEGER)
ORDER BY t.block_height, t.confirmed_order, t.id;

-- name: ListLabeledTransactionsWithoutBlock :many
-- Lists the transaction rows with no confirming block whose label equals a
-- non-empty label exactly.
--
-- How:
-- - Same rows and order as ListTransactionsWithoutBlock, keeping only the
--   label's rows.
-- - Selects the same columns in the same order, so the Go code can convert its
--   row type to that query's.
-- Performance:
-- - The literal `tx_label != ''` repeats the partial label index predicate, so
--   the planner can seek that index.
-- - Without planner statistics, SQLite walks the unmined-history index for its
--   order and checks the label on every row. The unary `+` on the leading
--   ORDER BY key makes it seek the label index and sort the few matches
--   instead.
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
        t.wallet_id = b.wallet_id
        AND t.block_height = b.block_height
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND t.tx_label = cast(sqlc.arg('label') AS TEXT)
    AND t.tx_label != ''
    AND t.block_height IS NULL
ORDER BY +t.received_time DESC, t.id DESC;

-- name: ListLabeledTransactionsByHeightRange :many
-- Lists the confirmed transactions in the provided height range whose label
-- equals a non-empty label exactly.
--
-- How:
-- - Same rows and order as ListTransactionsByHeightRange, keeping only the
--   label's rows.
-- - Selects the same columns in the same order, so the Go code can convert its
--   row type to that query's.
-- Performance:
-- - The literal `tx_label != ''` repeats the partial label index predicate, so
--   the planner can seek that index.
-- - Without planner statistics, SQLite scans the block-range index and checks
--   the label on every row in the range. The unary `+` on the height bounds
--   and on the leading ORDER BY key makes it seek the label index and sort the
--   few matches instead. Both are needed: either alone still leads SQLite to
--   the block-range index.
-- - The plan is fixed, so a label shared by many rows, such as a fixed sweep
--   label, reads all of the wallet's rows with that label before the height
--   bounds drop the ones outside the range.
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
    AND t.tx_label = cast(sqlc.arg('label') AS TEXT)
    AND t.tx_label != ''
    AND +t.block_height >= cast(sqlc.arg('start_height') AS INTEGER)
    AND +t.block_height <= cast(sqlc.arg('end_height') AS INTEGER)
ORDER BY +t.block_height, t.confirmed_order, t.id;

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
-- - Takes the IDs as one JSON array, decoded with `json_each`. The caller
--   passes each ID once: unlike `IN`, a repeated ID repeats its rows.
-- - Filters on the address wallet only: a trigger keeps each UTXO's address
--   and creating transaction in the same wallet.
-- Performance:
-- - The CROSS JOINs make the ID list the outer loop, so each ID probes the
--   UTXO tx-id index once. Without them the planner starts from the wallet's
--   addresses and checks the whole list per address.
-- - One JSON parameter keeps the bound-variable count fixed: SQLite caps it at
--   32,766, and the driver binds a list in time quadratic in its length.
-- - The CTE binds the parameter because sqlc does not rewrite arguments inside
--   table-valued function calls.
WITH id_list AS (
    SELECT cast(sqlc.arg('tx_ids_json') AS TEXT) AS ids_json
)

SELECT
    u.tx_id,
    u.output_index,
    u.amount,
    acc.account_name
FROM id_list AS l
CROSS JOIN json_each(l.ids_json) AS i
CROSS JOIN utxos AS u
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    u.tx_id = i.value
    AND a.wallet_id = sqlc.arg('wallet_id')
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
-- - Takes the hashes as one JSON array of hex strings, decoded with
--   `json_each` and `unhex`.
-- Performance:
-- - Uses one batched transaction-hash lookup, then the UTXO tx-id index for the
--   previous transactions' wallet-owned outputs.
-- - One JSON parameter keeps the bound-variable count fixed: SQLite caps it at
--   32,766, and the driver binds a list in time quadratic in its length.
-- - The CTE binds the parameter because sqlc does not rewrite arguments inside
--   table-valued function calls.
WITH hash_list AS (
    SELECT cast(sqlc.arg('tx_hashes_json') AS TEXT) AS hashes_json
)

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
    AND t.tx_hash IN (
        SELECT unhex(h.value)
        FROM hash_list AS l, json_each(l.hashes_json) AS h
    )
ORDER BY t.tx_hash, u.output_index;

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
-- - A newly confirmed row is ordered after rows already in that Wallet block.
-- Performance:
-- - Updates at most one row through the wallet-scoped unique tx-hash lookup.
UPDATE transactions
SET
    confirmed_order = CASE
        WHEN cast(sqlc.narg('block_height') AS INTEGER) IS NULL THEN NULL
        WHEN
            transactions.block_height = cast(sqlc.narg('block_height') AS INTEGER)
            AND transactions.confirmed_order IS NOT NULL
            THEN transactions.confirmed_order
        ELSE (
            SELECT coalesce(max(peer.confirmed_order), 0) + 1
            FROM transactions AS peer
            WHERE
                peer.wallet_id = sqlc.arg('wallet_id')
                AND peer.block_height = cast(sqlc.narg('block_height') AS INTEGER)
        )
    END,
    block_height = cast(sqlc.narg('block_height') AS INTEGER),
    tx_status = sqlc.arg('status')
WHERE
    transactions.wallet_id = sqlc.arg('wallet_id')
    AND transactions.tx_hash = sqlc.arg('tx_hash');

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
    AND id IN (sqlc.slice('tx_ids'));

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
    wallet_id = ?
    AND tx_hash = ?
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
    wallet_id = ?
    AND tx_hash = ?
    AND block_height IS NULL;

-- name: ListUnanchoredForeignTransactions :many
-- Lists the wallet's unmined foreign rows whose anchor has ended.
--
-- How:
-- - A foreign row creates no credit and spends none. One is recorded only
--   because it spends a watched foreign input of the owned branch, so it is
--   anchored: it is on owned_branch, or it shares an input with a row there.
-- - A write that ends the anchor (a confirmed competitor of the branch row, a
--   disconnect or rewind that unmines the foreign row, an invalidation, a
--   delete) would leave it eligible and unmined while no watch covers its
--   inputs, so its confirmation would never be delivered.
-- - Lists every eligible unmined foreign row without an anchor. Every
--   transaction-graph write deletes the rows it lists in its own transaction,
--   so no unanchored foreign row survives a commit. Such a row has no utxos
--   rows, and its tx_inputs and tx_replacements rows cascade.
-- - The owned_branch walk matches LoadWatchSet and ListOutputsToWatch; keep
--   the three in step.
-- Performance:
-- - The candidate filters read the unmined rows through
--   idx_transactions_unconfirmed and stop at a row's first credit. The branch
--   walk runs only if a candidate survives them.
WITH RECURSIVE owned_branch (id) AS (
    -- Seed with the eligible unmined rows the wallet owns: they create a
    -- chain-synced credit or spend one.
    SELECT t.id
    FROM transactions AS t
    INNER JOIN eligible_transactions AS eligible
        ON t.wallet_id = eligible.wallet_id AND t.id = eligible.id
    WHERE
        t.wallet_id = sqlc.arg('wallet_id')
        AND t.block_height IS NULL
        AND (
            EXISTS (
                SELECT 1
                FROM utxos AS u
                LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
                LEFT JOIN accounts AS acc ON da.account_id = acc.id
                WHERE
                    u.tx_id = t.id
                    AND (acc.id IS NULL OR NOT acc.no_chain_sync)
            )
            OR EXISTS (
                SELECT 1
                FROM tx_inputs AS claim
                INNER JOIN transactions AS parent
                    ON
                        claim.wallet_id = parent.wallet_id
                        AND claim.prev_tx_hash = parent.tx_hash
                INNER JOIN utxos AS u
                    ON
                        parent.id = u.tx_id
                        AND claim.prev_output_index = u.output_index
                LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
                LEFT JOIN accounts AS acc ON da.account_id = acc.id
                WHERE
                    claim.wallet_id = t.wallet_id
                    AND claim.tx_id = t.id
                    AND (acc.id IS NULL OR NOT acc.no_chain_sync)
            )
        )
    UNION
    -- Add the recorded unmined ancestors whose outputs an owned row spends.
    SELECT parent.id
    -- CROSS JOIN fixes SQLite's join order so each branch row drives its
    -- tx_inputs lookup by primary key, as in ListOutputsToWatch.
    FROM owned_branch AS child
    CROSS JOIN tx_inputs AS claim
        ON claim.wallet_id = sqlc.arg('wallet_id') AND child.id = claim.tx_id
    INNER JOIN transactions AS parent
        ON
            claim.wallet_id = parent.wallet_id
            AND claim.prev_tx_hash = parent.tx_hash
    WHERE parent.block_height IS NULL AND parent.tx_status IN (0, 1)
)

SELECT candidate.tx_hash
FROM transactions AS candidate
WHERE
    candidate.wallet_id = sqlc.arg('wallet_id')
    AND candidate.block_height IS NULL
    AND candidate.tx_status IN (0, 1)
    -- Foreign: it creates no credit.
    AND NOT EXISTS (
        SELECT 1 FROM utxos AS u
        WHERE u.tx_id = candidate.id
    )
    -- Foreign: it spends no credit.
    AND NOT EXISTS (
        SELECT 1
        FROM tx_inputs AS claim
        INNER JOIN transactions AS parent
            ON
                claim.wallet_id = parent.wallet_id
                AND claim.prev_tx_hash = parent.tx_hash
        INNER JOIN utxos AS u
            ON
                parent.id = u.tx_id
                AND claim.prev_output_index = u.output_index
        WHERE
            claim.wallet_id = candidate.wallet_id
            AND claim.tx_id = candidate.id
    )
    AND EXISTS (
        SELECT 1 FROM eligible_transactions AS eligible
        WHERE
            eligible.wallet_id = candidate.wallet_id
            AND eligible.id = candidate.id
    )
    -- Unanchored: it is not on the owned branch.
    AND candidate.id NOT IN (SELECT branch.id FROM owned_branch AS branch)
    -- Unanchored: it shares no input with a row on the owned branch.
    AND NOT EXISTS (
        SELECT 1
        FROM tx_inputs AS mine
        INNER JOIN tx_inputs AS theirs
            ON
                mine.wallet_id = theirs.wallet_id
                AND mine.prev_tx_hash = theirs.prev_tx_hash
                AND mine.prev_output_index = theirs.prev_output_index
        WHERE
            mine.wallet_id = candidate.wallet_id
            AND mine.tx_id = candidate.id
            AND theirs.tx_id IN (SELECT branch.id FROM owned_branch AS branch)
    );

-- name: GetWalletTxGraphPresence :one
-- Reports which parts of the wallet's transaction graph hold any rows, so a
-- scan batch can skip lookups that cannot match. Each check stops at the
-- first row of an existing index.
SELECT
    cast(EXISTS (
        SELECT 1 FROM transactions AS t
        WHERE t.wallet_id = sqlc.arg('wallet_id')
    ) AS BOOLEAN) AS has_transactions,
    cast(EXISTS (
        SELECT 1 FROM transactions AS t
        WHERE
            t.wallet_id = sqlc.arg('wallet_id')
            AND t.block_height IS NULL AND t.tx_status IN (0, 1)
    ) AS BOOLEAN) AS has_unmined,
    cast(EXISTS (
        SELECT 1 FROM utxo_leases AS l
        WHERE l.wallet_id = sqlc.arg('wallet_id')
    ) AS BOOLEAN) AS has_leases;
