-- name: InsertAddressSecret :exec
-- Inserts address secret information (private key and/or script) for imported
-- addresses.
-- Not used for derived addresses (their keys are derived from account key).
INSERT INTO address_secrets (
    address_id,
    encrypted_priv_key,
    encrypted_script
) VALUES (
    ?, ?, ?
);

-- name: GetAddressByScriptPubKey :one
-- Retrieves an address by its script pubkey and wallet.
-- When requested, sum its credits under the account aggregate's rules.
-- Metadata-only lookups skip the credit sum.
SELECT
    a.id,
    a.derived_address_id,
    a.account_id,
    a.account_number,
    a.no_chain_sync,
    a.purpose,
    a.coin_type,
    a.script_type_id,
    a.address_branch,
    a.address_index,
    a.is_derived,
    a.account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    a.master_fingerprint,
    a.is_used,
    a.account_name,
    a.is_watch_only,
    cast(
        CASE
            WHEN cast(sqlc.arg('include_balance') AS BOOLEAN)
                THEN (
                    SELECT coalesce(sum(c.amount), 0)
                    FROM eligible_address_credits AS c
                    WHERE c.address_id = a.id AND c.wallet_id = a.wallet_id
                )
            ELSE 0
        END AS INTEGER
    ) AS balance,
    a.has_script
FROM address_metadata AS a
WHERE
    a.script_pub_key = sqlc.arg('script_pub_key')
    AND a.wallet_id = sqlc.arg('wallet_id');

-- name: ListAddressesByScriptPubKeys :many
-- Resolves a batch of script pubkeys to the wallet-owned address rows in a
-- single query. Returns one row per matching script; scripts with no matching
-- address are simply absent from the result. The Go caller is responsible for
-- short-circuiting an empty script set before issuing this query.
SELECT
    a.id,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.account_number,
    -- Admit automatic credits from stored policy without another lookup.
    acc.no_chain_sync,
    ks.purpose,
    ks.coin_type,
    a.script_type_id,
    da.address_branch,
    da.address_index,
    a.is_derived,
    acc.is_derived AS account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    acc.master_fingerprint,
    cast(
        EXISTS (
            SELECT 1
            FROM utxos AS u
            WHERE u.address_id = a.id
        ) AS BOOLEAN
    ) AS is_used,
    acc.account_name,
    -- Root mode or absent raw private material determines effective custody.
    cast(
        w.is_watch_only
        OR (
            NOT a.is_derived
            AND coalesce(length(s.encrypted_priv_key), 0) = 0
        )
        AS BOOLEAN
    ) AS is_watch_only,
    s.encrypted_script IS NOT NULL AS has_script
FROM addresses AS a
INNER JOIN wallets AS w ON a.wallet_id = w.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    a.wallet_id = ?
    AND a.script_pub_key IN (sqlc.slice('script_pub_keys'));

-- name: GetAddressSecret :one
-- Retrieves secret information for an address. Uses LEFT JOIN to distinguish:
-- - Address exists with secret: returns full row
-- - Address exists without secret row: returns row with NULL secret fields
-- - Address does not exist: returns no rows (sql.ErrNoRows)
SELECT
    a.id AS address_id,
    s.encrypted_priv_key,
    s.encrypted_script
FROM addresses AS a
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE a.wallet_id = ? AND a.script_pub_key = ?;

-- name: GetAddressSecretByID :one
-- Retrieves secret information for an address using its durable SQL row ID.
SELECT
    a.id AS address_id,
    s.encrypted_priv_key,
    s.encrypted_script
FROM addresses AS a
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE a.wallet_id = ? AND a.id = ?;

-- name: CreateDerivedAddress :one
-- Creates the parent address row for an HD-derived address. The caller inserts
-- the path and account ownership into derived_addresses in the same transaction.
INSERT INTO addresses (
    wallet_id,
    is_derived,
    script_pub_key,
    script_type_id,
    pub_key
)
SELECT
    acc.wallet_id,
    TRUE AS is_derived,
    sqlc.arg('script_pub_key') AS script_pub_key,
    sqlc.arg('script_type_id') AS script_type_id,
    sqlc.arg('pub_key') AS pub_key
FROM accounts AS acc
WHERE
    acc.id = sqlc.arg('account_id')
    AND acc.wallet_id = sqlc.arg('wallet_id')
RETURNING id, wallet_id, created_at;

-- name: CreateDerivedAddressPath :exec
-- Stores account ownership and BIP44 path data for an HD-derived address.
INSERT INTO derived_addresses (
    address_id,
    wallet_id,
    account_id,
    address_branch,
    address_index
)
SELECT
    a.id AS address_id,
    a.wallet_id,
    sqlc.arg('account_id') AS account_id,
    sqlc.arg('address_branch') AS address_branch,
    sqlc.arg('address_index') AS address_index
FROM addresses AS a
WHERE a.id = sqlc.arg('address_id');

-- name: CreateImportedAddress :one
-- Creates a raw imported address with no account or derivation path.
INSERT INTO addresses (
    wallet_id,
    is_derived,
    script_pub_key,
    script_type_id,
    pub_key
) VALUES (
    sqlc.arg('wallet_id'),
    FALSE,
    sqlc.arg('script_pub_key'),
    sqlc.arg('script_type_id'),
    sqlc.arg('pub_key')
)
RETURNING id, created_at;

-- name: ListAddressScriptsByAccount :many
SELECT
    a.id,
    a.script_pub_key,
    a.script_type_id,
    s.encrypted_script IS NOT NULL AS has_script
FROM derived_addresses AS da
INNER JOIN addresses AS a ON da.address_id = a.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    da.account_id = (
        SELECT target.id
        FROM accounts AS target
        INNER JOIN key_scopes AS target_scope
            ON target.scope_id = target_scope.id
        WHERE
            target.wallet_id = sqlc.arg('wallet_id')
            AND target_scope.wallet_id = sqlc.arg('wallet_id')
            AND target_scope.purpose = sqlc.arg('purpose')
            AND target_scope.coin_type = sqlc.arg('coin_type')
            AND target.account_name = sqlc.arg('account_name')
    )
    AND da.address_id > coalesce(
        cast(sqlc.narg('cursor_id') AS INTEGER), 0 -- noqa: RF02
    )
ORDER BY da.address_id -- Keep the script-only page in cursor order.
LIMIT sqlc.arg('page_limit');

-- name: ListAccountAddressDetailsPage :many
-- Use the account cursor to select a page before reading its details.
WITH page_ids AS (
    SELECT da.address_id
    FROM derived_addresses AS da
    WHERE
        da.account_id = (
            SELECT target.id
            FROM accounts AS target
            INNER JOIN key_scopes AS target_scope
                ON target.scope_id = target_scope.id
            WHERE
                target.wallet_id = sqlc.arg('wallet_id')
                AND target_scope.wallet_id = sqlc.arg('wallet_id')
                AND target_scope.purpose = sqlc.arg('purpose')
                AND target_scope.coin_type = sqlc.arg('coin_type')
                AND target.account_name = sqlc.arg('account_name')
        )
        AND da.address_id > coalesce(
            cast(sqlc.narg('cursor_id') AS INTEGER), 0 -- noqa: RF02
        )
    ORDER BY da.address_id
    LIMIT sqlc.arg('page_limit')
)

SELECT
    a.id,
    a.derived_address_id,
    a.account_id,
    a.account_number,
    a.no_chain_sync,
    a.purpose,
    a.coin_type,
    a.script_type_id,
    a.address_branch,
    a.address_index,
    a.is_derived,
    a.account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    a.master_fingerprint,
    a.is_used,
    a.account_name,
    a.is_watch_only,
    a.has_script
FROM page_ids
CROSS JOIN address_metadata AS a ON page_ids.address_id = a.id
WHERE a.wallet_id = sqlc.arg('wallet_id')
ORDER BY page_ids.address_id;

-- name: ListAddressBalancesByAccount :many
-- Sums the current credits of each address in one account.
--
-- How:
-- - Starts with the account's published, eligible credits visible to
--   Store.ListUTXOs. An eligible spend claim excludes a credit.
-- - Drops credits whose creator is conflict-affected, matching the
--   has_conflicting_tx exclusion applied by ListAddresses balances.
-- - Addresses without counted credits produce no row.
-- Performance:
-- - The scalar subquery resolves the account once; credits are reached
--   through idx_derived_addresses_account_address and idx_utxos_by_address,
--   so other accounts' credits are never read.
-- - Confirmed creators are always eligible and never conflict-affected, so
--   the block_height guards skip both view probes for them.
-- - Aggregating in SQL returns one row per funded address instead of one
--   row per credit.
-- - Grouping by da.address_id follows the order the account index scan
--   already yields, so SQLite needs no temporary B-tree for the GROUP BY.
-- - The script is read once per result row, so addresses rows are read
--   only for addresses with counted credits, not for every derived address
--   in the account.
SELECT
    cast(sum(u.amount) AS INTEGER) AS balance,
    (
        SELECT a.script_pub_key
        FROM addresses AS a
        WHERE a.id = da.address_id
    ) AS script_pub_key
FROM derived_addresses AS da
INNER JOIN eligible_address_credits AS u ON da.address_id = u.address_id
WHERE
    da.account_id = (
        SELECT target.id
        FROM accounts AS target
        INNER JOIN key_scopes AS target_scope
            ON target.scope_id = target_scope.id
        WHERE
            target.wallet_id = sqlc.arg('wallet_id')
            AND target_scope.wallet_id = sqlc.arg('wallet_id')
            AND target_scope.purpose = sqlc.arg('purpose')
            AND target_scope.coin_type = sqlc.arg('coin_type')
            AND target.account_name = sqlc.arg('account_name')
    )
    AND u.wallet_id = sqlc.arg('wallet_id')
GROUP BY da.address_id;

-- name: GetOldestUnusedAddress :one
-- Returns the unused HD-derived child with the lowest derivation index on one
-- branch of an already resolved account. An address is used once any utxo row
-- references it (see ADR 0011), so only children without utxos are eligible.
-- The scan walks the account/branch/index unique index in order and stops at
-- the first unused child. Reuse-aware allocation runs it in the transaction
-- that resolved the account, so it sees the row the index counter belongs to.
SELECT
    a.id,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.account_number,
    acc.account_name,
    acc.no_chain_sync,
    ks.purpose,
    ks.coin_type,
    a.script_type_id,
    da.address_branch,
    da.address_index,
    a.is_derived,
    acc.is_derived AS account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    acc.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    s.encrypted_script IS NOT NULL AS has_script
FROM derived_addresses AS da
INNER JOIN addresses AS a ON da.address_id = a.id
INNER JOIN accounts AS acc ON da.account_id = acc.id
INNER JOIN key_scopes AS ks ON acc.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    da.account_id = sqlc.arg('account_id')
    AND da.address_branch = sqlc.arg('address_branch')
    AND NOT EXISTS (
        SELECT 1
        FROM utxos AS u
        WHERE u.address_id = da.address_id
    )
ORDER BY da.address_index
LIMIT 1;

-- name: ListRawImportedAddressScripts :many
SELECT
    a.id,
    a.script_pub_key,
    a.script_type_id,
    s.encrypted_script IS NOT NULL AS has_script
FROM addresses AS a
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND a.is_derived = FALSE
    AND (
        cast(sqlc.narg('cursor_id') AS INTEGER) IS NULL -- noqa: RF02
        OR a.id > cast(sqlc.narg('cursor_id') AS INTEGER) -- noqa: RF02
    )
ORDER BY a.id -- Keep the script-only page in cursor order.
LIMIT sqlc.arg('page_limit');

-- name: ListAddressDetailsByIDs :many
-- Enrich an already selected address page without reapplying its cursor.
WITH requested AS (
    SELECT cast(sqlc.arg('address_ids') AS TEXT) AS address_ids
)

SELECT
    a.id,
    a.derived_address_id,
    a.account_id,
    a.account_number,
    a.no_chain_sync,
    a.purpose,
    a.coin_type,
    a.script_type_id,
    a.address_branch,
    a.address_index,
    a.is_derived,
    a.account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    a.master_fingerprint,
    a.is_used,
    a.account_name,
    a.is_watch_only,
    a.has_script
FROM requested
CROSS JOIN json_each(requested.address_ids) AS ids
CROSS JOIN address_metadata AS a ON ids.value = a.id
WHERE a.wallet_id = sqlc.arg('wallet_id');

-- name: LoadWatchSet :many
-- One statement loads both collections from the same snapshot without a
-- separate read transaction or second database round trip.
-- The row kind separates the two collections without multiplying them; NULLs
-- occupy fields that do not apply. The outpoint arm applies the same
-- eligibility as the recovery query and projects raw_tx so each output keeps
-- its on-chain script, including bare multisig credits.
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
    -- tx_inputs lookup by primary key, as in eligible_transactions. Without
    -- ANALYZE statistics the planner otherwise scans the wallet's inputs once
    -- per branch row.
    FROM owned_branch AS child
    CROSS JOIN tx_inputs AS claim
        ON claim.wallet_id = sqlc.arg('wallet_id') AND child.id = claim.tx_id
    INNER JOIN transactions AS parent
        ON
            claim.wallet_id = parent.wallet_id
            AND claim.prev_tx_hash = parent.tx_hash
    WHERE parent.block_height IS NULL AND parent.tx_status IN (0, 1)
)

SELECT
    FALSE AS is_outpoint,
    a.script_pub_key,
    cast(NULL AS BLOB) AS tx_hash,
    -- sqlc maps this column to int64, so the unused address-row index is 0.
    0 AS output_index,
    cast(NULL AS BLOB) AS raw_tx
FROM addresses AS a
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND (NOT a.is_derived OR NOT acc.no_chain_sync)
UNION ALL
SELECT
    TRUE AS is_outpoint,
    cast(NULL AS BLOB) AS script_pub_key,
    t.tx_hash,
    u.output_index,
    t.raw_tx
FROM utxos AS u
INNER JOIN transactions AS t ON u.tx_id = t.id
LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND (acc.id IS NULL OR NOT acc.no_chain_sync)
    -- This is the outputs_to_watch eligibility without a second ancestry walk
    -- per credit. An unmined tx that creates a credit is eligible exactly when
    -- it is on owned_branch: the seed takes every such eligible row, and an
    -- ancestor the recursive step adds is eligible because its ancestry is
    -- part of an eligible descendant's. owned_branch is read twice, so it is
    -- evaluated once and eligible_transactions is walked once per unmined row.
    AND t.tx_status IN (0, 1)
    AND (
        t.block_height IS NOT NULL
        OR t.id IN (SELECT branch.id FROM owned_branch AS branch)
    )
    -- Recovery still watches unconfirmed-spent credits; a current block ends it.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN transactions AS spender
            ON claim.wallet_id = spender.wallet_id AND claim.tx_id = spender.id
        WHERE
            claim.wallet_id = t.wallet_id
            AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
            AND spender.block_height IS NOT NULL
    )
UNION ALL
-- Foreign inputs of the owned branch are watched too, so a confirmed
-- competitor that spends one is delivered and replaces the claimant. The
-- branch holds the eligible unmined rows that create or spend a credit, plus
-- their recorded unmined ancestors, all eligible by construction. A recorded
-- competitor is not on it, so its own inputs are not watched and replacement
-- hops with no wallet-adjacent input are not recorded in turn. Inputs that
-- spend a wallet credit are left to the credit arm above.
SELECT DISTINCT
    TRUE AS is_outpoint,
    cast(NULL AS BLOB) AS script_pub_key,
    claim.prev_tx_hash AS tx_hash,
    claim.prev_output_index AS output_index,
    cast(NULL AS BLOB) AS raw_tx
-- CROSS JOIN pins the join order, as in the recursive step above.
FROM owned_branch AS branch
CROSS JOIN tx_inputs AS claim
    ON claim.wallet_id = sqlc.arg('wallet_id') AND branch.id = claim.tx_id
WHERE
    NOT EXISTS (
        SELECT 1
        FROM utxos AS u
        INNER JOIN transactions AS parent ON u.tx_id = parent.id
        WHERE
            parent.wallet_id = claim.wallet_id
            AND parent.tx_hash = claim.prev_tx_hash
            AND u.output_index = claim.prev_output_index
    );
